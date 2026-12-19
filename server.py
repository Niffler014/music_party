# 組員：姓名1 學號1、姓名2 學號2、姓名3 學號3、姓名4 學號4
"""
YouTube 點歌系統 — 伺服器端
網路概論專題：TCP Socket + 多執行緒 + WebSocket（依 RFC 6455 手刻，不使用第三方套件）

分工：
  組員A  WebSocket 協定：WebSocket 類別（frame 編解碼）、websocket_handshake
  組員B  帳號登入系統：Auth 類別（密碼雜湊、session）、handle_api、serve_static
  組員C  播放清單與多執行緒：Room 類別、fetch_title、heartbeat、main 的 accept 迴圈
  組員D  命令列客戶端：client.py

執行緒架構：
  MainThread      監聽 TCP port，每 accept 一個連線就開一條 Client 執行緒
  Client-x.x.x.x  讀 HTTP 請求：一般請求回傳網頁檔案；Upgrade 請求則完成
                  WebSocket 握手，之後持續接收這個客戶端的訊息
  Title-<id>      點歌後在背景向 YouTube oEmbed 查影片標題，不會卡住連線
  Heartbeat       定時對每個客戶端送 ping，清掉已斷線的連線
所有執行緒共用同一個 Room（播放清單 + 客戶端名單），以 threading.Lock 保護。

登入系統：
  帳號存在 users.json，密碼用 PBKDF2-SHA256 + 隨機 salt 雜湊（不存明碼）
  登入成功後發一組隨機 session token，用 HttpOnly Cookie 存在瀏覽器
  沒登入的人打開首頁會被導向 /login.html；WebSocket 握手時也會檢查 Cookie

用法：python server.py   然後另開一個命令提示字元執行 python client.py
      （也可以用瀏覽器開 http://localhost:8765 當作播放器畫面）
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import struct
import sys
import threading
import time
import urllib.parse
import urllib.request

HOST = "0.0.0.0"
PORT = 8765
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"   # RFC 6455 規定的固定字串
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
USERS_FILE = os.path.join(BASE_DIR, "users.json")
MAX_QUEUE = 100              # 播放清單上限
MAX_FRAME = 64 * 1024        # 單一 frame 最大長度，避免惡意的超大封包
MAX_BODY = 8 * 1024          # HTTP POST body 上限
HEARTBEAT_SEC = 20
SESSION_SEC = 7 * 24 * 3600  # 登入狀態保留 7 天
PBKDF2_ROUNDS = 200_000      # 雜湊重複次數，越多越難暴力破解
MAX_FAILS = 5                # 同一個 IP 在 FAIL_WINDOW 秒內最多輸錯幾次密碼
FAIL_WINDOW = 300

# WebSocket opcode
OP_TEXT, OP_CLOSE, OP_PING, OP_PONG = 0x1, 0x8, 0x9, 0xA

_log_lock = threading.Lock()


def log(msg):
    """多條執行緒同時 print 會互相穿插，所以加鎖；並印出是哪條執行緒"""
    with _log_lock:
        name = threading.current_thread().name
        print(f"{time.strftime('%H:%M:%S')} [{name}] {msg}", flush=True)


# ====================================================================
# WebSocket：負責 frame 的編碼 / 解碼
# ====================================================================
class WebSocket:
    def __init__(self, conn, addr):
        self.conn = conn
        self.addr = f"{addr[0]}:{addr[1]}"
        # 同一個客戶端可能同時被多條執行緒送資料（廣播、心跳），
        # 不加鎖的話兩個 frame 的位元組可能交錯，瀏覽器就會斷線
        self.send_lock = threading.Lock()
        self.closed = False

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.conn.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("對方關閉連線")
            buf += chunk
        return buf

    def recv_frame(self):
        """
        Frame 格式：
          byte0: FIN(1) RSV(3) opcode(4)
          byte1: MASK(1) payload長度(7)   126 → 後面 2 bytes 是長度，127 → 後面 8 bytes
          [遮罩金鑰 4 bytes]  客戶端送來的 frame 一定有遮罩
          payload
        """
        b0, b1 = self._recv_exact(2)
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._recv_exact(8))[0]
        if length > MAX_FRAME:
            raise ValueError("frame 太大")
        mask = self._recv_exact(4) if masked else b""
        payload = self._recv_exact(length)
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return fin, opcode, payload

    def recv_message(self):
        """收一則完整文字訊息（處理分段與控制 frame）；對方要關閉時回傳 None"""
        parts = []
        while True:
            fin, opcode, payload = self.recv_frame()
            if opcode == OP_CLOSE:
                self.send_frame(OP_CLOSE, payload[:2])   # 回應關閉
                return None
            if opcode == OP_PING:
                self.send_frame(OP_PONG, payload)
                continue
            if opcode == OP_PONG:
                continue
            parts.append(payload)
            if fin:
                return b"".join(parts).decode("utf-8")

    def send_frame(self, opcode, payload=b""):
        """伺服器送出的 frame 不需要遮罩"""
        n = len(payload)
        header = bytes([0x80 | opcode])
        if n < 126:
            header += bytes([n])
        elif n < 65536:
            header += bytes([126]) + struct.pack("!H", n)
        else:
            header += bytes([127]) + struct.pack("!Q", n)
        with self.send_lock:
            if self.closed:
                return False
            try:
                self.conn.sendall(header + payload)
                return True
            except OSError:
                self.closed = True
                return False

    def send_json(self, obj):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        return self.send_frame(OP_TEXT, data)


# ====================================================================
# Room：所有執行緒共享的狀態
# ====================================================================
class Room:
    def __init__(self, reset_when_empty=False):
        self.reset_when_empty = reset_when_empty
        self.lock = threading.Lock()
        self.clients = set()
        self.current = None      # 正在播放的歌 {uid, vid, title, by}
        self.started_at = 0.0    # 目前這首開始播放的時間，讓後來加入的人能同步進度
        self.queue = []          # 待播清單
        self._next_uid = 1

    # ---------- 客戶端管理 ----------
    def join(self, ws):
        with self.lock:
            self.clients.add(ws)
            n = len(self.clients)
        log(f"{ws.user}（{ws.addr}）加入，線上 {n} 人")
        self.broadcast_state()

    def leave(self, ws):
        with self.lock:
            if ws not in self.clients:
                return
            self.clients.discard(ws)
            ws.closed = True
            n = len(self.clients)
            if n == 0 and self.reset_when_empty:
                # 最後一人離開時清空歌單、正在播放的歌曲和進度。
                self.queue.clear()
                self.current = None
                self.started_at = 0.0
        log(f"{ws.addr} 離開，線上 {n} 人")
        self.broadcast_state()

    def broadcast(self, obj):
        # 先在鎖內複製一份名單，送資料時不持有鎖，
        # 避免某個客戶端網路很慢時卡住其他所有執行緒
        with self.lock:
            targets = list(self.clients)
        for ws in targets:
            if not ws.send_json(obj):
                self.leave(ws)

    def snapshot(self):
        with self.lock:
            cur = None
            if self.current:
                cur = dict(self.current, elapsed=time.monotonic() - self.started_at)
            return {
                "type": "state",
                "current": cur,
                "queue": [dict(s) for s in self.queue],
                "online": len(self.clients),
            }

    def broadcast_state(self):
        self.broadcast(self.snapshot())

    # ---------- 播放清單操作 ----------
    def _play(self, song):
        """呼叫前必須已持有 self.lock"""
        self.current = song
        self.started_at = time.monotonic()

    def add(self, vid, by):
        with self.lock:
            if len(self.queue) >= MAX_QUEUE:
                return None
            song = {"uid": self._next_uid, "vid": vid, "title": "讀取標題中…", "by": by}
            self._next_uid += 1
            if self.current is None:
                self._play(song)
            else:
                self.queue.append(song)
        # 查標題要連到 YouTube，可能要等一兩秒，所以丟給背景執行緒做
        threading.Thread(target=fetch_title, args=(self, song), daemon=True,
                         name=f"Title-{vid}").start()
        self.broadcast_state()
        return song

    def advance(self, uid):
        """
        只有當「目前播放的歌」就是 uid 時才換下一首。
        多個瀏覽器會同時回報同一首播完，沒有這個檢查就會一次跳好幾首。
        """
        with self.lock:
            if not self.current or self.current["uid"] != uid:
                return None
            finished = self.current
            self.current = None
            if self.queue:
                self._play(self.queue.pop(0))
        self.broadcast_state()
        return finished

    def remove(self, uid):
        with self.lock:
            before = len(self.queue)
            self.queue = [s for s in self.queue if s["uid"] != uid]
            changed = len(self.queue) != before
        if changed:
            self.broadcast_state()

    def move_top(self, uid):
        with self.lock:
            idx = next((i for i, s in enumerate(self.queue) if s["uid"] == uid), None)
            if idx is None:
                return
            self.queue.insert(0, self.queue.pop(idx))
        self.broadcast_state()

    def set_title(self, song, title):
        with self.lock:
            # 查標題期間，歌曲可能已移除或因房間清空而消失。
            if song is not self.current and song not in self.queue:
                return False
            song["title"] = title
        self.broadcast_state()
        return True


rooms = {None: Room()}  # None 代表公頻，房號保留開頭的 0
rooms_lock = threading.Lock()


def get_room(room_code):
    # 多人同時加入新房號時，只建立一個共用的房間。
    with rooms_lock:
        if room_code not in rooms:
            rooms[room_code] = Room(reset_when_empty=True)
        return rooms[room_code]


# ====================================================================
# Auth：帳號、密碼雜湊、登入 session
# ====================================================================
USERNAME_RE = re.compile(r"[\w]{3,20}")   # 3~20 個中英文、數字或底線


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)


class Auth:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.sessions = {}   # token -> (帳號, 到期時間)；存在記憶體，伺服器重開就要重新登入
        self.fails = {}      # IP -> [輸錯密碼的時間, ...]
        try:
            with open(path, encoding="utf-8") as f:
                self.users = json.load(f)
        except FileNotFoundError:
            self.users = {}

    def _save(self):
        """呼叫前必須已持有 self.lock。先寫暫存檔再改名，寫到一半當機也不會弄壞原檔"""
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.users, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)

    def register(self, username, password):
        """成功回傳 None，失敗回傳錯誤訊息"""
        if not USERNAME_RE.fullmatch(username):
            return "帳號需為 3~20 個中英文、數字或底線"
        if not 6 <= len(password) <= 128:
            return "密碼長度需為 6~128 個字元"
        salt = secrets.token_bytes(16)
        digest = hash_password(password, salt)   # 算雜湊很慢，放在鎖外面
        with self.lock:
            if username.lower() in (u.lower() for u in self.users):
                return "這個帳號已經有人用了"
            self.users[username] = {"salt": salt.hex(), "hash": digest.hex(),
                                    "created": int(time.time())}
            self._save()
        log(f"新帳號註冊：{username}")
        return None

    def _too_many_fails(self, ip):
        now = time.time()
        with self.lock:
            recent = [t for t in self.fails.get(ip, []) if now - t < FAIL_WINDOW]
            self.fails[ip] = recent
            return len(recent) >= MAX_FAILS

    def login(self, username, password, ip):
        """成功回傳 (token, None)，失敗回傳 (None, 錯誤訊息)"""
        if self._too_many_fails(ip):
            return None, "密碼錯誤太多次，請 5 分鐘後再試"
        with self.lock:
            user = self.users.get(username)
        if user:
            ok = hmac.compare_digest(hash_password(password, bytes.fromhex(user["salt"])),
                                     bytes.fromhex(user["hash"]))
        else:
            hash_password(password, b"dummy-salt")   # 帳號不存在也花一樣的時間，避免被猜出哪些帳號存在
            ok = False
        if not ok:
            with self.lock:
                self.fails.setdefault(ip, []).append(time.time())
            log(f"{ip} 登入失敗：{username}")
            return None, "帳號或密碼錯誤"
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[token] = (username, time.time() + SESSION_SEC)
            self.fails.pop(ip, None)
        log(f"{username} 登入（{ip}）")
        return token, None

    def user_of(self, token):
        """用 token 查是哪個帳號；無效或過期回傳 None"""
        if not token:
            return None
        with self.lock:
            s = self.sessions.get(token)
            if not s:
                return None
            if s[1] < time.time():
                del self.sessions[token]
                return None
            return s[0]

    def logout(self, token):
        with self.lock:
            s = self.sessions.pop(token, None)
        if s:
            log(f"{s[0]} 登出")


auth = Auth(USERS_FILE)


# ====================================================================
# 背景工作
# ====================================================================
def parse_video_id(text):
    """支援 watch?v=、youtu.be/、shorts/、embed/、live/ 或直接貼 11 碼 ID"""
    text = text.strip()
    if re.fullmatch(r"[\w-]{11}", text):
        return text
    m = re.search(r"(?:[?&]v=|youtu\.be/|/shorts/|/embed/|/live/)([\w-]{11})", text)
    return m.group(1) if m else None


def fetch_title(room, song):
    """在 Title 執行緒中執行：用 YouTube oEmbed API 取得影片標題"""
    video_url = f"https://www.youtube.com/watch?v={song['vid']}"
    api = "https://www.youtube.com/oembed?format=json&url=" + urllib.parse.quote(video_url)
    try:
        with urllib.request.urlopen(api, timeout=5) as resp:
            title = json.loads(resp.read().decode("utf-8")).get("title")
    except Exception as e:
        log(f"取得標題失敗：{e}")
        title = None
    title = title or f"YouTube 影片 {song['vid']}"
    log(f"取得標題：{title}")
    if room.set_title(song, title):
        room.broadcast({"type": "notice", "text": f"{song['by']} 點了「{title}」"})


def heartbeat():
    """在 Heartbeat 執行緒中執行：定時 ping，送不出去代表連線已斷"""
    while True:
        time.sleep(HEARTBEAT_SEC)
        # 先複製房間清單，避免 ping 時卡住正在加入新房間的人。
        with rooms_lock:
            active_rooms = list(rooms.values())
        for room in active_rooms:
            with room.lock:
                targets = list(room.clients)
            for ws in targets:
                if not ws.send_frame(OP_PING, b"hb"):
                    room.leave(ws)


# ====================================================================
# 每個連線的處理流程（在 Client 執行緒中執行）
# ====================================================================
def read_http_request(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(1024)
        if not chunk or len(data) > 8192:
            return None
        data += chunk
    head, body = data.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split()
    if len(parts) < 2:
        return None
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    # POST 會帶 body，長度看 Content-Length，可能還沒收完
    try:
        length = int(headers.get("content-length") or 0)
    except ValueError:
        return None
    if length < 0 or length > MAX_BODY:
        return None
    while len(body) < length:
        chunk = conn.recv(length - len(body))
        if not chunk:
            return None
        body += chunk
    return parts[0], parts[1], headers, body[:length]


def send_http(conn, status, body, ctype="text/plain; charset=utf-8", extra=()):
    head = (f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n")
    for line in extra:
        head += line + "\r\n"
    conn.sendall((head + "\r\n").encode() + body)


def send_json_http(conn, status, obj, extra=()):
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    send_http(conn, status, body, "application/json; charset=utf-8", extra)


def redirect(conn, location):
    send_http(conn, "302 Found", b"", extra=[f"Location: {location}"])


def get_cookie(headers, name):
    for item in headers.get("cookie", "").split(";"):
        k, _, v = item.strip().partition("=")
        if k == name:
            return v
    return None


def session_cookie(token, max_age):
    # HttpOnly：JavaScript 讀不到，就算有 XSS 也偷不走；SameSite=Lax：別的網站發的 POST 不會帶上
    return f"Set-Cookie: sid={token}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax"


def handle_api(conn, addr, method, route, headers, body):
    token = get_cookie(headers, "sid")
    if route == "/api/me":
        user = auth.user_of(token)
        if user:
            send_json_http(conn, "200 OK", {"user": user})
        else:
            send_json_http(conn, "401 Unauthorized", {"error": "尚未登入"})
        return
    if method != "POST":
        send_json_http(conn, "405 Method Not Allowed", {"error": "請用 POST"})
        return
    if route == "/api/logout":
        auth.logout(token)
        send_json_http(conn, "200 OK", {"ok": True}, [session_cookie("", 0)])
        return
    try:
        data = json.loads(body.decode("utf-8") or "{}")
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
    except (ValueError, AttributeError):
        send_json_http(conn, "400 Bad Request", {"error": "格式錯誤"})
        return
    if route == "/api/register":
        err = auth.register(username, password)
        if err:
            send_json_http(conn, "400 Bad Request", {"error": err})
            return
        route = "/api/login"          # 註冊完直接幫他登入
    if route == "/api/login":
        token, err = auth.login(username, password, addr[0])
        if err:
            send_json_http(conn, "401 Unauthorized", {"error": err})
        else:
            send_json_http(conn, "200 OK", {"user": username},
                           [session_cookie(token, SESSION_SEC)])
        return
    send_json_http(conn, "404 Not Found", {"error": "沒有這個 API"})


MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
        ".js": "application/javascript; charset=utf-8"}


def serve_static(conn, path, headers):
    url = urllib.parse.urlparse(path)
    path = urllib.parse.unquote(url.path)
    # 從房間網址進站時，登入前後都保留有效的房號。
    room_codes = urllib.parse.parse_qs(url.query, keep_blank_values=True).get("room", [])
    suffix = f"?room={room_codes[0]}" if len(room_codes) == 1 and re.fullmatch("[0-9]{4}", room_codes[0]) else ""
    logged_in = auth.user_of(get_cookie(headers, "sid")) is not None
    if path in ("/", "/index.html") and not logged_in:
        redirect(conn, "/login.html" + suffix)
        return
    if path == "/login.html" and logged_in:
        redirect(conn, "/" + suffix)
        return
    if path == "/":
        path = "/index.html"
    full = os.path.normpath(os.path.join(STATIC_DIR, path.lstrip("/")))
    # 防止 /../../ 之類的路徑跑出 static 資料夾
    if not full.startswith(STATIC_DIR + os.sep) or not os.path.isfile(full):
        send_http(conn, "404 Not Found", b"404 Not Found")
        return
    with open(full, "rb") as f:
        body = f.read()
    send_http(conn, "200 OK", body, MIME.get(os.path.splitext(full)[1], "application/octet-stream"))


def websocket_handshake(conn, addr, headers):
    """
    瀏覽器送來 Sec-WebSocket-Key，伺服器回傳
    base64( SHA1( key + GUID ) ) 證明自己懂 WebSocket，之後這條 TCP 就改走 WebSocket
    """
    key = headers.get("sec-websocket-key")
    if not key:
        send_http(conn, "400 Bad Request", b"missing Sec-WebSocket-Key")
        return None
    # 瀏覽器連 WebSocket 會自動帶 Cookie，所以要檢查 Origin，
    # 否則別的網站可以偷用使用者的登入狀態連進來（Cross-Site WebSocket Hijacking）
    origin = headers.get("origin")
    if origin and urllib.parse.urlparse(origin).netloc != headers.get("host"):
        send_http(conn, "403 Forbidden", b"bad origin")
        return None
    user = auth.user_of(get_cookie(headers, "sid"))
    if not user:
        send_http(conn, "401 Unauthorized", b"login required")
        return None
    accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
    conn.sendall(("HTTP/1.1 101 Switching Protocols\r\n"
                  "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                  f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())
    ws = WebSocket(conn, addr)
    ws.user = user               # 之後點歌、切歌都用登入的帳號名稱，不能自己亂填
    return ws


def handle_message(ws, msg, room):
    kind = msg.get("type")
    name = ws.user
    uid = msg.get("uid")
    if kind == "add":
        vid = parse_video_id(str(msg.get("url", ""))[:300])
        if not vid:
            ws.send_json({"type": "error", "text": "看不懂這個連結，請貼上 YouTube 影片網址"})
        elif room.add(vid, name) is None:
            ws.send_json({"type": "error", "text": f"播放清單已滿（上限 {MAX_QUEUE} 首）"})
        else:
            log(f"{name} 點歌 {vid}")
    elif kind == "skip":
        finished = room.advance(uid)
        if finished:
            room.broadcast({"type": "notice", "text": f"{name} 切掉了「{finished['title']}」"})
    elif kind == "ended":            # 瀏覽器回報播完（或影片無法播放）
        room.advance(uid)
    elif kind == "remove":
        room.remove(uid)
    elif kind == "top":
        room.move_top(uid)
    else:
        ws.send_json({"type": "error", "text": f"未知的指令：{kind}"})


def ws_session(ws, room):
    room.join(ws)
    try:
        while True:
            text = ws.recv_message()
            if text is None:
                break
            try:
                msg = json.loads(text)
            except ValueError:
                continue
            if isinstance(msg, dict):
                handle_message(ws, msg, room)
    except (OSError, ValueError) as e:   # 連線被重設、封包格式錯誤等
        log(f"{ws.addr} 連線結束：{e}")
    finally:
        room.leave(ws)


def handle_client(conn, addr):
    try:
        req = read_http_request(conn)
        if not req:
            return
        method, path, headers, body = req
        url = urllib.parse.urlparse(path)
        route = url.path
        if headers.get("upgrade", "").lower() == "websocket":
            if route != "/ws":
                send_http(conn, "404 Not Found", b"404 Not Found")
                return
            # 每條 WebSocket 連線只屬於一個房間；省略房號就進公頻。
            room_codes = urllib.parse.parse_qs(url.query, keep_blank_values=True).get("room")
            if room_codes is not None and (
                len(room_codes) != 1 or not re.fullmatch("[0-9]{4}", room_codes[0])
            ):
                send_http(conn, "400 Bad Request", b"room must be four digits")
                return
            ws = websocket_handshake(conn, addr, headers)
            if ws:
                ws_session(ws, get_room(room_codes[0] if room_codes else None))
        elif route.startswith("/api/"):
            handle_api(conn, addr, method, route, headers, body)
        else:
            serve_static(conn, path, headers)
    except OSError:
        pass
    finally:
        conn.close()


def lan_ip():
    """查本機在區網中的 IP，方便同學用手機連進來（UDP connect 不會真的送封包）"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def main():
    sys.stdout.reconfigure(errors="replace")   # 影片標題有 emoji 時 Windows 主控台不會出錯
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(32)
    srv.settimeout(1.0)   # 讓 accept 每秒醒來一次，Windows 上才能用 Ctrl+C 結束
    threading.Thread(target=heartbeat, daemon=True, name="Heartbeat").start()
    log(f"伺服器啟動：http://localhost:{PORT}  （區網：http://{lan_ip()}:{PORT}）")
    try:
        while True:
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            conn.settimeout(None)
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True,
                             name=f"Client-{addr[0]}:{addr[1]}").start()
    except KeyboardInterrupt:
        log("伺服器關閉")
    finally:
        srv.close()


if __name__ == "__main__":
    main()

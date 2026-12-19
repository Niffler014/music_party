# 組員：413262158 郭川聖、413262419 戴揚哲、413262421 林敬庭、413262342 張嘉原
"""
YouTube 點歌系統 — 伺服器端
網路概論專題：TCP Socket + 多執行緒 + WebSocket（依 RFC 6455 手刻，不使用第三方套件）

分工：
  組員A  WebSocket 協定：ws_common.py（WebSocketConnection）、ServerWebSocket、
         WebSocketHandler、PlayerSession
  組員B  帳號登入系統：Auth、HttpRequest / HttpResponse、ApiHandler、StaticFileHandler
  組員C  播放清單與多執行緒：Song、Room、RoomManager、YouTube、MusicServer
  組員D  命令列客戶端：client.py

類別一覽：
  MusicServer        伺服器本體：監聽 TCP port、開執行緒、依請求種類交給下面的 Handler
  ├─ ApiHandler        /api/*：註冊、登入、登出、查目前帳號
  ├─ StaticFileHandler 其他網址：回傳 static/ 裡的網頁檔
  └─ WebSocketHandler  /ws：檢查身分、完成握手，交給 PlayerSession
  PlayerSession      一位使用者在一個房間裡的 WebSocket 連線，處理他送來的指令
  RoomManager        依房號管理所有 Room（公頻 + 四位數房號）
  Room               一間房的播放清單與線上名單，所有執行緒共用，以 Lock 保護
  Song               一首歌（uid、影片 ID、標題、點歌的人）
  Auth               帳號、密碼雜湊、登入 session
  YouTube            解析影片網址、查影片標題

執行緒架構：
  MainThread      監聽 TCP port，每 accept 一個連線就開一條 Client 執行緒
  Client-x.x.x.x  讀 HTTP 請求：一般請求回傳網頁檔案；Upgrade 請求則完成
                  WebSocket 握手，之後持續接收這個客戶端的訊息
  Title-<id>      點歌後在背景向 YouTube oEmbed 查影片標題，不會卡住連線
  Heartbeat       定時對每個客戶端送 ping，清掉已斷線的連線

登入系統：
  帳號存在 users.json，密碼用 PBKDF2-SHA256 + 隨機 salt 雜湊（不存明碼）
  登入成功後發一組隨機 session token，用 HttpOnly Cookie 存在瀏覽器
  沒登入的人打開首頁會被導向 /login.html；WebSocket 握手時也會檢查 Cookie

用法：python server.py   然後另開一個命令提示字元執行 python client.py
      （也可以用瀏覽器開 http://localhost:8765 當作播放器畫面）
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, asdict

from ws_common import WebSocketConnection, accept_key

HOST = "0.0.0.0"
PORT = 8765
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
USERS_FILE = os.path.join(BASE_DIR, "users.json")
MAX_QUEUE = 100              # 播放清單上限
MAX_BODY = 8 * 1024          # HTTP POST body 上限
HEARTBEAT_SEC = 20
SESSION_SEC = 7 * 24 * 3600  # 登入狀態保留 7 天
PBKDF2_ROUNDS = 200_000      # 雜湊重複次數，越多越難暴力破解
MAX_FAILS = 5                # 同一個 IP 在 FAIL_WINDOW 秒內最多輸錯幾次密碼
FAIL_WINDOW = 300


class Logger:
    """多條執行緒同時 print 會互相穿插，所以加鎖；並印出是哪條執行緒"""
    _lock = threading.Lock()

    # 印出帶有時間和執行緒名稱的日誌。
    @classmethod
    def log(cls, msg):
        with cls._lock:
            name = threading.current_thread().name
            print(f"{time.strftime('%H:%M:%S')} [{name}] {msg}", flush=True)


log = Logger.log


# ====================================================================
# WebSocket（伺服器端）
# ====================================================================
class ServerWebSocket(WebSocketConnection):
    """伺服器端的 WebSocket：送出的 frame 不加遮罩，並限制收到的 frame 大小"""
    MASK_OUTGOING = False
    MAX_FRAME = 64 * 1024        # 避免惡意的超大封包

    # 保存已連線的 socket、對方位址和登入帳號。
    def __init__(self, conn, addr, user):
        super().__init__(conn)
        self.addr = f"{addr[0]}:{addr[1]}"
        self.user = user          # 之後點歌、切歌都用登入的帳號名稱，不能自己亂填

    # 回覆升級協定的 HTTP 標頭，建立伺服器端 WebSocket 物件。
    @classmethod
    def accept(cls, conn, addr, key, user):
        """
        瀏覽器送來 Sec-WebSocket-Key，伺服器回傳
        base64( SHA1( key + GUID ) ) 證明自己懂 WebSocket，之後這條 TCP 就改走 WebSocket
        """
        conn.sendall(("HTTP/1.1 101 Switching Protocols\r\n"
                      "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                      f"Sec-WebSocket-Accept: {accept_key(key)}\r\n\r\n").encode())
        return cls(conn, addr, user)


# ====================================================================
# 播放清單：Song、Room、RoomManager
# ====================================================================
@dataclass(eq=False)          # eq=False：用「是不是同一個物件」比較，標題改了也認得出來
class Song:
    uid: int
    vid: str
    by: str
    title: str = "讀取標題中…"

    # 把歌曲物件轉成可放入 JSON 的字典。
    def to_dict(self):
        return asdict(self)


class YouTube:
    """和 YouTube 有關的工具"""
    VIDEO_ID_RE = re.compile(r"[\w-]{11}")
    URL_RE = re.compile(r"(?:[?&]v=|youtu\.be/|/shorts/|/embed/|/live/)([\w-]{11})")

    # 從支援的 YouTube 連結或直接輸入的識別碼取得影片 ID。
    @classmethod
    def parse_video_id(cls, text):
        """支援 watch?v=、youtu.be/、shorts/、embed/、live/ 或直接貼 11 碼 ID"""
        text = text.strip()
        if cls.VIDEO_ID_RE.fullmatch(text):
            return text
        m = cls.URL_RE.search(text)
        return m.group(1) if m else None

    # 向 YouTube 查詢影片標題，查詢失敗時使用預設標題。
    @staticmethod
    def fetch_title(vid):
        """用 YouTube oEmbed API 取得影片標題（會連網路，要在背景執行緒呼叫）"""
        video_url = f"https://www.youtube.com/watch?v={vid}"
        api = "https://www.youtube.com/oembed?format=json&url=" + urllib.parse.quote(video_url)
        try:
            with urllib.request.urlopen(api, timeout=5) as resp:
                title = json.loads(resp.read().decode("utf-8")).get("title")
        except Exception as e:
            log(f"取得標題失敗：{e}")
            title = None
        return title or f"YouTube 影片 {vid}"


class Room:
    """一間房的共享狀態：線上的人、正在播的歌、待播清單"""
    CODE_RE = re.compile("[0-9]{4}")

    # 設定房號及空房規則，初始化房間的播放與連線狀態。
    def __init__(self, code=None, reset_when_empty=False):
        self.code = code                       # None 代表公頻
        self.reset_when_empty = reset_when_empty
        self.lock = threading.Lock()
        # 用集合記錄房間裡的連線，同一個連線不會被重複計入在線人數。
        self.clients = set()
        self.current = None      # 正在播放的 Song
        self.started_at = 0.0    # 目前這首開始播放的時間，讓後來加入的人能同步進度
        self.queue = []          # 待播的 Song
        self._next_uid = 1

    # 檢查房號是否恰好由四位數字組成。
    @classmethod
    def is_valid_code(cls, code):
        return code is not None and cls.CODE_RE.fullmatch(code) is not None

    # 回傳房間名稱，公頻使用固定名稱。
    @property
    def name(self):
        return f"房間 {self.code}" if self.code is not None else "公頻"

    # ---------- 客戶端管理 ----------
    # 將連線加入房間並廣播更新後的房間狀態。
    def join(self, ws):
        with self.lock:
            self.clients.add(ws)
            n = len(self.clients)
        log(f"{ws.user}（{ws.addr}）加入{self.name}，線上 {n} 人")
        self.broadcast_state()

    # 移除連線並更新房間狀態，依設定清空無人的編號房間。
    def leave(self, ws):
        with self.lock:
            # 心跳與連線結束的流程都可能呼叫 leave，已移除的連線直接略過。
            if ws not in self.clients:
                return
            self.clients.discard(ws)
            ws.mark_closed()
            n = len(self.clients)
            if n == 0 and self.reset_when_empty:
                # 最後一人離開時清空歌單、正在播放的歌曲和進度。
                self.queue.clear()
                self.current = None
                self.started_at = 0.0
        log(f"{ws.addr} 離開{self.name}，線上 {n} 人")
        self.broadcast_state()

    # 複製目前的連線名單，讓後續網路傳送可以在鎖外處理。
    def _client_list(self):
        # 先在鎖內複製一份名單，送資料時不持有鎖，
        # 避免某個客戶端網路很慢時卡住其他所有執行緒
        with self.lock:
            return list(self.clients)

    # 把指定訊息送給同房的人，並移除傳送失敗的連線。
    def broadcast(self, obj):
        for ws in self._client_list():
            if not ws.send_json(obj):
                self.leave(ws)

    # 對同房連線送出心跳，移除已無法傳送的連線。
    def ping_all(self):
        """心跳：ping 送不出去代表連線已斷，把他移出房間"""
        for ws in self._client_list():
            if not ws.ping():
                self.leave(ws)

    # 取得目前歌曲、播放進度、待播清單和在線人數。
    def snapshot(self):
        with self.lock:
            cur = None
            # 用單調時鐘計算已播放秒數，作業系統校正時間也不會讓進度跳動。
            if self.current:
                cur = dict(self.current.to_dict(), elapsed=time.monotonic() - self.started_at)
            return {
                "type": "state",
                "current": cur,
                "queue": [s.to_dict() for s in self.queue],
                "online": len(self.clients),
            }

    # 將最新的完整房間狀態送給同房的人。
    def broadcast_state(self):
        self.broadcast(self.snapshot())

    # 將一則提示文字包成通知並送給同房的人。
    def notice(self, text):
        self.broadcast({"type": "notice", "text": text})

    # ---------- 播放清單操作 ----------
    # 設定正在播放的歌曲，並記下這首歌的起播時間。
    def _play(self, song):
        """呼叫前必須已持有 self.lock"""
        self.current = song
        self.started_at = time.monotonic()

    # 將歌曲排入待播清單或立即播放，再背景查詢標題。
    def add(self, vid, by):
        with self.lock:
            if len(self.queue) >= MAX_QUEUE:
                return None
            # 即使重複點同一支影片，每次點播也有獨立的 uid，便於切歌和刪除。
            song = Song(self._next_uid, vid, by)
            self._next_uid += 1
            # 房間閒置時立即播放；已有歌曲時才加到待播清單。
            if self.current is None:
                self._play(song)
            else:
                self.queue.append(song)
        # 查標題要連到 YouTube，可能要等一兩秒，所以丟給背景執行緒做
        threading.Thread(target=self._load_title, args=(song,), daemon=True,
                         name=f"Title-{vid}").start()
        self.broadcast_state()
        return song

    # 查詢並更新歌曲標題，成功時通知同房的人。
    def _load_title(self, song):
        """在 Title 執行緒中執行"""
        title = YouTube.fetch_title(song.vid)
        log(f"取得標題：{title}")
        if self.set_title(song, title):
            self.notice(f"{song.by} 點了「{title}」")

    # 確認回報的是目前歌曲後，播放下一首或結束播放。
    def advance(self, uid):
        """
        只有當「目前播放的歌」就是 uid 時才換下一首。
        多個瀏覽器會同時回報同一首播完，沒有這個檢查就會一次跳好幾首。
        """
        with self.lock:
            if not self.current or self.current.uid != uid:
                return None
            finished = self.current
            self.current = None
            if self.queue:
                # 取出待播清單的第一首，並從這次切歌的時間重新計算進度。
                self._play(self.queue.pop(0))
        self.broadcast_state()
        return finished

    # 按歌曲識別碼刪除待播歌曲，清單有變動時廣播。
    def remove(self, uid):
        with self.lock:
            before = len(self.queue)
            self.queue = [s for s in self.queue if s.uid != uid]
            changed = len(self.queue) != before
        if changed:
            self.broadcast_state()

    # 將指定的待播歌曲移到清單最前面並廣播。
    def move_top(self, uid):
        with self.lock:
            # 先確認歌曲仍在清單中，避免用過時的 uid 移動其他歌曲。
            idx = next((i for i, s in enumerate(self.queue) if s.uid == uid), None)
            if idx is None:
                return
            self.queue.insert(0, self.queue.pop(idx))
        self.broadcast_state()

    # 歌曲仍在房間內時才更新標題並廣播狀態。
    def set_title(self, song, title):
        with self.lock:
            # 查標題期間，歌曲可能已移除或因房間清空而消失。
            if song is not self.current and song not in self.queue:
                return False
            song.title = title
        self.broadcast_state()
        return True


class RoomManager:
    """依房號管理所有房間；公頻（房號 None）一直存在，其他房間有人加入時才建立"""

    # 建立共用房間表及預設的公頻。
    def __init__(self):
        self.lock = threading.Lock()
        # 預先建立公頻。它使用預設設定，因此最後一人離開時仍保留播放狀態。
        self.rooms = {None: Room()}

    # 依房號取得房間，第一次使用該房號才建立。
    def get(self, code):
        # 多人同時加入新房號時，只建立一個共用的房間。
        with self.lock:
            if code not in self.rooms:
                self.rooms[code] = Room(code, reset_when_empty=True)
            return self.rooms[code]

    # 複製房間清單，供背景執行緒安全地逐一處理。
    def all(self):
        # 先複製房間清單，避免 ping 時卡住正在加入新房間的人。
        with self.lock:
            return list(self.rooms.values())

    # 對所有房間執行心跳檢查。
    def ping_all(self):
        for room in self.all():
            room.ping_all()


# ====================================================================
# Auth：帳號、密碼雜湊、登入 session
# ====================================================================
class Auth:
    USERNAME_RE = re.compile(r"[\w]{3,20}")   # 3~20 個中英文、數字或底線

    # 讀取本機帳號資料，並初始化登入狀態及失敗紀錄。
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

    # 使用指定的鹽和 PBKDF2 計算密碼雜湊。
    @staticmethod
    def hash_password(password, salt):
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)

    # 先寫暫存檔，再替換正式的帳號資料檔。
    def _save(self):
        """呼叫前必須已持有 self.lock。先寫暫存檔再改名，寫到一半當機也不會弄壞原檔"""
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.users, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)

    # 檢查註冊資料，成功時儲存帳號和密碼雜湊。
    def register(self, username, password):
        """成功回傳 None，失敗回傳錯誤訊息"""
        if not self.USERNAME_RE.fullmatch(username):
            return "帳號需為 3~20 個中英文、數字或底線"
        if not 6 <= len(password) <= 128:
            return "密碼長度需為 6~128 個字元"
        salt = secrets.token_bytes(16)
        digest = self.hash_password(password, salt)   # 算雜湊很慢，放在鎖外面
        with self.lock:
            if username.lower() in (u.lower() for u in self.users):
                return "這個帳號已經有人用了"
            self.users[username] = {"salt": salt.hex(), "hash": digest.hex(),
                                    "created": int(time.time())}
            self._save()
        log(f"新帳號註冊：{username}")
        return None

    # 判斷同一個 IP 在限制時間內是否已輸錯太多次。
    def _too_many_fails(self, ip):
        now = time.time()
        with self.lock:
            # 只保留時間窗口內的登入失敗紀錄，過舊的失敗不再計入。
            recent = [t for t in self.fails.get(ip, []) if now - t < FAIL_WINDOW]
            self.fails[ip] = recent
            return len(recent) >= MAX_FAILS

    # 核對帳號和密碼；登入成功後建立可供後續請求使用的憑證。
    def login(self, username, password, ip):
        """成功回傳 (token, None)，失敗回傳 (None, 錯誤訊息)"""
        if self._too_many_fails(ip):
            return None, "密碼錯誤太多次，請 5 分鐘後再試"
        with self.lock:
            user = self.users.get(username)
        if user:
            ok = hmac.compare_digest(self.hash_password(password, bytes.fromhex(user["salt"])),
                                     bytes.fromhex(user["hash"]))
        else:
            self.hash_password(password, b"dummy-salt")   # 帳號不存在也花一樣的時間，避免被猜出哪些帳號存在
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

    # 查出有效登入憑證對應的帳號，並移除已過期的憑證。
    def user_of(self, token):
        """用 token 查是哪個帳號；無效或過期回傳 None"""
        if not token:
            return None
        with self.lock:
            s = self.sessions.get(token)
            if not s:
                return None
            # 使用 session 時順便移除這筆已到期的紀錄。
            if s[1] < time.time():
                del self.sessions[token]
                return None
            return s[0]

    # 移除登入憑證，讓後續請求須重新登入。
    def logout(self, token):
        with self.lock:
            s = self.sessions.pop(token, None)
        if s:
            log(f"{s[0]} 登出")


# ====================================================================
# HTTP：請求與回應
# ====================================================================
class HttpRequest:
    # 保存請求資料，並把網址拆成路徑及查詢參數。
    def __init__(self, method, target, headers, body):
        self.method = method
        self.target = target                        # 原始網址，例如 /?room=0042
        url = urllib.parse.urlparse(target)
        self.route = url.path                       # 只有路徑，例如 /
        # 保留空值，讓房號驗證能區分未填房號與網址帶了空房號。
        self.query = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        self.headers = headers                      # 標頭名稱一律轉小寫
        self.body = body

    # 從連線讀取並解析一個 HTTP 請求。
    @classmethod
    def read(cls, conn):
        """從 socket 讀一個 HTTP 請求；格式錯誤或太大回傳 None"""
        data = b""
        # TCP 可能把標頭分成數段送來，讀到空行才開始分離本文。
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
        # 第一次讀標頭時可能已收到部分本文，只補讀剩下的位元組。
        while len(body) < length:
            chunk = conn.recv(length - len(body))
            if not chunk:
                return None
            body += chunk
        return cls(parts[0], parts[1], headers, body[:length])

    # 判斷這筆請求是否要升級成 WebSocket。
    @property
    def is_websocket(self):
        return self.headers.get("upgrade", "").lower() == "websocket"

    # 從 Cookie 標頭取得指定名稱的值。
    def cookie(self, name):
        for item in self.headers.get("cookie", "").split(";"):
            k, _, v = item.strip().partition("=")
            if k == name:
                return v
        return None

    # 取得請求所帶的 sid 登入憑證。
    @property
    def session_token(self):
        return self.cookie("sid")

    # 將請求本文解讀為 JSON 資料。
    def json(self):
        return json.loads(self.body.decode("utf-8") or "{}")


class HttpResponse:
    TEXT = "text/plain; charset=utf-8"

    # 保存回應狀態、本文、內容類型及額外標頭。
    def __init__(self, status, body=b"", ctype=TEXT, headers=()):
        self.status = status
        self.body = body
        self.ctype = ctype
        self.headers = list(headers)

    # 建立帶有 JSON 本文的 HTTP 回應。
    @classmethod
    def json(cls, status, obj, headers=()):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        return cls(status, body, "application/json; charset=utf-8", headers)

    # 建立指向另一個網址的 HTTP 重新導向回應。
    @classmethod
    def redirect(cls, location):
        return cls("302 Found", headers=[f"Location: {location}"])

    # 建立找不到路徑或資源時的 404 回應。
    @classmethod
    def not_found(cls):
        return cls("404 Not Found", b"404 Not Found")

    # 把狀態列、標頭和本文寫入連線。
    def send(self, conn):
        head = (f"HTTP/1.1 {self.status}\r\nContent-Type: {self.ctype}\r\n"
                f"Content-Length: {len(self.body)}\r\nConnection: close\r\n")
        for line in self.headers:
            head += line + "\r\n"
        conn.sendall((head + "\r\n").encode() + self.body)


# ====================================================================
# 三種請求的 Handler
# ====================================================================
class ApiHandler:
    """/api/me、/api/register、/api/login、/api/logout"""

    # 保存帳號管理物件，供各 API 共用。
    def __init__(self, auth):
        self.auth = auth

    # 產生用來設定或清除 sid 的 Set-Cookie 標頭。
    @staticmethod
    def session_cookie(token, max_age):
        # HttpOnly：JavaScript 讀不到，就算有 XSS 也偷不走；SameSite=Lax：別的網站發的 POST 不會帶上
        return f"Set-Cookie: sid={token}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax"

    # 依路徑和請求內容處理帳號 API。
    def handle(self, req, addr):
        if req.route == "/api/me":
            return self._me(req)
        if req.method != "POST":
            return HttpResponse.json("405 Method Not Allowed", {"error": "請用 POST"})
        if req.route == "/api/logout":
            return self._logout(req)
        if req.route not in ("/api/register", "/api/login"):
            return HttpResponse.json("404 Not Found", {"error": "沒有這個 API"})
        try:
            data = req.json()
            username = str(data.get("username", "")).strip()
            password = str(data.get("password", ""))
        except (ValueError, AttributeError):
            return HttpResponse.json("400 Bad Request", {"error": "格式錯誤"})
        if req.route == "/api/register":
            err = self.auth.register(username, password)
            if err:
                return HttpResponse.json("400 Bad Request", {"error": err})
            # 註冊完直接幫他登入
        return self._login(username, password, addr[0])

    # 查詢目前登入的使用者名稱。
    def _me(self, req):
        user = self.auth.user_of(req.session_token)
        if user:
            return HttpResponse.json("200 OK", {"user": user})
        return HttpResponse.json("401 Unauthorized", {"error": "尚未登入"})

    # 讓目前的登入憑證失效，並清除瀏覽器的登入 Cookie。
    def _logout(self, req):
        self.auth.logout(req.session_token)
        return HttpResponse.json("200 OK", {"ok": True}, [self.session_cookie("", 0)])

    # 核對登入資料，成功時回傳使用者帳號並設定 Cookie。
    def _login(self, username, password, ip):
        token, err = self.auth.login(username, password, ip)
        if err:
            return HttpResponse.json("401 Unauthorized", {"error": err})
        return HttpResponse.json("200 OK", {"user": username},
                                 [self.session_cookie(token, SESSION_SEC)])


class StaticFileHandler:
    """回傳 static/ 資料夾裡的檔案；首頁和登入頁會依登入狀態互相導向"""
    MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
            ".js": "application/javascript; charset=utf-8"}

    # 保存靜態檔案目錄以及用來查詢登入狀態的物件。
    def __init__(self, static_dir, auth):
        self.static_dir = static_dir
        self.auth = auth

    # 依登入狀態導向合適頁面，或回傳對應的靜態檔案。
    def handle(self, req):
        path = urllib.parse.unquote(req.route)
        # 從房間網址進站時，登入前後都保留有效的房號。
        codes = req.query.get("room", [])
        suffix = f"?room={codes[0]}" if len(codes) == 1 and Room.is_valid_code(codes[0]) else ""
        logged_in = self.auth.user_of(req.session_token) is not None
        if path in ("/", "/index.html") and not logged_in:
            return HttpResponse.redirect("/login.html" + suffix)
        if path == "/login.html" and logged_in:
            return HttpResponse.redirect("/" + suffix)
        if path == "/":
            path = "/index.html"
        full = os.path.normpath(os.path.join(self.static_dir, path.lstrip("/")))
        # 防止 /../../ 之類的路徑跑出 static 資料夾
        if not full.startswith(self.static_dir + os.sep) or not os.path.isfile(full):
            return HttpResponse.not_found()
        with open(full, "rb") as f:
            body = f.read()
        return HttpResponse("200 OK", body,
                            self.MIME.get(os.path.splitext(full)[1], "application/octet-stream"))


class WebSocketHandler:
    """/ws：檢查房號、來源與登入狀態，握手成功後這條連線就交給 PlayerSession"""

    # 保存登入與房間管理物件，供連線時查詢。
    def __init__(self, auth, rooms):
        self.auth = auth
        self.rooms = rooms

    # 驗證升級請求、房號和登入狀態，再讓使用者進入指定房間。
    def handle(self, conn, addr, req):
        """回傳 HttpResponse 代表拒絕連線；成功時會一直處理到連線結束，回傳 None"""
        if req.route != "/ws":
            return HttpResponse.not_found()
        # 每條 WebSocket 連線只屬於一個房間；省略房號就進公頻。
        codes = req.query.get("room")
        if codes is not None and (len(codes) != 1 or not Room.is_valid_code(codes[0])):
            return HttpResponse("400 Bad Request", b"room must be four digits")
        key = req.headers.get("sec-websocket-key")
        if not key:
            return HttpResponse("400 Bad Request", b"missing Sec-WebSocket-Key")
        # 瀏覽器連 WebSocket 會自動帶 Cookie，所以要檢查 Origin，
        # 否則別的網站可以偷用使用者的登入狀態連進來（Cross-Site WebSocket Hijacking）
        origin = req.headers.get("origin")
        if origin and urllib.parse.urlparse(origin).netloc != req.headers.get("host"):
            return HttpResponse("403 Forbidden", b"bad origin")
        user = self.auth.user_of(req.session_token)
        if not user:
            return HttpResponse("401 Unauthorized", b"login required")
        # 先驗證身份，再依房號取得房間並把連線交給點歌工作階段。
        ws = ServerWebSocket.accept(conn, addr, key, user)
        PlayerSession(ws, self.rooms.get(codes[0] if codes else None)).run()
        return None


class PlayerSession:
    """一位使用者在某個房間裡的連線：持續接收他的指令，交給 Room 處理"""

    # 保存使用者連線和房間，並設定各播放指令的處理方法。
    def __init__(self, ws, room):
        self.ws = ws
        self.room = room
        # 訊息種類 → 處理方法；要加新指令只要在這裡多一行、再寫一個方法
        self.handlers = {
            "add": self.on_add,
            "skip": self.on_skip,
            "ended": self.on_ended,
            "remove": self.on_remove,
            "top": self.on_top,
        }

    # 讓使用者加入房間並持續接收指令，連線結束時離開房間。
    def run(self):
        self.room.join(self.ws)
        try:
            while True:
                msg = self.ws.recv_json()
                if msg is None:
                    break
                self.dispatch(msg)
        except (OSError, ValueError) as e:   # 連線被重設、封包格式錯誤等
            log(f"{self.ws.addr} 連線結束：{e}")
        # 正常離線或收訊出錯都要清理房間名單，再依房間設定處理空房。
        finally:
            self.room.leave(self.ws)

    # 依訊息類型呼叫對應的播放操作。
    def dispatch(self, msg):
        kind = msg.get("type")
        handler = self.handlers.get(kind)
        if handler:
            handler(msg)
        else:
            self.error(f"未知的指令：{kind}")

    # 只對送出指令的使用者回傳錯誤訊息。
    def error(self, text):
        # 指令錯誤只回給送出指令的連線。
        self.ws.send_json({"type": "error", "text": text})

    # 解析使用者的 YouTube 網址，將有效歌曲加到所在房間。
    def on_add(self, msg):
        # 先限制輸入長度，再從各種 YouTube 網址取出影片 ID。
        vid = YouTube.parse_video_id(str(msg.get("url", ""))[:300])
        if not vid:
            self.error("看不懂這個連結，請貼上 YouTube 影片網址")
        elif self.room.add(vid, self.ws.user) is None:
            self.error(f"播放清單已滿（上限 {MAX_QUEUE} 首）")
        else:
            log(f"{self.ws.user} 點歌 {vid}")

    # 請房間切到下一首，成功後通知其他同房使用者。
    def on_skip(self, msg):
        finished = self.room.advance(msg.get("uid"))
        if finished:
            self.room.notice(f"{self.ws.user} 切掉了「{finished.title}」")

    # 收到影片播完或播放出錯的回報後，請房間換歌。
    def on_ended(self, msg):             # 瀏覽器回報播完（或影片無法播放）
        self.room.advance(msg.get("uid"))

    # 從目前房間的待播清單刪除指定歌曲。
    def on_remove(self, msg):
        self.room.remove(msg.get("uid"))

    # 將指定待播歌曲移到目前房間的清單最前面。
    def on_top(self, msg):
        self.room.move_top(msg.get("uid"))


# ====================================================================
# MusicServer：監聽、開執行緒、分派請求
# ====================================================================
class MusicServer:
    # 設定監聽位址，並建立登入、房間和請求處理物件。
    def __init__(self, host=HOST, port=PORT, static_dir=STATIC_DIR, users_file=USERS_FILE):
        self.host = host
        self.port = port
        # HTTP API、網頁與 WebSocket 共享同一個登入狀態管理物件。
        self.auth = Auth(users_file)
        self.rooms = RoomManager()
        self.api = ApiHandler(self.auth)
        self.static = StaticFileHandler(static_dir, self.auth)
        self.websocket = WebSocketHandler(self.auth, self.rooms)

    # 啟動 TCP 監聽和背景心跳，持續接收並分派新連線。
    def serve_forever(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(32)
        srv.settimeout(1.0)   # 讓 accept 每秒醒來一次，Windows 上才能用 Ctrl+C 結束
        threading.Thread(target=self._heartbeat_loop, daemon=True, name="Heartbeat").start()
        log(f"伺服器啟動：http://localhost:{self.port}  （區網：http://{self.lan_ip()}:{self.port}）")
        try:
            while True:
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
                conn.settimeout(None)
                # 每個連線在獨立執行緒處理，主執行緒可以繼續接新連線。
                threading.Thread(target=self._handle_client, args=(conn, addr), daemon=True,
                                 name=f"Client-{addr[0]}:{addr[1]}").start()
        except KeyboardInterrupt:
            log("伺服器關閉")
        finally:
            srv.close()

    # 定期要求房間管理物件檢查各房間的連線。
    def _heartbeat_loop(self):
        """在 Heartbeat 執行緒中執行：定時 ping，送不出去代表連線已斷"""
        while True:
            time.sleep(HEARTBEAT_SEC)
            self.rooms.ping_all()

    # 讀取單一連線的請求，交給對應處理器後清理連線。
    def _handle_client(self, conn, addr):
        """在 Client 執行緒中執行：讀一個請求，依種類交給對應的 Handler"""
        try:
            req = HttpRequest.read(conn)
            if not req:
                return
            # 先辨識連線升級，再將一般 HTTP 請求交給 API 或靜態網頁處理。
            if req.is_websocket:
                resp = self.websocket.handle(conn, addr, req)
            elif req.route.startswith("/api/"):
                resp = self.api.handle(req, addr)
            else:
                resp = self.static.handle(req)
            if resp:
                resp.send(conn)
        except OSError:
            pass
        finally:
            conn.close()

    # 取得可提供給同一區域網路使用者的本機 IP 位址。
    @staticmethod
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
    MusicServer().serve_forever()


if __name__ == "__main__":
    main()

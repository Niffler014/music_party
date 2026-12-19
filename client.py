# 組員：姓名1 學號1、姓名2 學號2、姓名3 學號3、姓名4 學號4
"""
YouTube 點歌系統 — 客戶端（命令列版）
網路概論專題：TCP Socket + 多執行緒 + WebSocket（依 RFC 6455 手刻，不使用第三方套件）

連線流程：
  1. 開一條 TCP 連線，送 HTTP POST /api/login（或 /api/register）登入，
     從回應的 Set-Cookie 取得 session token
  2. 再開一條 TCP 連線，送 HTTP Upgrade 請求（帶著 Cookie）完成 WebSocket 握手
  3. 之後雙方都在這條連線上用 WebSocket frame 傳 JSON 訊息

執行緒架構：
  MainThread  讀鍵盤輸入，把指令包成 JSON 送給伺服器
  Receiver    持續接收伺服器的廣播（播放清單、通知、錯誤），即時印在畫面上
兩條執行緒共用同一個 socket 與同一份播放清單狀態，分別用 Lock 保護。

用法：python client.py [伺服器 IP] [port] [四位房號]      （預設 127.0.0.1 8765）
"""
import base64
import getpass
import hashlib
import json
import os
import re
import socket
import struct
import sys
import threading
import webbrowser

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"   # RFC 6455 規定的固定字串，要和伺服器一致

# WebSocket opcode
OP_TEXT, OP_CLOSE, OP_PING, OP_PONG = 0x1, 0x8, 0x9, 0xA

HELP = """指令列表：
  add <網址>   點歌（貼上 YouTube 影片網址）
  ls           顯示正在播放的歌與待播清單
  skip         切掉正在播放的歌
  rm <編號>    從待播清單刪除第幾首
  top <編號>   把待播清單第幾首移到最前面
  web          用瀏覽器開啟播放器網頁（網頁需另外登入）
  help         顯示這份說明
  quit         離開"""

_print_lock = threading.Lock()


def show(text):
    """主執行緒印出指令結果。兩條執行緒都會印東西，加鎖避免字句交錯"""
    with _print_lock:
        print(text, flush=True)


def notify(text):
    """
    Receiver 執行緒印出伺服器推播的訊息。
    這時使用者可能正停在輸入提示「> 」，所以先用 \\r 回到行首蓋掉它，印完再補一個提示
    """
    with _print_lock:
        print(f"\r{text}\n> ", end="", flush=True)


# ====================================================================
# HTTP：登入 / 註冊
# ====================================================================
def http_request(host, port, method, path, body=b"", headers=None):
    """
    用原始 socket 送一個 HTTP 請求，回傳 (狀態碼, 標頭 dict, 內容)。
    伺服器回應完會主動關閉連線（Connection: close），所以一直收到對方關閉就是完整的回應
    """
    lines = [f"{method} {path} HTTP/1.1",
             f"Host: {host}:{port}",
             f"Content-Length: {len(body)}",
             "Connection: close"]
    for k, v in (headers or {}).items():
        lines.append(f"{k}: {v}")
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body

    with socket.create_connection((host, port), timeout=10) as s:
        s.sendall(request)
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    if not data:
        raise ConnectionError("伺服器沒有回應")

    # 回應格式：狀態列 \r\n 標頭... \r\n\r\n 內容
    head, _, resp_body = data.partition(b"\r\n\r\n")
    head_lines = head.decode("latin-1").split("\r\n")
    status = int(head_lines[0].split()[1])        # "HTTP/1.1 200 OK" → 200
    resp_headers = {}
    for line in head_lines[1:]:
        k, _, v = line.partition(":")
        resp_headers[k.strip().lower()] = v.strip()
    return status, resp_headers, resp_body


def parse_sid(headers):
    """從「Set-Cookie: sid=<token>; Path=/; ...」取出 token"""
    first = headers.get("set-cookie", "").split(";")[0]
    k, _, v = first.partition("=")
    return v if k.strip() == "sid" and v else None


def ask_password(prompt):
    """在命令提示字元輸入密碼時不顯示在畫面上；若輸入是從檔案導入的（測試用）就改用一般 input"""
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    return input(prompt)


def login(host, port):
    """讓使用者選擇登入或註冊，成功回傳 (帳號, token)，失敗就重來"""
    while True:
        choice = input("1) 登入  2) 註冊新帳號  請選擇：").strip()
        if choice not in ("1", "2"):
            continue
        username = input("帳號：").strip()
        password = ask_password("密碼：")
        route = "/api/login" if choice == "1" else "/api/register"   # 註冊成功伺服器會直接幫你登入
        body = json.dumps({"username": username, "password": password}).encode("utf-8")
        status, headers, resp = http_request(host, port, "POST", route, body,
                                             {"Content-Type": "application/json"})
        try:
            data = json.loads(resp.decode("utf-8") or "{}")
        except ValueError:
            data = {}
        token = parse_sid(headers)
        if status == 200 and token:
            user = data.get("user", username)
            show(f"登入成功，歡迎 {user}！")
            return user, token
        show("失敗：" + data.get("error", f"HTTP {status}"))


# ====================================================================
# WebSocket：握手與 frame 的編碼 / 解碼（客戶端版本）
# ====================================================================
class WSClient:
    def __init__(self, host, port, token, room_code=None):
        self.sock = socket.create_connection((host, port), timeout=10)
        self.buf = b""                      # 已經收到、但還沒處理的位元組
        self.send_lock = threading.Lock()   # 主執行緒送指令、Receiver 回 pong，可能同時送
        self.closed = False
        # WebSocket 和 web 指令共用房號，讓瀏覽器打開同一間。
        self.room_query = f"?room={room_code}" if room_code is not None else ""
        self._handshake(host, port, token)
        self.sock.settimeout(None)          # 握手完成後改回一直等，Receiver 會長時間等待訊息

    def _handshake(self, host, port, token):
        """
        送出 Upgrade 請求，伺服器要回 101 和
        Sec-WebSocket-Accept = base64( SHA1( key + GUID ) )，我們自己算一遍來驗證
        """
        key = base64.b64encode(os.urandom(16)).decode()   # 每次握手用隨機的 16 bytes
        request = (f"GET /ws{self.room_query} HTTP/1.1\r\n"
                   f"Host: {host}:{port}\r\n"
                   "Upgrade: websocket\r\n"
                   "Connection: Upgrade\r\n"
                   f"Sec-WebSocket-Key: {key}\r\n"
                   "Sec-WebSocket-Version: 13\r\n"
                   f"Cookie: sid={token}\r\n\r\n")   # 伺服器靠這個 Cookie 知道我們是誰
        self.sock.sendall(request.encode("utf-8"))

        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(1024)
            if not chunk:
                raise ConnectionError("伺服器關閉了連線")
            self.buf += chunk
        # 標頭後面可能已經接著伺服器送來的第一個 frame，留在 buf 裡之後再處理
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        if lines[0].split()[1:2] != ["101"]:
            raise ConnectionError("WebSocket 握手失敗：" + lines[0])
        headers = {}
        for line in lines[1:]:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
        expected = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        if headers.get("sec-websocket-accept") != expected:
            raise ConnectionError("伺服器回傳的 Sec-WebSocket-Accept 不正確")

    def _recv_exact(self, n):
        """剛好收 n 個位元組（TCP 是位元組串流，一次 recv 不一定收得完）"""
        while len(self.buf) < n:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("伺服器關閉了連線")
            self.buf += chunk
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def recv_frame(self):
        """
        Frame 格式：
          byte0: FIN(1) RSV(3) opcode(4)
          byte1: MASK(1) payload長度(7)   126 → 後面 2 bytes 是長度，127 → 後面 8 bytes
          [遮罩金鑰 4 bytes]  伺服器送來的 frame 不會有遮罩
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
        mask = self._recv_exact(4) if masked else b""
        payload = self._recv_exact(length)
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return fin, opcode, payload

    def recv_message(self):
        """收一則完整文字訊息（處理分段與控制 frame）；伺服器要關閉時回傳 None"""
        parts = []
        while True:
            fin, opcode, payload = self.recv_frame()
            if opcode == OP_CLOSE:
                return None
            if opcode == OP_PING:              # 伺服器的心跳，回 pong 表示還活著
                self.send_frame(OP_PONG, payload)
                continue
            if opcode == OP_PONG:
                continue
            parts.append(payload)
            if fin:
                return b"".join(parts).decode("utf-8")

    def send_frame(self, opcode, payload=b""):
        """RFC 6455 規定客戶端送出的 frame 一定要用隨機 4 bytes 遮罩"""
        mask = os.urandom(4)
        n = len(payload)
        header = bytes([0x80 | opcode])        # FIN=1，一個 frame 就是完整訊息
        if n < 126:
            header += bytes([0x80 | n])        # 最高位元 1 = 有遮罩
        elif n < 65536:
            header += bytes([0x80 | 126]) + struct.pack("!H", n)
        else:
            header += bytes([0x80 | 127]) + struct.pack("!Q", n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        with self.send_lock:
            if self.closed:
                return False
            try:
                self.sock.sendall(header + mask + masked)
                return True
            except OSError:
                self.closed = True
                return False

    def send_json(self, obj):
        return self.send_frame(OP_TEXT, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def close(self):
        """送出 close frame（狀態碼 1000 = 正常關閉），再關掉 socket"""
        self.send_frame(OP_CLOSE, struct.pack("!H", 1000))
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)   # 讓 Receiver 卡住的 recv 立刻返回
        except OSError:
            pass
        self.sock.close()


# ====================================================================
# App：兩條執行緒共用的狀態與指令處理
# ====================================================================
class App:
    def __init__(self, host, port, user, ws):
        self.host = host
        self.port = port
        self.user = user
        self.ws = ws
        self.state_lock = threading.Lock()
        self.state = None          # 伺服器最新廣播的播放清單狀態
        self.playing_uid = None    # 目前播放的歌的 uid，用來判斷「換歌了」
        self.running = True

    # ---------- Receiver 執行緒 ----------
    def receive_loop(self):
        """在 Receiver 執行緒中執行：一直等伺服器送訊息過來"""
        try:
            while True:
                text = self.ws.recv_message()
                if text is None:
                    break
                try:
                    msg = json.loads(text)
                except ValueError:
                    continue
                if isinstance(msg, dict):
                    self.on_message(msg)
        except (OSError, ValueError):      # 連線被重設、資料格式錯誤等
            pass
        if self.running:                   # 不是使用者自己輸入 quit 的話，提醒一下
            self.running = False
            notify("[系統] 和伺服器的連線中斷了，按 Enter 結束程式")

    def on_message(self, msg):
        kind = msg.get("type")
        if kind == "state":
            cur = msg.get("current")
            new_uid = cur["uid"] if cur else None
            with self.state_lock:
                first = self.state is None
                changed = new_uid != self.playing_uid
                self.state = msg
                self.playing_uid = new_uid
            if first:                      # 剛連上時印一次完整清單
                notify(self.format_state())
            elif changed:
                notify(f"[播放] 現在播放：{cur['title']}（{cur['by']} 點的）"
                       if cur else "[播放] 播放清單已經播完了")
        elif kind == "notice":
            notify(f"[通知] {msg.get('text')}")
        elif kind == "error":
            notify(f"[錯誤] {msg.get('text')}")

    # ---------- 主執行緒 ----------
    def format_state(self):
        with self.state_lock:
            st = self.state
        if not st:
            return "還沒收到伺服器的資料"
        lines = [f"===== 播放清單（線上 {st.get('online', 0)} 人）====="]
        cur = st.get("current")
        lines.append(f"正在播放：{cur['title']}（{cur['by']}）" if cur else "正在播放：（無）")
        queue = st.get("queue", [])
        if not queue:
            lines.append("待播清單：（空的）")
        for i, song in enumerate(queue, 1):
            lines.append(f"  {i:>2}. {song['title']}（{song['by']}）")
        return "\n".join(lines)

    def queue_song(self, index_text):
        """使用者輸入的是清單上的編號（1, 2, 3…），找出對應的歌（裡面有伺服器認得的 uid）"""
        try:
            i = int(index_text)
        except ValueError:
            return None
        with self.state_lock:
            queue = self.state.get("queue", []) if self.state else []
        return queue[i - 1] if 1 <= i <= len(queue) else None

    def run_command(self, line):
        """處理使用者輸入的一行指令；回傳 False 代表要結束程式"""
        cmd, _, arg = line.strip().partition(" ")
        cmd, arg = cmd.lower(), arg.strip()
        if not cmd:
            return True
        if cmd in ("q", "quit", "exit"):
            return False
        if cmd in ("h", "help", "?"):
            show(HELP)
        elif cmd == "ls":
            show(self.format_state())
        elif cmd == "add":
            if arg:
                self.ws.send_json({"type": "add", "url": arg})
            else:
                show("用法：add <YouTube 網址>")
        elif cmd == "skip":
            with self.state_lock:
                uid = self.playing_uid
            if uid is None:
                show("目前沒有在播放的歌")
            else:
                self.ws.send_json({"type": "skip", "uid": uid})
        elif cmd in ("rm", "top"):
            song = self.queue_song(arg)
            if song is None:
                show(f"用法：{cmd} <待播清單編號>，可以先用 ls 查編號")
            elif cmd == "rm":
                self.ws.send_json({"type": "remove", "uid": song["uid"]})
                show(f"已刪除「{song['title']}」")
            else:
                self.ws.send_json({"type": "top", "uid": song["uid"]})
                show(f"已把「{song['title']}」移到最前面")
        elif cmd == "web":
            url = f"http://{self.host}:{self.port}/{self.ws.room_query}"
            webbrowser.open(url)
            show(f"已用瀏覽器開啟 {url}")
        else:
            show(f"不認得「{cmd}」，輸入 help 看指令列表")
        return True


def main():
    sys.stdout.reconfigure(errors="replace")   # 影片標題有 emoji 時 Windows 主控台不會出錯
    host = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_HOST
    port = int(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_PORT
    room_code = sys.argv[3] if len(sys.argv) > 3 else None
    if room_code is not None and not re.fullmatch("[0-9]{4}", room_code):
        show("房號必須是四位數字，例如 0042")
        return
    room_name = f"房間 {room_code}" if room_code is not None else "公頻"
    show(f"YouTube 點歌系統 — {room_name}（伺服器 {host}:{port}）")

    try:
        user, token = login(host, port)
        ws = WSClient(host, port, token, room_code)
    except OSError as e:                       # 包含連不上、被拒絕、握手失敗
        show(f"連不上伺服器：{e}")
        return
    except (EOFError, KeyboardInterrupt):
        return

    app = App(host, port, user, ws)
    threading.Thread(target=app.receive_loop, daemon=True, name="Receiver").start()
    show(HELP)
    try:
        while app.running:
            line = input("> ")
            if not app.running or not app.run_command(line):
                break
    except (EOFError, KeyboardInterrupt):
        pass
    app.running = False
    ws.close()
    show("\n已離線，再見！")


if __name__ == "__main__":
    main()

# 組員：姓名1 學號1、姓名2 學號2、姓名3 學號3、姓名4 學號4
"""
YouTube 點歌系統 — 客戶端（命令列版）
網路概論專題：TCP Socket + 多執行緒 + WebSocket（依 RFC 6455 手刻，不使用第三方套件）

連線流程：
  1. 開一條 TCP 連線，送 HTTP POST /api/login（或 /api/register）登入，
     從回應的 Set-Cookie 取得 session token
  2. 再開一條 TCP 連線，送 HTTP Upgrade 請求（帶著 Cookie）完成 WebSocket 握手
  3. 之後雙方都在這條連線上用 WebSocket frame 傳 JSON 訊息

類別一覽：
  Console          印字到畫面（兩條執行緒都會印，以 Lock 避免字句交錯）
  HttpClient       用原始 socket 送 HTTP 請求
  LoginPrompt      讓使用者選擇登入或註冊，取得 session token
  ClientWebSocket  客戶端的 WebSocket（繼承 ws_common.WebSocketConnection）
  Playlist         伺服器廣播的播放清單狀態，兩條執行緒共用，以 Lock 保護
  MusicClient      程式本體：Receiver 執行緒收訊息、主執行緒處理指令

執行緒架構：
  MainThread  讀鍵盤輸入，把指令包成 JSON 送給伺服器
  Receiver    持續接收伺服器的廣播（播放清單、通知、錯誤），即時印在畫面上
兩條執行緒共用同一個 socket 與同一份播放清單狀態，分別用 Lock 保護。

用法：python client.py [伺服器 IP] [port] [四位房號]      （預設 127.0.0.1 8765）
"""
import base64
import getpass
import json
import os
import re
import socket
import struct
import sys
import threading
import webbrowser

from ws_common import WebSocketConnection, OP_CLOSE, accept_key

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
ROOM_CODE_RE = re.compile("[0-9]{4}")


class Console:
    _lock = threading.Lock()

    @classmethod
    def show(cls, text):
        """主執行緒印出指令結果。兩條執行緒都會印東西，加鎖避免字句交錯"""
        with cls._lock:
            print(text, flush=True)

    @classmethod
    def notify(cls, text):
        """
        Receiver 執行緒印出伺服器推播的訊息。
        這時使用者可能正停在輸入提示「> 」，所以先用 \\r 回到行首蓋掉它，印完再補一個提示
        """
        with cls._lock:
            print(f"\r{text}\n> ", end="", flush=True)


# ====================================================================
# HTTP：登入 / 註冊
# ====================================================================
class HttpClient:
    def __init__(self, host, port):
        self.host = host
        self.port = port

    def request(self, method, path, body=b"", headers=None):
        """
        用原始 socket 送一個 HTTP 請求，回傳 (狀態碼, 標頭 dict, 內容)。
        伺服器回應完會主動關閉連線（Connection: close），所以一直收到對方關閉就是完整的回應
        """
        lines = [f"{method} {path} HTTP/1.1",
                 f"Host: {self.host}:{self.port}",
                 f"Content-Length: {len(body)}",
                 "Connection: close"]
        for k, v in (headers or {}).items():
            lines.append(f"{k}: {v}")
        request = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body

        with socket.create_connection((self.host, self.port), timeout=10) as s:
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

    def post_json(self, path, obj):
        body = json.dumps(obj).encode("utf-8")
        return self.request("POST", path, body, {"Content-Type": "application/json"})


class LoginPrompt:
    def __init__(self, http):
        self.http = http

    @staticmethod
    def parse_sid(headers):
        """從「Set-Cookie: sid=<token>; Path=/; ...」取出 token"""
        first = headers.get("set-cookie", "").split(";")[0]
        k, _, v = first.partition("=")
        return v if k.strip() == "sid" and v else None

    @staticmethod
    def ask_password(prompt):
        """在命令提示字元輸入密碼時不顯示在畫面上；若輸入是從檔案導入的（測試用）就改用一般 input"""
        if sys.stdin.isatty():
            return getpass.getpass(prompt)
        return input(prompt)

    def run(self):
        """讓使用者選擇登入或註冊，成功回傳 (帳號, token)，失敗就重來"""
        while True:
            choice = input("1) 登入  2) 註冊新帳號  請選擇：").strip()
            if choice not in ("1", "2"):
                continue
            username = input("帳號：").strip()
            password = self.ask_password("密碼：")
            route = "/api/login" if choice == "1" else "/api/register"   # 註冊成功伺服器會直接幫你登入
            status, headers, resp = self.http.post_json(
                route, {"username": username, "password": password})
            try:
                data = json.loads(resp.decode("utf-8") or "{}")
            except ValueError:
                data = {}
            token = self.parse_sid(headers)
            if status == 200 and token:
                user = data.get("user", username)
                Console.show(f"登入成功，歡迎 {user}！")
                return user, token
            Console.show("失敗：" + data.get("error", f"HTTP {status}"))


# ====================================================================
# WebSocket（客戶端）
# ====================================================================
class ClientWebSocket(WebSocketConnection):
    """客戶端的 WebSocket：RFC 6455 規定客戶端送出的 frame 一定要用隨機 4 bytes 遮罩"""
    MASK_OUTGOING = True

    @classmethod
    def connect(cls, host, port, token, room_query=""):
        """
        開 TCP 連線並送出 Upgrade 請求，伺服器要回 101 和
        Sec-WebSocket-Accept = base64( SHA1( key + GUID ) )，我們自己算一遍來驗證
        """
        sock = socket.create_connection((host, port), timeout=10)
        try:
            key = base64.b64encode(os.urandom(16)).decode()   # 每次握手用隨機的 16 bytes
            request = (f"GET /ws{room_query} HTTP/1.1\r\n"
                       f"Host: {host}:{port}\r\n"
                       "Upgrade: websocket\r\n"
                       "Connection: Upgrade\r\n"
                       f"Sec-WebSocket-Key: {key}\r\n"
                       "Sec-WebSocket-Version: 13\r\n"
                       f"Cookie: sid={token}\r\n\r\n")   # 伺服器靠這個 Cookie 知道我們是誰
            sock.sendall(request.encode("utf-8"))

            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(1024)
                if not chunk:
                    raise ConnectionError("伺服器關閉了連線")
                buf += chunk
            # 標頭後面可能已經接著伺服器送來的第一個 frame，交給物件之後再處理
            head, leftover = buf.split(b"\r\n\r\n", 1)
            lines = head.decode("latin-1").split("\r\n")
            if lines[0].split()[1:2] != ["101"]:
                raise ConnectionError("WebSocket 握手失敗：" + lines[0])
            headers = {}
            for line in lines[1:]:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()
            if headers.get("sec-websocket-accept") != accept_key(key):
                raise ConnectionError("伺服器回傳的 Sec-WebSocket-Accept 不正確")
        except BaseException:
            sock.close()
            raise
        sock.settimeout(None)          # 握手完成後改回一直等，Receiver 會長時間等待訊息
        return cls(sock, leftover)

    def close(self):
        """送出 close frame（狀態碼 1000 = 正常關閉），再關掉 socket"""
        self.send_frame(OP_CLOSE, struct.pack("!H", 1000))
        self.mark_closed()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)   # 讓 Receiver 卡住的 recv 立刻返回
        except OSError:
            pass
        self.sock.close()


# ====================================================================
# Playlist：兩條執行緒共用的播放清單狀態
# ====================================================================
class Playlist:
    def __init__(self):
        self.lock = threading.Lock()
        self.state = None          # 伺服器最新廣播的播放清單狀態
        self.playing_uid = None    # 目前播放的歌的 uid，用來判斷「換歌了」

    def update(self, msg):
        """存下新的狀態，回傳 (是不是第一次收到, 正在播的歌有沒有換)"""
        cur = msg.get("current")
        new_uid = cur["uid"] if cur else None
        with self.lock:
            first = self.state is None
            changed = new_uid != self.playing_uid
            self.state = msg
            self.playing_uid = new_uid
        return first, changed

    def current_uid(self):
        with self.lock:
            return self.playing_uid

    def song_at(self, index_text):
        """使用者輸入的是清單上的編號（1, 2, 3…），找出對應的歌（裡面有伺服器認得的 uid）"""
        try:
            i = int(index_text)
        except ValueError:
            return None
        with self.lock:
            queue = self.state.get("queue", []) if self.state else []
        return queue[i - 1] if 1 <= i <= len(queue) else None

    def format(self):
        with self.lock:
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


# ====================================================================
# MusicClient：程式本體
# ====================================================================
class MusicClient:
    HELP = """指令列表：
  add <網址>   點歌（貼上 YouTube 影片網址）
  ls           顯示正在播放的歌與待播清單
  skip         切掉正在播放的歌
  rm <編號>    從待播清單刪除第幾首
  top <編號>   把待播清單第幾首移到最前面
  web          用瀏覽器開啟播放器網頁（網頁需另外登入）
  help         顯示這份說明
  quit         離開"""

    def __init__(self, host, port, room_code=None):
        self.host = host
        self.port = port
        self.room_code = room_code
        # WebSocket 和 web 指令共用房號，讓瀏覽器打開同一間。
        self.room_query = f"?room={room_code}" if room_code is not None else ""
        self.user = None
        self.ws = None
        self.playlist = Playlist()
        self.running = False
        # 指令 → 處理方法；要加新指令只要在這裡多一行、再寫一個方法
        self.commands = {}
        for names, method in ((("h", "help", "?"), self.cmd_help),
                              (("ls",), self.cmd_ls),
                              (("add",), self.cmd_add),
                              (("skip",), self.cmd_skip),
                              (("rm",), self.cmd_rm),
                              (("top",), self.cmd_top),
                              (("web",), self.cmd_web)):
            for name in names:
                self.commands[name] = method

    @property
    def room_name(self):
        return f"房間 {self.room_code}" if self.room_code is not None else "公頻"

    def run(self):
        Console.show(f"YouTube 點歌系統 — {self.room_name}（伺服器 {self.host}:{self.port}）")
        try:
            self.user, token = LoginPrompt(HttpClient(self.host, self.port)).run()
            self.ws = ClientWebSocket.connect(self.host, self.port, token, self.room_query)
        except OSError as e:                       # 包含連不上、被拒絕、握手失敗
            Console.show(f"連不上伺服器：{e}")
            return
        except (EOFError, KeyboardInterrupt):
            return

        self.running = True
        threading.Thread(target=self.receive_loop, daemon=True, name="Receiver").start()
        Console.show(self.HELP)
        try:
            while self.running:
                line = input("> ")
                if not self.running or not self.run_command(line):
                    break
        except (EOFError, KeyboardInterrupt):
            pass
        self.running = False
        self.ws.close()
        Console.show("\n已離線，再見！")

    # ---------- Receiver 執行緒 ----------
    def receive_loop(self):
        """在 Receiver 執行緒中執行：一直等伺服器送訊息過來"""
        try:
            while True:
                msg = self.ws.recv_json()
                if msg is None:
                    break
                self.on_message(msg)
        except (OSError, ValueError):      # 連線被重設、資料格式錯誤等
            pass
        if self.running:                   # 不是使用者自己輸入 quit 的話，提醒一下
            self.running = False
            Console.notify("[系統] 和伺服器的連線中斷了，按 Enter 結束程式")

    def on_message(self, msg):
        kind = msg.get("type")
        if kind == "state":
            first, changed = self.playlist.update(msg)
            cur = msg.get("current")
            if first:                      # 剛連上時印一次完整清單
                Console.notify(self.playlist.format())
            elif changed:
                Console.notify(f"[播放] 現在播放：{cur['title']}（{cur['by']} 點的）"
                               if cur else "[播放] 播放清單已經播完了")
        elif kind == "notice":
            Console.notify(f"[通知] {msg.get('text')}")
        elif kind == "error":
            Console.notify(f"[錯誤] {msg.get('text')}")

    # ---------- 主執行緒：指令 ----------
    def run_command(self, line):
        """處理使用者輸入的一行指令；回傳 False 代表要結束程式"""
        cmd, _, arg = line.strip().partition(" ")
        cmd, arg = cmd.lower(), arg.strip()
        if not cmd:
            return True
        if cmd in ("q", "quit", "exit"):
            return False
        handler = self.commands.get(cmd)
        if handler:
            handler(arg)
        else:
            Console.show(f"不認得「{cmd}」，輸入 help 看指令列表")
        return True

    def cmd_help(self, arg):
        Console.show(self.HELP)

    def cmd_ls(self, arg):
        Console.show(self.playlist.format())

    def cmd_add(self, arg):
        if arg:
            self.ws.send_json({"type": "add", "url": arg})
        else:
            Console.show("用法：add <YouTube 網址>")

    def cmd_skip(self, arg):
        uid = self.playlist.current_uid()
        if uid is None:
            Console.show("目前沒有在播放的歌")
        else:
            self.ws.send_json({"type": "skip", "uid": uid})

    def _queue_song_or_usage(self, cmd, arg):
        song = self.playlist.song_at(arg)
        if song is None:
            Console.show(f"用法：{cmd} <待播清單編號>，可以先用 ls 查編號")
        return song

    def cmd_rm(self, arg):
        song = self._queue_song_or_usage("rm", arg)
        if song:
            self.ws.send_json({"type": "remove", "uid": song["uid"]})
            Console.show(f"已刪除「{song['title']}」")

    def cmd_top(self, arg):
        song = self._queue_song_or_usage("top", arg)
        if song:
            self.ws.send_json({"type": "top", "uid": song["uid"]})
            Console.show(f"已把「{song['title']}」移到最前面")

    def cmd_web(self, arg):
        url = f"http://{self.host}:{self.port}/{self.room_query}"
        webbrowser.open(url)
        Console.show(f"已用瀏覽器開啟 {url}")


def main():
    sys.stdout.reconfigure(errors="replace")   # 影片標題有 emoji 時 Windows 主控台不會出錯
    host = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_HOST
    port = int(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_PORT
    room_code = sys.argv[3] if len(sys.argv) > 3 else None
    if room_code is not None and not ROOM_CODE_RE.fullmatch(room_code):
        Console.show("房號必須是四位數字，例如 0042")
        return
    MusicClient(host, port, room_code).run()


if __name__ == "__main__":
    main()

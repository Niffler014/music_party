# 組員：413262158 郭川聖、413262419 戴揚哲、413262421 林敬庭、413262342 張嘉原
"""
WebSocket 協定的共用部分（依 RFC 6455 手刻，不使用第三方套件）
server.py 和 client.py 都會 import 這個檔案。

類別關係（繼承）：
  WebSocketConnection          frame 的編碼 / 解碼、分段訊息、ping/pong、close
    ├─ ServerWebSocket         （server.py）伺服器端：送出的 frame 不加遮罩
    └─ ClientWebSocket         （client.py）客戶端：送出的 frame 一定要加遮罩
兩端只差在「握手方式」和「要不要遮罩」，其餘收送邏輯都寫在父類別，只寫一次。
"""
import base64
import hashlib
import json
import os
import struct
import threading

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"   # RFC 6455 規定的固定字串

# WebSocket opcode
OP_TEXT, OP_CLOSE, OP_PING, OP_PONG = 0x1, 0x8, 0x9, 0xA


def accept_key(key):
    """握手用：Sec-WebSocket-Accept = base64( SHA1( key + GUID ) )，兩端都要算"""
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()


class WebSocketConnection:
    """
    一條已完成握手的 WebSocket 連線。子類別只需要設定 MASK_OUTGOING，
    並各自提供建立連線（握手）的方法。
    """
    MASK_OUTGOING = False   # 子類別覆寫：客戶端送出的 frame 必須遮罩
    MAX_FRAME = None        # 子類別覆寫：單一 frame 最大長度，None 代表不限制

    # 保存已連線的 socket 和握手剩餘資料，初始化收送狀態。
    def __init__(self, sock, leftover=b""):
        self.sock = sock
        self.buf = leftover                 # 已經收到、但還沒處理的位元組
        # 同一條連線可能同時被多條執行緒送資料（廣播、心跳、回 pong），
        # 不加鎖的話兩個 frame 的位元組可能交錯，對方就會斷線
        self.send_lock = threading.Lock()
        self.closed = False

    # ---------- 接收 ----------
    # 從接收緩衝區和 socket 讀出指定數量的位元組。
    def _recv_exact(self, n):
        """剛好收 n 個位元組（TCP 是位元組串流，一次 recv 不一定收得完）"""
        while len(self.buf) < n:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("對方關閉了連線")
            self.buf += chunk
        # 取走本次需要的資料，超前讀入的位元組留給下一次解析。
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    # 解析一個 WebSocket frame 的標頭與資料，必要時解除遮罩。
    def recv_frame(self):
        """
        Frame 格式：
          byte0: FIN(1) RSV(3) opcode(4)
          byte1: MASK(1) payload長度(7)   126 → 後面 2 bytes 是長度，127 → 後面 8 bytes
          [遮罩金鑰 4 bytes]  客戶端送來的 frame 一定有遮罩，伺服器送來的沒有
          payload
        """
        b0, b1 = self._recv_exact(2)
        # 最高位元用來判斷這是不是訊息的最後一段，低四位則是 frame 類型。
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._recv_exact(8))[0]
        # 先檢查宣告長度，再讀入本文，避免為超過上限的 frame 繼續收資料。
        if self.MAX_FRAME is not None and length > self.MAX_FRAME:
            raise ValueError("frame 太大")
        mask = self._recv_exact(4) if masked else b""
        payload = self._recv_exact(length)
        if masked:
            payload = self._apply_mask(payload, mask)
        return fin, opcode, payload

    # 組合分段的文字訊息，並處理中途收到的控制訊息。
    def recv_message(self):
        """收一則完整文字訊息（處理分段與控制 frame）；對方要關閉時回傳 None"""
        parts = []
        while True:
            fin, opcode, payload = self.recv_frame()
            if opcode == OP_CLOSE:
                self.send_frame(OP_CLOSE, payload[:2])   # 回應關閉
                return None
            if opcode == OP_PING:                        # 對方的心跳，回 pong 表示還活著
                self.send_frame(OP_PONG, payload)
                continue
            if opcode == OP_PONG:
                continue
            # 控制訊息可穿插在資料段之間；只有資料段會併入最後的文字訊息。
            parts.append(payload)
            # 收到最後一段後才解 UTF-8，因為一個中文字可能剛好被切成兩段。
            if fin:
                return b"".join(parts).decode("utf-8")

    # 持續讀取文字訊息，直到收到 JSON 物件或連線關閉。
    def recv_json(self):
        """收一則 JSON 物件；格式不對的訊息直接略過。對方關閉時回傳 None"""
        while True:
            text = self.recv_message()
            if text is None:
                return None
            try:
                msg = json.loads(text)
            except ValueError:
                continue
            # 點歌指令與房間狀態都使用 JSON 物件，其他 JSON 值略過。
            if isinstance(msg, dict):
                return msg

    # ---------- 傳送 ----------
    # 用四個遮罩位元組覆蓋或還原 frame 的資料。
    @staticmethod
    def _apply_mask(data, mask):
        # 四個遮罩位元組循環使用，重複套用同一遮罩即可還原資料。
        return bytes(b ^ mask[i % 4] for i, b in enumerate(data))

    # 按 WebSocket 格式編碼並送出單一 frame。
    def send_frame(self, opcode, payload=b""):
        """FIN=1，一個 frame 就是完整訊息；要不要遮罩由子類別的 MASK_OUTGOING 決定"""
        n = len(payload)
        mask_bit = 0x80 if self.MASK_OUTGOING else 0
        header = bytes([0x80 | opcode])
        # 短訊息直接把長度放在標頭；較長的訊息用額外的 2 或 8 個位元組。
        if n < 126:
            header += bytes([mask_bit | n])
        elif n < 65536:
            header += bytes([mask_bit | 126]) + struct.pack("!H", n)
        else:
            header += bytes([mask_bit | 127]) + struct.pack("!Q", n)
        if self.MASK_OUTGOING:
            mask = os.urandom(4)            # 每個 frame 用新的隨機 4 bytes 遮罩
            header += mask
            payload = self._apply_mask(payload, mask)
        # 將完整標頭與資料作為一次送出操作，避免與其他執行緒的 frame 交錯。
        with self.send_lock:
            if self.closed:
                return False
            try:
                self.sock.sendall(header + payload)
                return True
            except OSError:
                self.closed = True
                return False

    # 將物件轉成 JSON 文字，透過 WebSocket 傳送。
    def send_json(self, obj):
        return self.send_frame(OP_TEXT, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    # 傳送一個心跳 frame 以協助檢查連線。
    def ping(self):
        return self.send_frame(OP_PING, b"hb")

    # 標記連線已關閉，讓後續傳送操作停止。
    def mark_closed(self):
        self.closed = True

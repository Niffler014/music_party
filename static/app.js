// YouTube 點歌台 — 前端
// 透過 WebSocket 和伺服器溝通；伺服器會把完整的 state 廣播給同一房間的人
//
// 類別一覽：
//   Room        從網址讀取房號
//   Toaster     右下角的提示訊息
//   Connection  WebSocket 連線，斷線時自動重連
//   Player      包住 YouTube 播放器，依房間狀態切歌、同步進度
//   QueueView   畫出正在播放與播放清單
//   App         把上面的物件組起來，保存房間狀態，處理按鈕事件
const $ = (s) => document.querySelector(s);

class Room {
  // 從網址取得有效房號，並組出連線會使用的查詢字串。
  constructor(search) {
    // 從網址讀取房號，讓重新整理和斷線重連都回到同一間。
    const codes = new URLSearchParams(search).getAll('room');
    // 只接受單一合法房號；沒有有效房號時使用公頻。
    this.code = codes.length === 1 && /^[0-9]{4}$/.test(codes[0]) ? codes[0] : '';
    this.query = this.code ? `?room=${this.code}` : '';
  }

  // 回傳顯示用的公頻或房間名稱。
  get name() {
    return this.code ? `房間 ${this.code}` : '公頻';
  }
}

class Toaster {
  // 保存放置通知的網頁容器。
  constructor(container) {
    this.container = container;
  }

  // 在頁面顯示一則短暫的普通提示或錯誤訊息。
  show(text, isError = false) {
    const el = document.createElement('div');
    el.className = 'toast' + (isError ? ' err' : '');
    // 把伺服器傳來的提示當純文字顯示，讓標記文字維持原樣。
    el.textContent = text;
    this.container.append(el);
    setTimeout(() => el.remove(), 3000);
  }
}

class Connection {
  // 保存應用程式參照，並初始化 WebSocket 欄位。
  constructor(app) {
    this.app = app;
    this.ws = null;
  }

  // 連到目前房間，接收伺服器訊息並安排斷線重連。
  connect() {
    const app = this.app;
    if (app.leavingPage) return;
    // 加密頁面使用 wss，一般 HTTP 頁面使用 ws。
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    this.ws = new WebSocket(`${proto}://${location.host}/ws${app.room.query}`);
    this.ws.onopen = () => this.setStatus(true);
    this.ws.onclose = async () => {
      if (app.leavingPage) return;
      this.setStatus(false);
      // 斷線後讓播放器停止使用舊狀態，重連再以伺服器的進度為準。
      app.setState(null);
      // 可能是登入過期（或伺服器重開），先確認還有登入再重連
      if (await app.checkLogin()) setTimeout(() => this.connect(), 2000);
    };
    this.ws.onmessage = (e) => {
      if (!app.leavingPage) app.onMessage(JSON.parse(e.data));
    };
  }

  // 在連線可用時把操作轉成 JSON 傳給伺服器。
  send(obj) {
    if (this.app.leavingPage) return;
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(obj));   // 不用帶名字，伺服器知道你是誰
    } else {
      this.app.toaster.show('尚未連上伺服器', true);
    }
  }

  // 關閉目前的 WebSocket 連線。
  close() {
    if (this.ws) this.ws.close();
  }

  // 更新畫面上的連線狀態提示。
  setStatus(on) {
    const el = $('#status');
    el.className = 'status ' + (on ? 'on' : 'off');
    el.textContent = on ? '已連線' : '重新連線中…';
  }
}

class Player {
  // 保存播放器狀態和手動續播按鈕。
  constructor(app) {
    this.app = app;
    this.yt = null;
    this.ready = false;
    this.loadedUid = null;   // 目前播放器載入的是哪一首（uid）
    this.resumeButton = $('#resume-room');
  }

  // iframe_api 載入完成後呼叫（見檔案最後的 window.onYouTubeIframeAPIReady）
  // 建立 YouTube 播放器，綁定播完、錯誤及自動播放事件。
  init() {
    const app = this.app;
    this.yt = new YT.Player('player', {
      playerVars: { autoplay: 1, playsinline: 1, rel: 0 },
      events: {
        onReady: () => { this.ready = true; this.sync(); },
        onAutoplayBlocked: () => {
          // 瀏覽器如果擋了自動播放，讓使用者手動從房間最新進度開始。
          if (!app.leavingPage && app.state?.current) this.resumeButton.hidden = false;
        },
        onStateChange: (e) => {
          if (app.leavingPage || this.loadedUid === null) return;
          if (e.data === YT.PlayerState.PLAYING) this.resumeButton.hidden = true;
          if (e.data === YT.PlayerState.ENDED) app.reportEnded(this.loadedUid);
        },
        onError: () => {
          if (app.leavingPage || this.loadedUid === null) return;
          app.toaster.show('這部影片無法嵌入播放，自動跳過', true);
          app.reportEnded(this.loadedUid);
        },
      },
    });
  }

  // 依房間狀態停止影片，或從房間目前進度載入歌曲。
  sync(resume = false) {
    const app = this.app;
    if (!this.ready || app.leavingPage) return;
    const cur = app.state?.current;
    $('#idle').classList.toggle('hidden', !!cur);
    if (!cur) {
      const hadVideo = this.loadedUid !== null;
      // 先清掉目前歌曲的 uid，播放器停止時觸發的事件就不會被當成播完。
      this.loadedUid = null;
      this.resumeButton.hidden = true;
      if (hadVideo) this.yt.stopVideo();
      return;
    }
    // 只有歌曲換了或使用者手動續播時才重新載入，避免每次清單更新都中斷播放。
    if (resume || cur.uid !== this.loadedUid) {
      this.loadedUid = cur.uid;
      this.resumeButton.hidden = true;
      // 若播放器還在載入，將等候時間加回伺服器提供的房間進度。
      const startSeconds = cur.elapsed + (performance.now() - app.stateReceivedAt) / 1000;
      this.yt.loadVideoById({ videoId: cur.vid, startSeconds });
    }
  }
}

class QueueView {
  // 取得畫面上用來顯示待播歌曲的清單。
  constructor(app) {
    this.app = app;
    this.list = $('#queue');
  }

  // 更新在線人數、目前歌曲和完整待播清單。
  render(s) {
    $('#online').textContent = s.online;
    $('#count').textContent = s.queue.length;

    const cur = s.current;
    $('#now-title').textContent = cur ? cur.title : '—';
    $('#now-by').textContent = cur ? `點播：${cur.by}` : '';
    $('#skip').disabled = !cur;

    // 伺服器每次都送整份歌單，因此直接用最新資料重畫列表。
    this.list.innerHTML = '';
    if (s.queue.length === 0) {
      this.list.innerHTML = '<li class="empty">清單是空的，貼個連結點歌吧</li>';
    }
    s.queue.forEach((song, i) => this.list.append(this.renderSong(song, i)));
  }

  // 建立單首待播歌曲的畫面和置頂、移除按鈕。
  renderSong(song, i) {
    const li = document.createElement('li');
    li.innerHTML = `
      <span class="idx">${i + 1}</span>
      <img src="https://i.ytimg.com/vi/${song.vid}/mqdefault.jpg" alt="">
      <div class="info"><div class="title"></div><div class="by"></div></div>
      <div class="ops">
        <button data-op="top" title="移到最前面">置頂</button>
        <button data-op="remove" title="從清單移除">移除</button>
      </div>`;
    // 標題和暱稱是別人輸入的內容，用 textContent 放進去，避免 XSS
    li.querySelector('.title').textContent = song.title;
    li.querySelector('.by').textContent = song.by;
    // 按鈕的指令來自 data-op，目標則用歌曲 uid 指定。
    li.querySelectorAll('button').forEach((b) => {
      b.onclick = () => this.app.connection.send({ type: b.dataset.op, uid: song.uid });
    });
    return li;
  }
}

class App {
  // 建立房間、連線、播放器與清單等頁面物件。
  constructor() {
    this.room = new Room(location.search);
    this.state = null;          // 伺服器最新廣播的狀態
    this.stateReceivedAt = 0;   // 收到房間進度時的本機時間
    this.leavingPage = false;
    this.toaster = new Toaster($('#toasts'));
    this.connection = new Connection(this);
    this.player = new Player(this);
    this.queueView = new QueueView(this);
  }

  // 顯示房間資訊並綁定操作，確認登入後開始連線。
  start() {
    if (this.room.code) {
      $('#room-name').textContent = this.room.name;
      $('#public-room').hidden = false;
    }
    this.bindEvents();
    this.checkLogin().then((ok) => ok && this.connection.connect());
  }

  // ---------- 登入狀態 ----------
  // 伺服器用 Cookie 認人，這裡只是把帳號名稱顯示出來；沒登入就回登入頁
  // 讀取登入帳號，未登入時導向登入頁並保留房號。
  async checkLogin() {
    try {
      const res = await fetch('/api/me');
      if (res.status === 401) {
        location.href = '/login.html' + this.room.query;
        return false;
      }
      if (res.ok) $('#me').textContent = (await res.json()).user;
    } catch { /* 伺服器暫時連不上，等下次重連再檢查 */ }
    return true;
  }

  // 呼叫登出 API，完成後回到登入頁。
  async logout() {
    await fetch('/api/logout', { method: 'POST' });
    location.href = '/login.html';
  }

  // ---------- 伺服器訊息 ----------
  // 依伺服器訊息類型更新畫面或顯示提示。
  onMessage(msg) {
    if (msg.type === 'state') this.setState(msg);
    else if (msg.type === 'notice') this.toaster.show(msg.text);
    else if (msg.type === 'error') this.toaster.show(msg.text, true);
  }

  // 保存房間狀態，更新播放清單並同步播放器。
  setState(s) {
    this.state = s;
    if (s) {
      // 記錄本機收到狀態的時間，播放器準備好時會補算經過的秒數。
      this.stateReceivedAt = performance.now();
      this.queueView.render(s);
    }
    this.player.sync();
  }

  // 將目前影片播完的事件回報給伺服器。
  reportEnded(uid) {
    this.connection.send({ type: 'ended', uid });
  }

  // ---------- 使用者操作 ----------
  // 綁定點歌、切歌、續播和離開頁面的操作。
  bindEvents() {
    $('#logout').onclick = () => this.logout();
    $('#resume-room').onclick = () => this.player.sync(true);

    $('#add-form').onsubmit = (e) => {
      // 點歌時透過 WebSocket 送出資料，讓播放器繼續留在同一頁。
      e.preventDefault();
      const url = $('#url').value.trim();
      if (!url) return;
      this.connection.send({ type: 'add', url });
      $('#url').value = '';
    };

    $('#skip').onclick = () => {
      if (this.state && this.state.current) {
        this.connection.send({ type: 'skip', uid: this.state.current.uid });
      }
    };

    // 換頁離房時只關閉自己的連線，離開中的播放器事件不再回報給房間。
    window.addEventListener('pagehide', () => {
      this.leavingPage = true;
      this.connection.close();
    });
    window.addEventListener('pageshow', (event) => {
      // 瀏覽器上一頁可能還原舊畫面，重新進房取得最新的歌和進度。
      if (event.persisted) location.reload();
    });
  }
}

const app = new App();
// YouTube iframe_api 載入完成後會自動呼叫這個全域函式
window.onYouTubeIframeAPIReady = () => app.player.init();
app.start();

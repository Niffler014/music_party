// YouTube 點歌台 — 前端
// 透過 WebSocket 和伺服器溝通；伺服器每次狀態改變都會廣播完整的 state 給所有人
const $ = (s) => document.querySelector(s);

let ws = null;
let player = null;
let playerReady = false;
let state = null;       // 伺服器最新廣播的狀態
let loadedUid = null;   // 目前播放器載入的是哪一首（uid）

// ---------- 登入狀態 ----------
// 伺服器用 Cookie 認人，這裡只是把帳號名稱顯示出來；沒登入就回登入頁
async function checkLogin() {
  try {
    const res = await fetch('/api/me');
    if (res.status === 401) {
      location.href = '/login.html';
      return false;
    }
    if (res.ok) $('#me').textContent = (await res.json()).user;
  } catch { /* 伺服器暫時連不上，等下次重連再檢查 */ }
  return true;
}

$('#logout').onclick = async () => {
  await fetch('/api/logout', { method: 'POST' });
  location.href = '/login.html';
};

// ---------- WebSocket ----------
function connect() {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(`${proto}://${location.host}/ws`);
  ws.onopen = () => setStatus(true);
  ws.onclose = async () => {
    setStatus(false);
    // 可能是登入過期（或伺服器重開），先確認還有登入再重連
    if (await checkLogin()) setTimeout(connect, 2000);
  };
  ws.onmessage = (e) => {
    const msg = JSON.parse(e.data);
    if (msg.type === 'state') render(msg);
    else if (msg.type === 'notice') toast(msg.text);
    else if (msg.type === 'error') toast(msg.text, true);
  };
}

function send(obj) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(obj));   // 不用帶名字，伺服器知道你是誰
  } else {
    toast('尚未連上伺服器', true);
  }
}

function setStatus(on) {
  const el = $('#status');
  el.className = 'status ' + (on ? 'on' : 'off');
  el.textContent = on ? '已連線' : '重新連線中…';
}

// ---------- YouTube 播放器 ----------
// iframe_api 載入完成後會自動呼叫這個全域函式
function onYouTubeIframeAPIReady() {
  player = new YT.Player('player', {
    playerVars: { autoplay: 1, playsinline: 1, rel: 0 },
    events: {
      onReady: () => { playerReady = true; syncPlayer(); },
      onStateChange: (e) => {
        if (e.data === YT.PlayerState.ENDED) send({ type: 'ended', uid: loadedUid });
      },
      onError: () => {
        toast('這部影片無法嵌入播放，自動跳過', true);
        send({ type: 'ended', uid: loadedUid });
      },
    },
  });
}

function syncPlayer() {
  if (!playerReady || !state) return;
  const cur = state.current;
  $('#idle').classList.toggle('hidden', !!cur);
  if (!cur) {
    if (loadedUid !== null) player.stopVideo();
    loadedUid = null;
    return;
  }
  if (cur.uid !== loadedUid) {
    loadedUid = cur.uid;
    // 中途加入的人從目前進度開始播，大家聽到的位置差不多
    player.loadVideoById({ videoId: cur.vid, startSeconds: Math.floor(cur.elapsed) });
  }
}

// ---------- 畫面 ----------
function render(s) {
  state = s;
  $('#online').textContent = s.online;
  $('#count').textContent = s.queue.length;

  const cur = s.current;
  $('#now-title').textContent = cur ? cur.title : '—';
  $('#now-by').textContent = cur ? `點播：${cur.by}` : '';
  $('#skip').disabled = !cur;

  const list = $('#queue');
  list.innerHTML = '';
  if (s.queue.length === 0) {
    list.innerHTML = '<li class="empty">清單是空的，貼個連結點歌吧</li>';
  }
  s.queue.forEach((song, i) => {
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
    li.querySelectorAll('button').forEach((b) => {
      b.onclick = () => send({ type: b.dataset.op, uid: song.uid });
    });
    list.append(li);
  });

  syncPlayer();
}

function toast(text, isError = false) {
  const el = document.createElement('div');
  el.className = 'toast' + (isError ? ' err' : '');
  el.textContent = text;
  $('#toasts').append(el);
  setTimeout(() => el.remove(), 3000);
}

// ---------- 事件 ----------
$('#add-form').onsubmit = (e) => {
  e.preventDefault();
  const url = $('#url').value.trim();
  if (!url) return;
  send({ type: 'add', url });
  $('#url').value = '';
};

$('#skip').onclick = () => {
  if (state && state.current) send({ type: 'skip', uid: state.current.uid });
};

checkLogin().then((ok) => ok && connect());

// 登入 / 註冊頁
const $ = (s) => document.querySelector(s);

class AuthForm {
  // 記錄預設的登入模式及表單需要操作的元素。
  constructor() {
    this.mode = 'login';
    this.tabs = document.querySelectorAll('.tabs button');
    this.error = $('#error');
    this.submit = $('#submit');
  }

  // 綁定登入與註冊分頁，並攔截表單送出事件。
  start() {
    this.tabs.forEach((b) => {
      b.onclick = () => this.setMode(b.dataset.mode);
    });
    $('#auth-form').onsubmit = (e) => {
      e.preventDefault();
      this.send();
    };
  }

  // 切換表單模式、確認密碼欄位及按鈕文字。
  setMode(m) {
    this.mode = m;
    const reg = m === 'register';
    this.tabs.forEach((b) => b.classList.toggle('active', b.dataset.mode === m));
    $('#confirm-row').classList.toggle('hidden', !reg);
    $('#hint').classList.toggle('hidden', !reg);
    // 只有註冊模式需要再次輸入密碼，切回登入時會解除必填。
    $('#confirm').required = reg;
    $('#password').autocomplete = reg ? 'new-password' : 'current-password';
    this.submit.textContent = reg ? '註冊並登入' : '登入';
    this.error.textContent = '';
  }

  // 驗證輸入後送出登入或註冊請求，並處理成功與錯誤。
  async send() {
    const username = $('#username').value.trim();
    const password = $('#password').value;
    if (this.mode === 'register' && password !== $('#confirm').value) {
      this.error.textContent = '兩次輸入的密碼不一樣';
      return;
    }
    // 請求等待期間先停用按鈕，避免同一份表單重複送出。
    this.submit.disabled = true;
    this.error.textContent = '';
    try {
      // 登入與註冊共用表單，API 路徑依目前的模式決定。
      const res = await fetch(`/api/${this.mode}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      // 登入成功後由瀏覽器保存伺服器回應的 Cookie，再進入公頻或指定房間。
      if (res.ok) {
        location.href = this.nextPage();
      } else {
        this.error.textContent = data.error || '發生錯誤';
      }
    } catch {
      this.error.textContent = '連不上伺服器';
    } finally {
      this.submit.disabled = false;
    }
  }

  // 從房間網址進站的人，登入後直接回到該房間。
  // 登入後回到原網址指定的房間，或預設進入公頻。
  nextPage() {
    const room = new URLSearchParams(location.search).get('room');
    return /^[0-9]{4}$/.test(room) ? `/?room=${room}` : '/';
  }
}

new AuthForm().start();

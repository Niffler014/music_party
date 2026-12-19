// 登入 / 註冊頁
const $ = (s) => document.querySelector(s);

class AuthForm {
  constructor() {
    this.mode = 'login';
    this.tabs = document.querySelectorAll('.tabs button');
    this.error = $('#error');
    this.submit = $('#submit');
  }

  start() {
    this.tabs.forEach((b) => {
      b.onclick = () => this.setMode(b.dataset.mode);
    });
    $('#auth-form').onsubmit = (e) => {
      e.preventDefault();
      this.send();
    };
  }

  setMode(m) {
    this.mode = m;
    const reg = m === 'register';
    this.tabs.forEach((b) => b.classList.toggle('active', b.dataset.mode === m));
    $('#confirm-row').classList.toggle('hidden', !reg);
    $('#hint').classList.toggle('hidden', !reg);
    $('#confirm').required = reg;
    $('#password').autocomplete = reg ? 'new-password' : 'current-password';
    this.submit.textContent = reg ? '註冊並登入' : '登入';
    this.error.textContent = '';
  }

  async send() {
    const username = $('#username').value.trim();
    const password = $('#password').value;
    if (this.mode === 'register' && password !== $('#confirm').value) {
      this.error.textContent = '兩次輸入的密碼不一樣';
      return;
    }
    this.submit.disabled = true;
    this.error.textContent = '';
    try {
      const res = await fetch(`/api/${this.mode}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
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
  nextPage() {
    const room = new URLSearchParams(location.search).get('room');
    return /^[0-9]{4}$/.test(room) ? `/?room=${room}` : '/';
  }
}

new AuthForm().start();

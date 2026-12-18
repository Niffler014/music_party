// 登入 / 註冊頁
const $ = (s) => document.querySelector(s);
let mode = 'login';

function setMode(m) {
  mode = m;
  const reg = m === 'register';
  document.querySelectorAll('.tabs button').forEach((b) => {
    b.classList.toggle('active', b.dataset.mode === m);
  });
  $('#confirm-row').classList.toggle('hidden', !reg);
  $('#hint').classList.toggle('hidden', !reg);
  $('#confirm').required = reg;
  $('#password').autocomplete = reg ? 'new-password' : 'current-password';
  $('#submit').textContent = reg ? '註冊並登入' : '登入';
  $('#error').textContent = '';
}

document.querySelectorAll('.tabs button').forEach((b) => {
  b.onclick = () => setMode(b.dataset.mode);
});

$('#auth-form').onsubmit = async (e) => {
  e.preventDefault();
  const username = $('#username').value.trim();
  const password = $('#password').value;
  if (mode === 'register' && password !== $('#confirm').value) {
    $('#error').textContent = '兩次輸入的密碼不一樣';
    return;
  }
  $('#submit').disabled = true;
  $('#error').textContent = '';
  try {
    const res = await fetch(`/api/${mode}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json();
    if (res.ok) {
      location.href = '/';
    } else {
      $('#error').textContent = data.error || '發生錯誤';
    }
  } catch {
    $('#error').textContent = '連不上伺服器';
  } finally {
    $('#submit').disabled = false;
  }
};

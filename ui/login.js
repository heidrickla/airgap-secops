// The sign-in form. A file of its own: the server's CSP allows no inline script.
import { api, setCsrf } from './api.js';
const form = document.getElementById('login');
const msg = document.getElementById('msg');
form.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  msg.hidden = true;
  const f = new FormData(form);
  try {
    const me = await api.post('/api/login', { username: f.get('username'), password: f.get('password') });
    setCsrf(me.csrf);
    location.replace('index.html');
  } catch (e) {
    msg.innerHTML = '<div><b>Sign in failed</b><span></span></div>';
    msg.querySelector('span').textContent = e.message;
    msg.hidden = false;
  }
});

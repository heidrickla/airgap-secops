// The one place the UI talks to the server: adds the CSRF header on writes
// and sends the browser to the login page when the session has expired.
let csrf = '';
const env = {
  fetch: (...a) => globalThis.fetch(...a),
  redirect: () => globalThis.location.assign('login.html'),
};

// Tests swap fetch and redirect; the browser never calls this.
export function configure(over) { Object.assign(env, over); }
export function setCsrf(token) { csrf = token || ''; }
export function getCsrf() { return csrf; }

export class ApiError extends Error {
  constructor(status, message, at, body) {
    super(message);
    this.status = status;
    this.at = at;
    this.body = body;
  }
}

const WRITES = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export async function request(method, path, body) {
  const headers = {};
  const init = { method, headers, credentials: 'same-origin' };
  if (WRITES.has(method) && csrf) headers['X-CSRF-Token'] = csrf;
  if (body instanceof FormData) {
    init.body = body; // the browser sets the multipart boundary itself
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await env.fetch(path, init);
  if (res.status === 401 && path !== '/api/login') {
    env.redirect();
    throw new ApiError(401, 'Sign in required');
  }
  if (res.status === 204) return null;
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* non-JSON error page */ }
  if (!res.ok) {
    throw new ApiError(res.status, (data && data.error) || res.statusText || 'The request failed', data && data.at, data);
  }
  return data;
}

export const api = {
  get: (p) => request('GET', p),
  post: (p, b) => request('POST', p, b === undefined ? {} : b),
  put: (p, b) => request('PUT', p, b),
  patch: (p, b) => request('PATCH', p, b),
  del: (p) => request('DELETE', p),
};

// Builds ?a=1&b=2 and drops empty values.
export function qs(obj) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(obj || {})) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  }
  const s = p.toString();
  return s ? '?' + s : '';
}

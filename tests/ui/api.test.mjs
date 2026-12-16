import test from 'node:test';
import assert from 'node:assert/strict';
import { api, request, configure, setCsrf, getCsrf, ApiError, qs } from '../../ui/api.js';

function fake(handler) {
  const calls = [];
  let redirected = 0;
  configure({
    fetch: async (url, init) => { calls.push({ url, init }); return handler(url, init); },
    redirect: () => { redirected++; },
  });
  return { calls, redirected: () => redirected };
}
const json = (status, body) => ({ status, ok: status < 400, statusText: 'x', text: async () => (body === undefined ? '' : JSON.stringify(body)) });

test('writes carry the CSRF header, reads do not', async () => {
  const f = fake(() => json(200, { ok: 1 }));
  setCsrf('tok123');
  await api.get('/api/me');
  await api.post('/api/saved', { name: 'x' });
  await api.put('/api/rules/r', { yaml: 'y' });
  await api.patch('/api/incidents/1', { status: 'triage' });
  await api.del('/api/saved/1');
  assert.equal(f.calls[0].init.headers['X-CSRF-Token'], undefined);
  for (const c of f.calls.slice(1)) assert.equal(c.init.headers['X-CSRF-Token'], 'tok123', c.init.method);
  assert.equal(f.calls[1].init.body, '{"name":"x"}');
  assert.equal(f.calls[1].init.headers['Content-Type'], 'application/json');
  assert.equal(f.calls[1].init.credentials, 'same-origin');
});

test('a 401 sends the browser to the login page and throws', async () => {
  const f = fake(() => json(401, { error: 'Sign in first.' }));
  await assert.rejects(api.get('/api/overview'), (e) => e instanceof ApiError && e.status === 401);
  assert.equal(f.redirected(), 1);
});

test('a failed login is an error to show, not a redirect', async () => {
  const f = fake(() => json(401, { error: 'The username or password is wrong.' }));
  await assert.rejects(api.post('/api/login', { username: 'a', password: 'b' }), /password is wrong/);
  assert.equal(f.redirected(), 0);
});

test('errors carry the sentence and the query error offset', async () => {
  fake(() => json(400, { error: 'unknown command: foo', at: 12 }));
  await assert.rejects(api.post('/api/search', { query: 'x' }), (e) => e.status === 400 && e.at === 12 && e.message === 'unknown command: foo');
  fake(() => ({ status: 502, ok: false, statusText: 'Bad Gateway', text: async () => '<html>' }));
  await assert.rejects(api.get('/api/x'), (e) => e.message === 'Bad Gateway');
});

test('204 answers are null; multipart bodies are passed through untouched', async () => {
  const f = fake(() => json(204));
  assert.equal(await api.del('/api/saved/1'), null);
  const fd = new FormData();
  fd.append('source', 'manual');
  await request('POST', '/api/intel/import', fd);
  assert.equal(f.calls[1].init.body, fd);
  assert.equal(f.calls[1].init.headers['Content-Type'], undefined);
  setCsrf(undefined);
  assert.equal(getCsrf(), '');
});

test('qs drops empty values and encodes the rest', () => {
  assert.equal(qs({ a: 'x y', b: '', c: undefined, d: 0 }), '?a=x+y&d=0');
  assert.equal(qs({}), '');
});

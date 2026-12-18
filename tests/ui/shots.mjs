// Usage: node tests/ui/shots.mjs [outdir]
// Loads every page against the mock server at 1400 px (dark), takes a screenshot of each,
// then loads each at 390 px and checks nothing scrolls sideways. Exits 1 on any console error.
import fs from 'node:fs';
import path from 'node:path';
import { createMock } from './mock-server.mjs';
// The search-error page asks the server for a deliberate 400, which Chrome logs as a failed resource.
const expected = (name, e) => name === 'search-error' && /status of 400/.test(e);
import { findChrome, launch, visit, evalJs, shot, signIn, PAGES } from './browser-lib.mjs';

const out = path.resolve(process.argv[2] || 'docs/shots');
const chrome = findChrome();
if (!chrome) { console.log('no chrome found; nothing to do'); process.exit(0); }
fs.mkdirSync(out, { recursive: true });
const mock = createMock();
const base = await mock.listen(0);
const b = await launch(chrome);
let bad = 0;

// Show the example maintenance banner on the page that explains it.
const sampleMutes = mock.state.notify.mutes;
async function loadPage(name, hash, viewport) {
  mock.state.notify.mutes = name === 'notifications' ? sampleMutes : [];
  b.errors.length = 0;
  await visit(b, `${base}/index.html${hash}`, viewport);
}

try {
  await visit(b, base + '/login.html');
  await shot(b, path.join(out, 'login.png'));
  await signIn(b, base);
  for (const [name, hash] of PAGES) {
    await loadPage(name, hash);
    await shot(b, path.join(out, `${name}.png`));
    const wide = await evalJs(b, 'document.documentElement.scrollWidth > innerWidth');
    const errs = b.errors.filter((e) => !expected(name, e));
    console.log(`${name}: ${errs.length ? 'ERRORS ' + errs.join(' | ') : 'ok'}${wide ? ' (sideways scroll at 1400)' : ''}`);
    if (wide || errs.length) bad++;
  }
  for (const [name, hash] of PAGES) {
    await loadPage(name, hash, { width: 390, height: 844 });
    const errs = b.errors.filter((e) => !expected(name, e));
    const over = await evalJs(b, 'document.documentElement.scrollWidth - innerWidth');
    if (process.env.MOBILE_SHOTS) await shot(b, path.join(out, `mobile-${name}.png`));
    console.log(`mobile ${name}: overflow ${over}px${errs.length ? ' ERRORS ' + errs.join(' | ') : ''}`);
    if (over > 0 || errs.length) bad++;
  }
} finally {
  await b.close();
  await mock.close();
}
process.exit(bad ? 1 : 0);

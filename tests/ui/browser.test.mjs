// Loads every page in headless Chrome against the mock server. Skipped when no Chrome is installed.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createMock } from './mock-server.mjs';
import { findChrome, launch, visit, evalJs, signIn, PAGES } from './browser-lib.mjs';

const chrome = findChrome();

test('review shows the exact request before a decision and both pages serve the site icon', { skip: chrome ? false : 'no chrome installed', timeout: 90000 }, async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  const b = await launch(chrome, mock);
  try {
    await signIn(b, base);
    await visit(b, base + '/index.html#/playbooks');
    const prompt = "Block 203.0.113.7 on gw?";
    assert.equal(await evalJs(b, "document.querySelector('#runs [data-prompt]')?.textContent"), prompt);
    await evalJs(b, "document.querySelector('[data-appr][data-v=\"0\"]').click()");
    const text = await evalJs(b, "document.querySelector('dialog[open]').textContent");
    assert.ok(text.includes(prompt));
    assert.doesNotMatch(text, /stops at this step/);
    for (const path of ['index.html', 'login.html']) {
      const resp = await fetch(base + '/' + path);
      assert.match(await resp.text(), /rel="icon" href="favicon.svg"/);
    }
    const icon = await fetch(base + '/favicon.svg');
    assert.equal(icon.status, 200);
    assert.match(icon.headers.get('content-type'), /image\/svg/);
  } finally {
    await b.close();
    await mock.close();
  }
});

// A page load is mostly waiting for the network to go quiet, so four Chromes share the list.
const CHROMES = 4;

test('every page renders without console errors and fits a 390 px screen', { skip: chrome ? false : 'no chrome installed', timeout: 240000 }, async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  const browsers = [];
  const pages = PAGES.values();
  const sweep = async (b) => {
    await signIn(b, base);
    for (const [name, hash] of pages) {
      for (const width of [1400, 390]) {
        b.errors.length = 0;
        // visit returns after half a second without a request, and no page timer is shorter than 5 s, so a drawn frame is all that is left.
        await visit(b, `${base}/index.html${hash}`, { width, height: 900, settleMs: 0 });
        await evalJs(b, 'new Promise((r) => requestAnimationFrame(() => setTimeout(r, 100)))');
        const errs = b.errors.filter((e) => !(name === 'search-error' && /status of 400/.test(e)));
        assert.deepEqual(errs, [], `${name} at ${width}px`);
        if (name === 'admin') {
          const paths = await evalJs(b, "performance.getEntriesByType('resource').map(e => new URL(e.name).pathname)");
          for (const path of ['/api/users', '/api/connectors', '/api/audit', '/api/geo/status', '/api/integrity']) {
            assert.equal(paths.filter(p => p === path).length, 1, `one ${path} read per visit`);
          }
        }
        const text = await evalJs(b, 'document.querySelector("#view").innerText');
        assert.ok(text.length > 40 && !/^Loading/.test(text.trim()) && !/Something went wrong/.test(text), `${name} rendered: ${text.slice(0, 80)}`);
        assert.ok((await evalJs(b, 'document.documentElement.scrollWidth - innerWidth')) <= 0, `${name} scrolls sideways at ${width}px`);
      }
    }
  };
  try {
    while (browsers.length < CHROMES) browsers.push(await launch(chrome));
    await Promise.all(browsers.map(sweep));
    const [b] = browsers;
    // The search error underline is drawn for the offending command.
    await visit(b, `${base}/index.html${PAGES.find((p) => p[0] === 'search-error')[1]}`);
    assert.equal(await evalJs(b, 'document.querySelector("#hl .tk-err").textContent'), 'frobnicate');
    // An unauthenticated visit lands on the login page.
    await b.cdp.send('Network.clearBrowserCookies');
    await visit(b, `${base}/index.html#/overview`);
    assert.match(await evalJs(b, 'location.pathname'), /login\.html$/);
  } finally {
    await Promise.all(browsers.map((b) => b.close()));
    await mock.close();
  }
});

test('a page visited again in one session opens one dialog per click', { skip: chrome ? false : 'no chrome installed', timeout: 120000 }, async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  const b = await launch(chrome, mock);
  const settle = 'new Promise((r) => setTimeout(r, 500))';
  try {
    await signIn(b, base);
    await visit(b, `${base}/index.html#/dashboards`);
    // Leave and come back twice without a reload, the way the nav does it.
    for (const hash of ['#/overview', '#/dashboards', '#/search', '#/dashboards']) {
      await evalJs(b, `location.hash = '${hash}'; ${settle}`);
    }
    await evalJs(b, `document.querySelector('#newd').click(); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelectorAll("dialog[open]").length'), 1, 'New dashboard opened one dialog');
    await evalJs(b, `document.querySelector('dialog[open] [data-no]').click(); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelectorAll("dialog[open]").length'), 0, 'one Cancel closed it');
    await evalJs(b, `document.querySelector('#newd').click(); ${settle}`);
    await evalJs(b, `document.querySelector('dialog[open] #dn').value = 'SSH activity'; document.querySelector('dialog[open] [data-yes]').click(); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelectorAll("dialog[open]").length'), 0, 'one Create closed it');
    assert.match(await evalJs(b, 'document.querySelector("#view").innerText'), /SSH activity/i);
    // Rename it, then delete it: both close in one click and the tab follows.
    await evalJs(b, `document.querySelector('#rend').click(); ${settle}`);
    await evalJs(b, `document.querySelector('dialog[open] #dn').value = 'SSH logins'; document.querySelector('dialog[open] [data-yes]').click(); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelectorAll("dialog[open]").length'), 0, 'one Rename closed it');
    assert.match(await evalJs(b, 'document.querySelector(".tabs").innerText'), /SSH logins/i);
    await evalJs(b, `document.querySelector('#deld').click(); ${settle}`);
    await evalJs(b, `document.querySelector('dialog[open] [data-yes]').click(); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelectorAll("dialog[open]").length'), 0, 'one Delete closed the confirmation');
    assert.doesNotMatch(await evalJs(b, 'document.querySelector("#view").innerText'), /SSH logins/i);
  } finally {
    await b.close();
    await mock.close();
  }
});

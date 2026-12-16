// DOM helpers used by the pages: markup builders, event delegation, dialogs, toasts.
import { esc } from './util.js';

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

// One listener on the page root handles clicks on elements added later.
export function on(root, type, selector, fn) {
  root.addEventListener(type, (ev) => {
    const t = ev.target.closest(selector);
    if (t && root.contains(t)) fn(ev, t);
  });
}

// Rows are arrays of cells; a cell is html text or {h, c} with a td class (m, n).
export function tableHTML({ head, rows, cls = '', empty = 'Nothing to show.', rowAttrs }) {
  if (!rows.length) return `<p class="empty">${esc(empty)}</p>`;
  const th = head.map((h) => `<th>${h}</th>`).join('');
  const body = rows.map((r, i) => {
    const tds = r.map((c, j) => {
      const cell = typeof c === 'object' && c !== null ? c : { h: c };
      const lab = head[j] ? ` data-l="${esc(String(head[j]).replace(/<[^>]*>/g, ''))}"` : '';
      return `<td${cell.c ? ` class="${cell.c}"` : ''}${lab}>${cell.h ?? ''}</td>`;
    }).join('');
    return `<tr${rowAttrs ? ' ' + rowAttrs(i) : ''}>${tds}</tr>`;
  }).join('');
  return `<div class="tw"><table class="stack-sm ${cls}"><thead><tr>${th}</tr></thead><tbody>${body}</tbody></table></div>`;
}

export const card = (title, body, { cls = '', right = '', id = '' } = {}) =>
  `<div class="card ${cls}"${id ? ` id="${id}"` : ''}><h2><i></i>${esc(title)}${right ? `<span class="r">${right}</span>` : ''}</h2>${body}</div>`;

export const statCard = (title, value, unit = '', label = '', cls = 's3', extra = '') =>
  `<div class="card stat ${cls}"><h2><i></i>${esc(title)}</h2><div class="v">${value}${unit ? `<small>${esc(unit)}</small>` : ''}</div><div class="l">${label}</div>${extra}</div>`;

export const pageTitle = (title, sub = '', actions = '') =>
  `<div class="page-title card"><h1>${esc(title)}</h1><span>${esc(sub)}</span>${actions ? `<div class="spacer"></div><div class="btns">${actions}</div>` : ''}</div>`;

export const errorBanner = (msg) => `<div class="banner error"><div><b>Something went wrong</b><span>${esc(msg)}</span></div></div>`;
export const loadingHTML = '<p class="empty">Loading...</p>';

// Native <dialog>; resolves when it closes. `setup` receives the dialog element.
export function modal(inner, setup) {
  const d = document.createElement('dialog');
  d.innerHTML = inner;
  document.body.appendChild(d);
  d.addEventListener('close', () => d.remove());
  d.showModal();
  if (setup) setup(d);
  return d;
}

export function confirmDialog(message, okLabel = 'Confirm') {
  return new Promise((resolve) => {
    let result = false;
    const d = modal(`<h3>Please confirm</h3><p>${esc(message)}</p><div class="btns"><button class="ghost" data-no>Cancel</button><button class="primary" data-yes>${esc(okLabel)}</button></div>`, (dlg) => {
      $('[data-yes]', dlg).onclick = () => { result = true; dlg.close(); };
      $('[data-no]', dlg).onclick = () => dlg.close();
    });
    d.addEventListener('close', () => resolve(result));
  });
}

let toastEl;
let toastTimer;
export function toast(msg, kind = '') {
  if (!toastEl) {
    toastEl = document.createElement('div');
    toastEl.className = 'toast';
    toastEl.setAttribute('role', 'status');
    toastEl.hidden = true;
    document.body.appendChild(toastEl);
  }
  toastEl.className = 'toast ' + kind;
  toastEl.textContent = msg;
  toastEl.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { toastEl.hidden = true; }, kind === 'bad' ? 6000 : 3500);
}

// Wraps an async action so failures show a toast instead of vanishing.
export async function attempt(fn, okMsg) {
  try {
    const r = await fn();
    if (okMsg) toast(okMsg);
    return r ?? true; // a 204 answer is null but still a success
  } catch (e) {
    toast(e.message || 'The request failed', 'bad');
    return undefined;
  }
}

export function jsonView(obj) {
  return `<pre class="json">${esc(JSON.stringify(obj, null, 2))}</pre>`;
}

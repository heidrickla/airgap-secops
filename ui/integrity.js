// The Integrity section of the Admin page: hash chains, the last checkpoint and
// verify, the public key to copy off the box, the witnesses, and any break.
import { api } from './api.js';
import { esc, fmtNum, fmtTime, ago } from './util.js';
import { tableHTML, errorBanner, attempt, $ } from './ui.js';

const where = (i) => [i.stream, i.seq != null ? `seq ${i.seq}` : '', i.ref || ''].filter(Boolean).join(' ');
const short = (h) => (h ? `${h.slice(0, 12)}...` : '');

// The verdict of the last verify, as a banner.
export function verdictHTML(v) {
  if (!v) return '<div class="banner stale"><div><b>Not verified yet</b><span>The server verifies every chain on a schedule; run it now with Verify.</span></div></div>';
  if (v.ok) {
    const warn = v.issues.length ? `, ${v.issues.length} warning${v.issues.length === 1 ? '' : 's'}` : '';
    return `<div class="banner ok"><div><b>Verified: no tampering found${esc(warn)}</b><span>Every chain, signature and witness copy matched.</span></div><span class="t">${esc(fmtTime(v.time))}</span></div>`;
  }
  const b = v.first_break || {};
  return `<div class="banner error"><div><b>Break found at ${esc(where(b))}</b><span>${esc(b.message || '')}</span></div><span class="t">${esc(fmtTime(v.time))}</span></div>`;
}

export function integrityHTML(d) {
  const v = d.last_verify;
  const k = d.key || {};
  const chains = tableHTML({
    head: ['Stream', 'Records', 'Head', 'Last record', 'Last checkpoint'],
    rows: d.chains.map((c) => [
      esc(c.stream),
      { h: fmtNum(c.records), c: 'n' },
      { h: `<span title="${esc(c.head)}">${esc(short(c.head))}</span>`, c: 'm' },
      { h: c.last_record ? esc(ago(c.last_record)) : 'none', c: 'm' },
      { h: c.last_checkpoint ? `seq ${c.last_checkpoint.seq}, ${esc(ago(c.last_checkpoint.time))}` : 'none', c: 'm' },
    ]),
  });
  const witnesses = tableHTML({
    head: ['Witness', 'Target', 'Last sent', 'Waiting', 'Error'],
    empty: 'No witness is configured: checkpoints stay on this server only.',
    rows: d.witnesses.map((w) => [
      esc(w.kind),
      { h: esc(w.target), c: 'm wrap-any' },
      { h: w.last_sent ? esc(ago(w.last_sent)) : 'not yet', c: 'm' },
      { h: w.pending ? `<span class="t-warn">${fmtNum(w.pending)}</span>` : '0', c: 'n' },
      w.last_error ? `<span class="t-bad">${esc(w.last_error)}</span>` : 'none',
    ]),
  });
  const issues = v && v.issues.length ? tableHTML({
    head: ['Level', 'Kind', 'Where', 'What'],
    rows: v.issues.slice(0, 25).map((i) => [
      `<span class="badge ${i.level === 'critical' ? 'bad' : 'warn'}">${esc(i.level)}</span>`,
      esc(i.kind.replace(/_/g, ' ')),
      { h: esc(where(i)), c: 'm' },
      { h: esc(i.message), c: 'wrap-any' },
    ]),
  }) : '';
  const cp = d.last_checkpoint;
  return (d.enabled ? '' : '<div class="banner stale"><div><b>Integrity is off</b><span>Set [integrity] enabled = true in the configuration.</span></div></div>')
    + (k.error ? `<div class="banner error"><div><b>No signing key</b><span>${esc(k.error)}</span></div></div>` : '')
    + verdictHTML(v)
    + `<div class="kv" style="margin-bottom:var(--sp-3)"><span>Last checkpoint</span><b>${cp ? `${esc(fmtTime(cp.time))} (${esc(cp.stream)} seq ${cp.seq})` : 'none yet'}</b>
      <span>Schedule</span><b>checkpoint every ${d.checkpoint_minutes} min, verify every ${d.verify_minutes} min</b>
      <span>Public key</span><b class="mono wrap-any">${k.public_key ? esc(k.public_key) : 'none'}</b>
      <span>Key file copy</span><b class="mono wrap-any">${esc(k.public_key_file || '')}</b>
      ${d.sweep_error ? `<span>Sweep error</span><b class="t-bad">${esc(d.sweep_error)}</b>` : ''}</div>`
    + [chains, witnesses, issues].filter(Boolean).join('<div style="height:var(--sp-3)"></div>');
}

// Fills `box` and wires its Verify buttons; `onVerified` runs after a verify (the audit log grew).
export async function renderIntegrity(box, onVerified) {
  const load = async () => {
    try { box.innerHTML = integrityHTML(await api.get('/api/integrity')); } catch (e) { box.innerHTML = errorBanner(e.message); }
  };
  await load();
  const run = async (deep, btn) => {
    btn.disabled = true;
    const r = await attempt(() => api.post('/api/integrity/verify', { deep }));
    btn.disabled = false;
    if (r) { await load(); if (onVerified) onVerified(); }
  };
  const card = box.closest('.card') || box;
  $('#iverify', card)?.addEventListener('click', (e) => run(false, e.currentTarget));
  $('#ideep', card)?.addEventListener('click', (e) => run(true, e.currentTarget));
}

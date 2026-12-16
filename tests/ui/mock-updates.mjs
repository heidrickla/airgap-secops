// The Updates routes of the mock server (docs/API.md "Updates"): sample appliances, a rollout
// half way through the rings, bundles, vulnerabilities, a held news item and step history.

const HOUR = 3600;
const iso = (s) => new Date(s * 1000).toISOString();
const SHA2 = 'b'.repeat(64);
const SHA3 = 'c'.repeat(64);

// Every documented Updates route, for mock.test.mjs's route sweep.
export const UPDATE_ROUTES = [
  ['GET', '/api/updates/health'], ['GET', '/api/updates/summary'], ['GET', '/api/updates/boxes'],
  ['POST', '/api/updates/boxes/sensor2/patch-now', { confirm: 'sensor2' }],
  ['GET', '/api/updates/rollouts'], ['GET', '/api/updates/rollouts/r-os-1'],
  ['POST', '/api/updates/rollouts/r-os-1/approve', { ring: 'graylog' }],
  ['GET', '/api/updates/settings'], ['PUT', '/api/updates/settings', { modes: { canary: 'automatic', sensors: 'automatic', graylog: 'approve', agents: 'automatic', server: 'approve' }, soak_os_hours: 24, soak_app_hours: 2, canary: null }],
  ['GET', '/api/updates/bundles'], ['POST', '/api/updates/bundles/fetch', {}], ['GET', '/api/updates/vulns'], ['GET', '/api/updates/news'],
  ['POST', '/api/updates/news/ack', { link: 'https://archlinux.org/news/examplefs-30-upgrade-requires-manual-intervention/', title: 'examplefs 3.0 upgrade requires manual intervention' }],
  ['GET', '/api/updates/history?box=sensor1&limit=10'],
  ['POST', '/api/updates/rollouts/r-os-1/cancel', {}], ['POST', '/api/updates/rollouts/r-os-1/retry', {}],
  ['POST', '/api/updates/rollouts', { kind: 'os', target: '2026-12-14', rollback: false }],
  ['POST', '/api/updates/appliance/checkin', { name: 'sensor1', role: 'sensor', os_snapshot: '2026-12-14', window: { start: '03:00', end: '05:00', utc_offset_minutes: 0 } }],
  ['POST', '/api/updates/appliance/report', { name: 'sensor1', kind: 'os', target: '2026-12-14', step: 'done', outcome: 'ok' }],
  ['GET', `/api/updates/appliance/bundle/${SHA3}/manifest`], ['GET', `/api/updates/appliance/bundle/${SHA3}/file/sensor`],
];

export function updatesState(nowMs) {
  const now = Math.floor(nowMs / 1000);
  const win = { start: '03:00', end: '05:00', utc_offset_minutes: 0 };
  const box = (name, role, snap, extra = {}) => ({
    name, role, os_snapshot: snap, versions: role === 'graylog' ? {} : { [role]: '0.2.0' }, window: win, reboot_required: false,
    probe_snapshot: '2026-12-14', pending: [], held: [], last_checkin: now - 20 * 60, patch_now: false,
    last_result: 'os done: ', last_outcome: 'ok', last_result_at: now - 2 * HOUR, ...extra,
  });
  const pend = [{ name: 'openssl', from: '3.4.0-1', to: '3.4.1-1' }, { name: 'linux-hardened', from: '6.12.3.hardened1-1', to: '6.12.5.hardened1-1' }];
  const news = { title: 'examplefs 3.0 upgrade requires manual intervention', link: 'https://archlinux.org/news/examplefs-30-upgrade-requires-manual-intervention/', published: iso(now - 12 * 24 * HOUR), manual: true };
  const boxes = [
    box('soc', 'server', '2026-12-01', { pending: pend }),
    box('graylog', 'graylog', '2026-12-01', { pending: pend, held: [news], last_outcome: 'held', last_result: 'os news: held for examplefs' }),
    box('sensor1', 'sensor', '2026-12-14', { pending: [] }),
    box('sensor2', 'sensor', '2026-12-14', { reboot_required: true, last_outcome: 'reboot_pending', last_result: 'os reboot: waits for 03:00' }),
    box('sensor3', 'sensor', '2026-12-01', { pending: pend, last_outcome: 'rolled_back', last_result: 'os postflight: nftables ruleset missing' }),
    box('sensor4', 'sensor', '2026-12-01', { pending: pend, last_checkin: now - 5 * HOUR }),
  ];
  const ring = (r, status, members, started, note = '') => ({ ring: r, status, members, started, deployed: started ? started + 600 : null, approved_by: null, note });
  const rollouts = [
    { id: 'r-os-1', kind: 'os', target: '2026-12-14', bundle: null, rollback: false, status: 'active', created: now - 30 * HOUR, created_by: 'admin', reason: null,
      rings: [ring('canary', 'done', ['sensor1'], now - 30 * HOUR), ring('sensors', 'soaking', ['sensor2', 'sensor3', 'sensor4'], now - 3 * HOUR), ring('graylog', 'pending', [], null), ring('agents', 'skipped', [], null, 'no members'), ring('server', 'pending', [], null)] },
    { id: 'r-app-1', kind: 'app', target: '0.2.0', bundle: SHA2, rollback: false, status: 'done', created: now - 9 * 24 * HOUR, created_by: 'admin', reason: null,
      rings: ['canary', 'sensors', 'graylog', 'agents', 'server'].map((r) => ring(r, r === 'graylog' ? 'skipped' : 'done', [], now - 9 * 24 * HOUR)) },
  ];
  const manifest = (v) => ({ format: 1, product: 'airgap-secops', version: v, created: iso(now - 24 * HOUR), key_id: '36ab67c7e2ecd4b6', min_compatible: { server: '0.1.0', sensor: '0.1.0', agent: '0.1.0' }, migrations: [], files: [{ path: 'bin/airgap-sensor', kind: 'sensor', size: 9000000, sha256: 'd'.repeat(64), mode: 493 }] });
  return {
    boxes, rollouts,
    settings: { modes: { canary: 'automatic', sensors: 'automatic', graylog: 'approve', agents: 'automatic', server: 'approve' }, soak_os_hours: 24, soak_app_hours: 2, canary: null },
    bundles: [
      { sha256: SHA3, version: '0.3.0', received: now - 4 * HOUR, source: 'upload', size: 48200000, manifest: manifest('0.3.0') },
      { sha256: SHA2, version: '0.2.0', received: now - 10 * 24 * HOUR, source: 'inbox:airgap-secops-0.2.0.agb', size: 47100000, manifest: manifest('0.2.0') },
    ],
    acks: [],
    agents: [
      { id: '0190b000-0000-7000-8000-000000000001', hostname: 'web1', os: 'Debian GNU/Linux 12', version: '0.2.0', online: true, last_result: 'confirmed 0.2.0', last_result_at: iso(now - 8 * 24 * HOUR) },
      { id: '0190b000-0000-7000-8000-000000000002', hostname: 'db1', os: 'Arch Linux', version: '0.1.0', online: true, last_result: 'reverted 0.2.0', last_result_at: iso(now - 8 * 24 * HOUR) },
    ],
    vulns: [
      { box: 'soc', package: 'openssl', installed: '3.4.0-1', fixed: '3.4.1-1', cves: ['CVE-2026-0001'], severity: 'high', advisory: 'AVG-9001', kev: false, kev_due: null, fixed_by_snapshot: '2026-12-14' },
      { box: 'sensor3', package: 'openssl', installed: '3.4.0-1', fixed: '3.4.1-1', cves: ['CVE-2026-0001'], severity: 'high', advisory: 'AVG-9001', kev: false, kev_due: null, fixed_by_snapshot: '2026-12-14' },
      { box: 'graylog', package: 'sudo', installed: '1.9.15p5-1', fixed: null, cves: ['CVE-2026-0002'], severity: 'critical', advisory: 'AVG-9002', kev: true, kev_due: '2027-01-05', fixed_by_snapshot: null },
    ],
    history: [
      { id: 3, time: now - 2 * HOUR, box: 'sensor3', kind: 'os', rollout: 'r-os-1', target: '2026-12-14', step: 'rollback', outcome: 'rolled_back', detail: 'post-flight: nftables ruleset missing; back on 2026-12-01', checks: [] },
      { id: 2, time: now - 3 * HOUR, box: 'sensor2', kind: 'os', rollout: 'r-os-1', target: '2026-12-14', step: 'apply', outcome: 'reboot_pending', detail: 'linux-hardened changed; reboot waits for 03:00', checks: [] },
      { id: 1, time: now - 29 * HOUR, box: 'sensor1', kind: 'os', rollout: 'r-os-1', target: '2026-12-14', step: 'done', outcome: 'ok', detail: '', checks: [] },
    ],
    nextRollout: 2,
  };
}

const RINGS = ['canary', 'sensors', 'graylog', 'agents', 'server'];

// Answers an /api/updates/ request, or returns false when the path is not one of these.
export function updatesRoutes({ st, p, method, Q, body, send, admin, audit }) {
  const U = (st.updates ||= updatesState(st.now));
  const now = Math.floor(Date.now() / 1000);
  let m;
  if (p === '/api/updates/health') return send(200, { status: 'ok', version: '0.3.0', db: true, store: true });
  if (p === '/api/updates/summary' && method === 'GET') {
    const pending = U.boxes.reduce((n, b) => n + b.pending.length, 0);
    return send(200, {
      boxes: U.boxes.length, os_updates_available: pending, os_security_updates: U.vulns.filter((v) => v.fixed_by_snapshot).length,
      vulnerable_packages: U.vulns.length, boxes_failing: U.boxes.filter((b) => ['failed', 'rolled_back', 'rollback_failed'].includes(b.last_outcome)).length,
      reboot_required: U.boxes.filter((b) => b.reboot_required).length,
      held_news: U.boxes.flatMap((b) => b.held).filter((n) => !U.acks.includes(n.link)).length,
      active_rollouts: U.rollouts.filter((r) => r.status === 'active').length, bundles: U.bundles.length, latest_bundle: U.bundles[0] && U.bundles[0].version,
      key_pinned: true, fetch_enabled: false,
    });
  }
  if (p === '/api/updates/boxes' && method === 'GET') {
    const canary = U.settings.canary || U.boxes.filter((b) => b.role === 'sensor').map((b) => b.name).sort()[0];
    const ringOf = (b) => (b.role === 'sensor' ? (b.name === canary ? 'canary' : 'sensors') : b.role);
    return send(200, {
      canary,
      boxes: U.boxes.map((b) => ({ ...b, ring: ringOf(b), next_window: iso(Math.ceil(now / 86400) * 86400 + 3 * HOUR), pending_count: b.pending.length, last_checkin_at: iso(b.last_checkin), stale: now - b.last_checkin > 3 * HOUR })),
      agents: U.agents,
    });
  }
  if ((m = /^\/api\/updates\/boxes\/([^/]+)\/patch-now$/.exec(p)) && method === 'POST') {
    if (admin()) return;
    const name = decodeURIComponent(m[1]);
    const b = U.boxes.find((x) => x.name === name);
    if (!b) return send(404, { error: 'no such box' });
    if (body.confirm !== name) return send(400, { error: "type the box's name to confirm" });
    b.patch_now = true;
    audit('updates.patch_now', name, 'apply 2026-12-14 and reboot now');
    return send(200, { box: name, target: '2026-12-14' });
  }
  if (p === '/api/updates/rollouts' && method === 'GET') return send(200, { rollouts: U.rollouts });
  if (p === '/api/updates/rollouts' && method === 'POST') {
    if (admin()) return;
    if (body.kind === 'os' && !/^\d{4}-\d{2}-\d{2}$/.test(body.target || '')) return send(400, { error: 'an OS rollout needs a target snapshot date' });
    if (body.kind === 'app' && !U.bundles.some((b) => b.sha256 === body.bundle)) return send(404, { error: 'no such bundle' });
    for (const r of U.rollouts) if (r.status === 'active' && r.kind === body.kind) r.status = 'cancelled';
    const bundle = U.bundles.find((b) => b.sha256 === body.bundle);
    const r = { id: `r-${body.kind}-${U.nextRollout++}`, kind: body.kind, target: body.kind === 'os' ? body.target : bundle.version, bundle: body.bundle || null, rollback: !!body.rollback, status: 'active', created: now, created_by: 'admin', reason: null,
      rings: RINGS.map((ring, i) => ({ ring, status: i === 0 ? 'deploying' : 'pending', members: i === 0 ? ['sensor1'] : [], started: i === 0 ? now : null, deployed: null, approved_by: null, note: '' })) };
    U.rollouts.unshift(r);
    audit('updates.rollout_created', r.id, `${r.kind} ${r.target}`);
    return send(201, { rollout: r });
  }
  if ((m = /^\/api\/updates\/rollouts\/([^/]+)$/.exec(p)) && method === 'GET') {
    const r = U.rollouts.find((x) => x.id === m[1]);
    return r ? send(200, { rollout: r, reports: U.history.filter((h) => h.rollout === r.id) }) : send(404, { error: 'no such rollout' });
  }
  if ((m = /^\/api\/updates\/rollouts\/([^/]+)\/(approve|cancel|retry)$/.exec(p)) && method === 'POST') {
    if (admin()) return;
    const r = U.rollouts.find((x) => x.id === m[1]);
    if (!r) return send(404, { error: 'no such rollout' });
    if (m[2] === 'approve') {
      const ring = r.rings.find((x) => x.ring === body.ring);
      if (!ring) return send(400, { error: 'unknown ring' });
      ring.status = 'deploying'; ring.approved_by = 'admin'; ring.started = now;
    } else if (m[2] === 'cancel') r.status = 'cancelled';
    else { r.status = 'active'; r.reason = null; for (const x of r.rings) if (x.status === 'failed') x.status = 'pending'; }
    audit(`updates.rollout_${m[2]}`, r.id);
    return send(200, { rollout: r });
  }
  if (p === '/api/updates/settings' && method === 'GET') return send(200, U.settings);
  if (p === '/api/updates/settings' && method === 'PUT') {
    if (admin()) return;
    if (!body.modes || RINGS.some((r) => !['automatic', 'approve', 'paused'].includes(body.modes[r]))) return send(400, { error: 'every ring needs a mode' });
    U.settings = { modes: body.modes, soak_os_hours: body.soak_os_hours, soak_app_hours: body.soak_app_hours, canary: body.canary || null };
    audit('updates.settings_changed', 'rings');
    return send(200, U.settings);
  }
  if (p === '/api/updates/bundles' && method === 'GET') return send(200, { bundles: U.bundles, key_id: '36ab67c7e2ecd4b6' });
  if (p === '/api/updates/bundles' && method === 'POST') {
    if (admin()) return;
    const b = { sha256: 'e'.repeat(64), version: '0.4.0', received: now, source: 'upload', size: 48500000, manifest: {} };
    U.bundles = [b, ...U.bundles.filter((x) => x.sha256 !== b.sha256)];
    audit('updates.bundle_accepted', b.sha256, 'version 0.4.0 from upload');
    return send(201, { bundle: b });
  }
  if (p === '/api/updates/bundles/fetch' && method === 'POST') {
    if (admin()) return;
    return send(200, { bundle: U.bundles[0] });
  }
  if (p === '/api/updates/vulns') return send(200, { vulns: U.vulns });
  if (p === '/api/updates/news' && method === 'GET') {
    const seen = new Map();
    for (const b of U.boxes) for (const n of b.held) {
      const e = seen.get(n.link) || { title: n.title, link: n.link, published: n.published, acknowledged: U.acks.includes(n.link), boxes: [] };
      e.boxes.push(b.name);
      seen.set(n.link, e);
    }
    return send(200, { news: [...seen.values()] });
  }
  if (p === '/api/updates/news/ack' && method === 'POST') {
    if (admin()) return;
    if (!/^https:\/\//.test(body.link || '')) return send(400, { error: 'the link must be an https:// news link' });
    U.acks.push(body.link);
    audit('updates.news_acknowledged', body.link, body.title);
    return send(200, { ok: true });
  }
  if (p === '/api/updates/history') {
    return send(200, { history: U.history.filter((h) => (!Q.box || h.box === Q.box) && (!Q.rollout || h.rollout === Q.rollout)).slice(0, Number(Q.limit) || 200) });
  }
  if (p === '/api/updates/appliance/checkin' && method === 'POST') return send(200, { os_target: '2026-12-14', os_rollout: 'r-os-1', app_target: null, run_now: false, acknowledged: U.acks });
  if (p === '/api/updates/appliance/report' && method === 'POST') return send(200, { ok: true });
  if ((m = /^\/api\/updates\/appliance\/bundle\/([0-9a-f]{64})\/manifest$/.exec(p))) return send(200, { manifest: 'e30=', signature: 'AAAA' });
  if ((m = /^\/api\/updates\/appliance\/bundle\/([0-9a-f]{64})\/file\/sensor$/.exec(p))) return send(200, { note: 'binary data in the real server' });
  return false;
}

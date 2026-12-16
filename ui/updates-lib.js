// Pure logic for the Updates page: ring and outcome labels, the typed confirmation, and the
// request bodies. No DOM.

export const RINGS = ['canary', 'sensors', 'graylog', 'agents', 'server'];
export const RING_LABEL = { canary: 'Canary', sensors: 'Sensors', graylog: 'Graylog', agents: 'Endpoint agents', server: 'Server' };
export const MODES = ['automatic', 'approve', 'paused'];

const RING_STATUS = {
  pending: ['Pending', 'unk'], awaiting_approval: ['Awaiting approval', 'warn'], paused: ['Paused', 'warn'],
  deploying: ['Deploying', 'working'], soaking: ['Soaking', 'working'], done: ['Done', 'ok'], failed: ['Failed', 'bad'], skipped: ['No members', 'unk'],
};
const ROLLOUT_STATUS = { active: ['Active', 'working'], halted: ['Halted', 'bad'], done: ['Done', 'ok'], cancelled: ['Cancelled', 'unk'] };
const OUTCOME = {
  ok: ['OK', 'ok'], failed: ['Failed', 'bad'], held: ['Held', 'warn'], reboot_pending: ['Reboot pending', 'warn'],
  rolled_back: ['Rolled back', 'bad'], rollback_failed: ['Rollback failed', 'bad'], skipped: ['Skipped', 'unk'],
};

const pick = (table, s) => table[s] || [String(s || '-'), 'unk'];
export const ringStatus = (s) => pick(RING_STATUS, s);
export const rolloutStatus = (s) => pick(ROLLOUT_STATUS, s);
export const outcome = (s) => pick(OUTCOME, s);

// One row per ring of a rollout, in rollout order.
export function ringRows(rollout) {
  const by = new Map(((rollout && rollout.rings) || []).map((r) => [r.ring, r]));
  return RINGS.map((ring) => {
    const r = by.get(ring) || { ring, status: 'pending', members: [] };
    const [label, cls] = ringStatus(r.status);
    return {
      ring, name: RING_LABEL[ring], label, cls, members: r.members || [], note: r.note || '',
      started: r.started ? new Date(r.started * 1000).toISOString() : null,
      canApprove: rollout && rollout.status === 'active' && r.status === 'awaiting_approval',
    };
  });
}

// The rollout the page leads with: the running one, else the newest.
export const currentRollout = (rollouts) => (rollouts || []).find((r) => r.status === 'active') || (rollouts || [])[0] || null;

// Patch now asks for the box's name typed back, exactly.
export const confirmMatches = (typed, name) => typeof typed === 'string' && typed.trim() === name && name !== '';

export const versionsText = (v) => Object.entries(v || {}).map(([k, x]) => `${k} ${x}`).join(', ') || '-';

// Only https news links are drawn as links.
export const safeLink = (link) => (typeof link === 'string' && /^https:\/\/[^\s"'<>]+$/.test(link) ? link : null);

export function summaryLine(s) {
  if (!s) return '';
  const n = s.os_updates_available || 0;
  if (!n) return 'No OS updates pending';
  return `${n} OS update${n === 1 ? '' : 's'} available, ${s.os_security_updates || 0} security`;
}

const DATE = /^\d{4}-\d{2}-\d{2}$/;

// The body for POST /api/updates/rollouts, or an error message.
export function rolloutBody({ kind, target, bundle, rollback }) {
  if (kind === 'os') {
    const t = String(target || '').trim();
    if (!DATE.test(t)) return { error: 'Give the snapshot date as YYYY-MM-DD.' };
    return { body: { kind: 'os', target: t, rollback: !!rollback } };
  }
  if (kind === 'app') {
    if (!/^[0-9a-f]{64}$/.test(String(bundle || ''))) return { error: 'Choose a bundle.' };
    return { body: { kind: 'app', bundle, rollback: !!rollback } };
  }
  return { error: 'Choose OS or application.' };
}

// The body for PUT /api/updates/settings, or an error message.
export function settingsBody({ modes, soakOs, soakApp, canary }) {
  const out = { modes: {}, soak_os_hours: Number(soakOs), soak_app_hours: Number(soakApp), canary: canary || null };
  for (const r of RINGS) {
    if (!MODES.includes(modes[r])) return { error: `Pick a mode for ${RING_LABEL[r]}.` };
    out.modes[r] = modes[r];
  }
  for (const [k, v] of [['OS soak', out.soak_os_hours], ['Application soak', out.soak_app_hours]]) {
    if (!Number.isFinite(v) || v < 0 || v > 720) return { error: `${k} must be between 0 and 720 hours.` };
  }
  return { body: out };
}

export const shortSha = (s) => (s ? String(s).slice(0, 12) : '-');

// Severity order for the vulnerability table: KEV first, then the tracker's severity.
const SEV = { critical: 0, high: 1, medium: 2, low: 3 };
export function sortVulns(v) {
  return [...(v || [])].sort((a, b) => (b.kev - a.kev) || ((SEV[a.severity] ?? 9) - (SEV[b.severity] ?? 9)) || a.package.localeCompare(b.package) || a.box.localeCompare(b.box));
}

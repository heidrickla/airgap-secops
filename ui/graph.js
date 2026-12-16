// Story-graph layout: a small deterministic force simulation, so the same
// incident always draws the same picture and the tests can pin it.
export function layoutGraph(nodes, edges, { width = 640, height = 420, iterations = 250, pad = 36, padX = pad, padY = pad } = {}) {
  const n = nodes.length;
  const pos = new Map();
  if (!n) return pos;
  if (n === 1) { pos.set(nodes[0].id, { x: width / 2, y: height / 2 }); return pos; }
  const idx = new Map(nodes.map((nd, i) => [nd.id, i]));
  const links = edges.filter((e) => idx.has(e.from) && idx.has(e.to) && e.from !== e.to).map((e) => [idx.get(e.from), idx.get(e.to)]);
  // Start on a ring so nothing overlaps; alerts first, then entities.
  const order = [...nodes.keys()].sort((a, b) => (nodes[a].type === nodes[b].type ? a - b : nodes[a].type === 'alert' ? -1 : 1));
  const px = new Array(n);
  const py = new Array(n);
  order.forEach((k, i) => {
    const a = (i / n) * Math.PI * 2;
    px[k] = width / 2 + (width / 3) * Math.cos(a);
    py[k] = height / 2 + (height / 3) * Math.sin(a);
  });
  const area = width * height;
  const kk = Math.sqrt(area / n) * 0.8; // ideal edge length
  let temp = width / 8;
  for (let it = 0; it < iterations; it++) {
    const dx = new Array(n).fill(0);
    const dy = new Array(n).fill(0);
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        let ex = px[i] - px[j];
        let ey = py[i] - py[j];
        let d = Math.hypot(ex, ey);
        if (d < 0.01) { ex = 0.01 * (i + 1); ey = 0.01 * (j + 1); d = Math.hypot(ex, ey); }
        const f = (kk * kk) / d;
        dx[i] += (ex / d) * f; dy[i] += (ey / d) * f;
        dx[j] -= (ex / d) * f; dy[j] -= (ey / d) * f;
      }
    }
    for (const [a, b] of links) {
      const ex = px[a] - px[b];
      const ey = py[a] - py[b];
      const d = Math.hypot(ex, ey) || 0.01;
      const f = (d * d) / kk;
      dx[a] -= (ex / d) * f; dy[a] -= (ey / d) * f;
      dx[b] += (ex / d) * f; dy[b] += (ey / d) * f;
    }
    for (let i = 0; i < n; i++) { // a weak pull to the middle keeps loose parts on screen
      dx[i] += (width / 2 - px[i]) * 0.05;
      dy[i] += (height / 2 - py[i]) * 0.05;
      const d = Math.hypot(dx[i], dy[i]) || 1;
      const s = Math.min(d, temp);
      px[i] += (dx[i] / d) * s;
      py[i] += (dy[i] / d) * s;
    }
    temp *= 0.97;
  }
  // Stretch the result to fill the box so small graphs are not tiny.
  const minX = Math.min(...px), maxX = Math.max(...px), minY = Math.min(...py), maxY = Math.max(...py);
  const sx = maxX > minX ? (width - 2 * padX) / (maxX - minX) : 0;
  const sy = maxY > minY ? (height - 2 * padY) / (maxY - minY) : 0;
  nodes.forEach((nd, i) => {
    pos.set(nd.id, {
      x: sx ? padX + (px[i] - minX) * sx : width / 2,
      y: sy ? padY + (py[i] - minY) * sy : height / 2,
    });
  });
  return pos;
}

// Alerts are diamonds, entities are circles: path for a diamond of radius r.
export const diamond = (x, y, r) => {
  x = Number(x); y = Number(y);
  return `M${x},${y - r} L${x + r},${y} L${x},${y + r} L${x - r},${y} Z`;
};

export function neighbors(edges, id) {
  const out = new Set();
  for (const e of edges) { if (e.from === id) out.add(e.to); if (e.to === id) out.add(e.from); }
  return out;
}

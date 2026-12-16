// Inline SVG charts. Every function returns a markup string and uses theme
// tokens through var(), so the light and default themes recolor them.
import { esc, fmtNum } from './util.js';

export const PALETTE = ['--cyan', '--amber', '--violet', '--teal', '--pink', '--lime', '--blue', '--red'];
export const color = (i) => `var(${PALETTE[i % PALETTE.length]})`;

// Rounds an axis to 1, 2 or 5 times a power of ten so tick labels read cleanly.
export function niceScale(min, max, count = 5) {
  if (!Number.isFinite(min) || !Number.isFinite(max)) { min = 0; max = 1; }
  if (min === max) { max = min + 1; }
  const raw = (max - min) / Math.max(1, count);
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const norm = raw / mag;
  const step = (norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 5 ? 5 : 10) * mag;
  const lo = Math.floor(min / step) * step;
  const hi = Math.ceil(max / step) * step;
  const ticks = [];
  for (let v = lo; v <= hi + step / 2; v += step) ticks.push(Math.round(v / step) * step);
  return { min: lo, max: hi, step, ticks };
}

export function scaleLinear(d0, d1, r0, r1) {
  const span = d1 - d0 || 1;
  return (v) => r0 + ((v - d0) / span) * (r1 - r0);
}

// A timechart result has the time column first and one numeric column per series.
export function seriesFromResult(result) {
  const cols = result.columns || [];
  const tcol = cols.includes('_time') ? '_time' : cols[0];
  const names = cols.filter((c) => c !== tcol);
  const series = names.map((name) => ({
    name,
    points: result.rows.map((r) => ({ t: new Date(r[tcol]).getTime(), v: Number(r[name]) || 0 })),
  }));
  return { series, span: (result.series_span_secs || 0) * 1000 };
}

function timeLabel(t, rangeMs) {
  const d = new Date(t).toISOString();
  return rangeMs > 2 * 86400000 ? d.slice(5, 10) + ' ' + d.slice(11, 13) + 'h' : d.slice(11, 16);
}

export function lineChartSVG(series, { width = 720, height = 260 } = {}) {
  const all = series.flatMap((s) => s.points);
  if (!all.length) return `<div class="empty">No data points in this range.</div>`;
  const m = { l: 44, r: 12, t: 12, b: 26 };
  const t0 = Math.min(...all.map((p) => p.t));
  const t1 = Math.max(...all.map((p) => p.t));
  const sc = niceScale(0, Math.max(...all.map((p) => p.v), 1), 4);
  const x = scaleLinear(t0, t1 === t0 ? t0 + 1 : t1, m.l, width - m.r);
  const y = scaleLinear(sc.min, sc.max, height - m.b, m.t);
  const parts = [`<svg class="chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="Line chart">`];
  for (const v of sc.ticks) {
    parts.push(`<line class="grid" x1="${m.l}" x2="${width - m.r}" y1="${y(v).toFixed(1)}" y2="${y(v).toFixed(1)}"/>`);
    parts.push(`<text class="ax" x="${m.l - 6}" y="${(y(v) + 3).toFixed(1)}" text-anchor="end">${fmtNum(v)}</text>`);
  }
  const labels = Math.min(6, Math.max(2, Math.floor((width - m.l) / 110)));
  for (let i = 0; i < labels; i++) {
    const t = t0 + ((t1 - t0) * i) / (labels - 1);
    parts.push(`<text class="ax" x="${x(t).toFixed(1)}" y="${height - 8}" text-anchor="${i === 0 ? 'start' : i === labels - 1 ? 'end' : 'middle'}">${timeLabel(t, t1 - t0)}</text>`);
  }
  series.forEach((s, i) => {
    const pts = s.points.map((p) => `${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`).join(' ');
    parts.push(`<polyline class="line" points="${pts}" style="stroke:${color(i)}"><title>${esc(s.name)}</title></polyline>`);
  });
  parts.push('</svg>');
  const legend = series.length > 1
    ? `<div class="legend inline">${series.map((s, i) => `<div><span class="dot" style="background:${color(i)}"></span>${esc(s.name)}</div>`).join('')}</div>`
    : '';
  return parts.join('') + legend;
}

export function sparklineSVG(values, { width = 160, height = 36 } = {}) {
  if (!values.length) return '';
  const max = Math.max(...values, 1);
  const x = scaleLinear(0, Math.max(values.length - 1, 1), 1, width - 1);
  const y = scaleLinear(0, max, height - 2, 2);
  const pts = values.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`);
  return `<svg class="spark" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" aria-label="Trend">`
    + `<polygon class="area" points="1,${height - 1} ${pts.join(' ')} ${width - 1},${height - 1}"/>`
    + `<polyline class="line" points="${pts.join(' ')}"/></svg>`;
}

// Vertical columns for a time histogram: points are {t,count}.
export function columnsSVG(points, { width = 720, height = 140 } = {}) {
  if (!points.length) return `<div class="empty">No events in this range.</div>`;
  const m = { l: 36, r: 6, t: 8, b: 22 };
  const sc = niceScale(0, Math.max(...points.map((p) => p.count), 1), 3);
  const y = scaleLinear(sc.min, sc.max, height - m.b, m.t);
  const bw = (width - m.l - m.r) / points.length;
  const parts = [`<svg class="chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="Events over time">`];
  for (const v of sc.ticks) {
    parts.push(`<line class="grid" x1="${m.l}" x2="${width - m.r}" y1="${y(v).toFixed(1)}" y2="${y(v).toFixed(1)}"/>`);
    parts.push(`<text class="ax" x="${m.l - 5}" y="${(y(v) + 3).toFixed(1)}" text-anchor="end">${fmtNum(v)}</text>`);
  }
  const range = new Date(points[points.length - 1].t) - new Date(points[0].t);
  points.forEach((p, i) => {
    const h = height - m.b - y(p.count);
    parts.push(`<rect class="col" x="${(m.l + i * bw + 1).toFixed(1)}" y="${y(p.count).toFixed(1)}" width="${Math.max(bw - 2, 1).toFixed(1)}" height="${Math.max(h, 0).toFixed(1)}"><title>${esc(timeLabel(new Date(p.t), range))}: ${p.count}</title></rect>`);
  });
  for (const i of [0, Math.floor(points.length / 2), points.length - 1]) {
    parts.push(`<text class="ax" x="${(m.l + (i + 0.5) * bw).toFixed(1)}" y="${height - 6}" text-anchor="${i === 0 ? 'start' : i === points.length - 1 ? 'end' : 'middle'}">${timeLabel(new Date(points[i].t), range)}</text>`);
  }
  parts.push('</svg>');
  return parts.join('');
}

// Horizontal bars with labels on the left; items are {label,value}.
export function barChartSVG(items, { width = 520, rowH = 24 } = {}) {
  if (!items.length) return `<div class="empty">No data.</div>`;
  const labelW = 130;
  const max = Math.max(...items.map((i) => i.value), 1);
  const x = scaleLinear(0, max, 0, width - labelW - 56);
  const height = items.length * rowH + 4;
  const rows = items.map((it, i) => {
    const yy = i * rowH + 2;
    return `<text class="ax lab" x="${labelW - 8}" y="${yy + rowH / 2 + 3}" text-anchor="end">${esc(String(it.label).slice(0, 20))}</text>`
      + `<rect class="col" x="${labelW}" y="${yy + 3}" width="${Math.max(x(it.value), 1).toFixed(1)}" height="${rowH - 8}" style="fill:${color(0)}"><title>${esc(it.label)}: ${it.value}</title></rect>`
      + `<text class="ax" x="${(labelW + x(it.value) + 6).toFixed(1)}" y="${yy + rowH / 2 + 3}">${fmtNum(it.value)}</text>`;
  });
  return `<svg class="chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="Bar chart">${rows.join('')}</svg>`;
}

// Angles in radians from 12 o'clock; fractions add to 1 (or 0 for no data).
export function pieSlices(items) {
  const total = items.reduce((s, i) => s + Math.max(Number(i.value) || 0, 0), 0);
  let a = 0;
  return items.map((it) => {
    const frac = total ? Math.max(Number(it.value) || 0, 0) / total : 0;
    const s = { label: it.label, value: it.value, frac, start: a, end: a + frac * Math.PI * 2 };
    a = s.end;
    return s;
  });
}

export function arcPath(cx, cy, r, a0, a1) {
  const p = (a) => [cx + r * Math.sin(a), cy - r * Math.cos(a)];
  const [x0, y0] = p(a0);
  const [x1, y1] = p(Math.min(a1, a0 + Math.PI * 2 - 1e-4));
  return `M${cx},${cy} L${x0.toFixed(2)},${y0.toFixed(2)} A${r},${r} 0 ${a1 - a0 > Math.PI ? 1 : 0} 1 ${x1.toFixed(2)},${y1.toFixed(2)} Z`;
}

export function pieSVG(items, { size = 180 } = {}) {
  const slices = pieSlices(items).filter((s) => s.frac > 0);
  if (!slices.length) return `<div class="empty">No data.</div>`;
  const r = size / 2 - 4;
  const paths = slices.map((s, i) => `<path class="slice" d="${arcPath(size / 2, size / 2, r, s.start, s.end)}" style="fill:${color(i)}"><title>${esc(s.label)}: ${s.value}</title></path>`);
  const legend = slices.map((s, i) => `<div><span class="dot" style="background:${color(i)}"></span>${esc(s.label)} <span class="faint">${Math.round(s.frac * 100)}%</span></div>`).join('');
  return `<div class="pie"><svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" role="img" aria-label="Pie chart">${paths.join('')}</svg><div class="legend">${legend}</div></div>`;
}

import test from 'node:test';
import assert from 'node:assert/strict';
import { niceScale, scaleLinear, seriesFromResult, lineChartSVG, sparklineSVG, columnsSVG, barChartSVG, pieSlices, pieSVG, arcPath } from '../../ui/charts.js';
import { vizHTML, labelValue } from '../../ui/viz.js';

test('niceScale rounds to 1, 2 or 5 steps and always covers the data', () => {
  const s = niceScale(0, 87, 4);
  assert.equal(s.step, 50);
  assert.equal(s.min, 0);
  assert.equal(s.max, 100);
  assert.deepEqual(s.ticks, [0, 50, 100]);
  const t = niceScale(0.3, 0.9, 5);
  assert.ok(t.min <= 0.3 && t.max >= 0.9);
  assert.deepEqual(niceScale(5, 5).ticks.length > 1, true);
  assert.deepEqual(niceScale(NaN, 3).min, 0);
});

test('scaleLinear maps and tolerates a zero-width domain', () => {
  const f = scaleLinear(0, 10, 100, 200);
  assert.equal(f(0), 100);
  assert.equal(f(5), 150);
  assert.equal(f(10), 200);
  assert.ok(Number.isFinite(scaleLinear(3, 3, 0, 1)(3)));
});

const timechart = {
  columns: ['_time', 'ssh', 'unifi'], matched: 9, truncated: false, series_span_secs: 3600,
  rows: [
    { _time: '2026-01-01T00:00:00Z', ssh: 1, unifi: 4 },
    { _time: '2026-01-01T01:00:00Z', ssh: 3, unifi: 0 },
    { _time: '2026-01-01T02:00:00Z', ssh: 2, unifi: 2 },
  ],
};

test('a timechart result becomes one series per column', () => {
  const { series, span } = seriesFromResult(timechart);
  assert.equal(span, 3600000);
  assert.deepEqual(series.map((s) => s.name), ['ssh', 'unifi']);
  assert.deepEqual(series[0].points.map((p) => p.v), [1, 3, 2]);
  assert.equal(series[0].points[1].t - series[0].points[0].t, 3600000);
});

test('line chart draws one polyline per series inside its viewBox, with a legend', () => {
  const svg = lineChartSVG(seriesFromResult(timechart).series, { width: 600, height: 200 });
  assert.equal((svg.match(/<polyline/g) || []).length, 2);
  assert.match(svg, /viewBox="0 0 600 200"/);
  assert.match(svg, /class="legend inline"/);
  for (const m of svg.matchAll(/points="([^"]+)"/g)) {
    for (const pt of m[1].split(' ')) {
      const [x, y] = pt.split(',').map(Number);
      assert.ok(x >= 0 && x <= 600 && y >= 0 && y <= 200, pt);
    }
  }
  assert.match(lineChartSVG([]), /No data points/);
});

test('sparkline, columns and bars handle empty and normal input', () => {
  assert.equal(sparklineSVG([]), '');
  assert.match(sparklineSVG([1, 5, 2]), /<polyline/);
  assert.match(columnsSVG([]), /No events/);
  const c = columnsSVG([{ t: '2026-01-01T00:00:00Z', count: 3 }, { t: '2026-01-01T01:00:00Z', count: 6 }]);
  assert.equal((c.match(/class="col"/g) || []).length, 2);
  const b = barChartSVG([{ label: 'a<b', value: 5 }, { label: 'c', value: 10 }]);
  assert.ok(b.includes('a&lt;b'));
  assert.equal((b.match(/class="col"/g) || []).length, 2);
});

test('pie slices add up to a full circle and are proportional', () => {
  const s = pieSlices([{ label: 'a', value: 1 }, { label: 'b', value: 3 }]);
  assert.equal(s[0].frac, 0.25);
  assert.ok(Math.abs(s[1].end - Math.PI * 2) < 1e-9);
  assert.equal(s[1].start, s[0].end);
  assert.deepEqual(pieSlices([{ label: 'z', value: 0 }]).map((x) => x.frac), [0]);
  assert.match(pieSVG([{ label: 'z', value: 0 }]), /No data/);
  assert.equal((pieSVG([{ label: 'a', value: 1 }, { label: 'b', value: 1 }]).match(/<path/g) || []).length, 2);
});

test('a single full-circle slice still produces a drawable arc', () => {
  const d = arcPath(50, 50, 40, 0, Math.PI * 2);
  assert.match(d, /A40,40 0 1 1/);
  assert.ok(!d.includes('NaN'));
});

test('dashboard panels pick label and value columns and render each visual', () => {
  const r = { columns: ['src_ip', 'count'], rows: [{ src_ip: '1.1.1.1', count: 5 }, { src_ip: '2.2.2.2', count: 2 }], matched: 7, truncated: false };
  const lv = labelValue(r);
  assert.equal(lv.labelCol, 'src_ip');
  assert.equal(lv.valueCol, 'count');
  assert.match(vizHTML('bar', r), /<svg/);
  assert.match(vizHTML('pie', r), /class="pie"/);
  assert.match(vizHTML('table', r), /<table/);
  assert.match(vizHTML('stat', r), /class="big">5</);
  assert.match(vizHTML('line', r), /needs a timechart/);
  assert.match(vizHTML('line', timechart), /<polyline/);
  assert.match(vizHTML('bar', { columns: ['a'], rows: [{ a: 'x' }], matched: 1 }), /no numeric column/);
  assert.match(vizHTML('table', { columns: ['a'], rows: [], matched: 0 }), /No rows/);
});

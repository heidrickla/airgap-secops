// Turns a query result into one dashboard panel's markup. Pure, so tests can call it.
import { esc, fmtNum } from './util.js';
import { seriesFromResult, lineChartSVG, barChartSVG, pieSVG } from './charts.js';
import { tableHTML } from './ui.js';
import { panelMapHTML } from './geo-map.js';

export const VIZ = ['table', 'line', 'bar', 'pie', 'stat', 'map'];

// Label column and first numeric column, for bar, pie and stat panels.
export function labelValue(result) {
  const cols = (result.columns || []).filter((c) => c !== '_id');
  const first = result.rows[0] || {};
  const valueCol = cols.find((c, i) => i > 0 && typeof first[c] === 'number') || cols.find((c) => typeof first[c] === 'number');
  const labelCol = cols.find((c) => c !== valueCol);
  return { labelCol, valueCol, items: result.rows.slice(0, 12).map((r) => ({ label: labelCol ? String(r[labelCol]) : '', value: Number(r[valueCol]) || 0 })) };
}

export function vizHTML(viz, result) {
  if (!result) return '<p class="empty">No result.</p>';
  if (viz === 'line') {
    if (!result.series_span_secs) return '<p class="empty">A line panel needs a timechart query.</p>';
    return lineChartSVG(seriesFromResult(result).series, { width: 560, height: 220 });
  }
  if (!result.rows.length && viz !== 'stat') return '<p class="empty">No rows in this range.</p>';
  if (viz === 'map') return panelMapHTML(result);
  if (viz === 'bar' || viz === 'pie') {
    const { items, valueCol } = labelValue(result);
    if (!valueCol) return '<p class="empty">This query has no numeric column to draw.</p>';
    return viz === 'bar' ? barChartSVG(items, { width: 520 }) : pieSVG(items);
  }
  if (viz === 'stat') {
    const { valueCol, labelCol } = labelValue(result);
    const row = result.rows[0] || {};
    const v = valueCol ? row[valueCol] : result.matched;
    return `<div class="big">${esc(fmtNum(v))}</div><div class="dim small">${esc(valueCol || 'matched events')}${labelCol && row[labelCol] !== undefined ? ' for ' + esc(row[labelCol]) : ''}</div>`;
  }
  const cols = result.columns.filter((c) => c !== '_id');
  return tableHTML({ head: cols.map(esc), rows: result.rows.slice(0, 50).map((r) => cols.map((c) => ({ h: esc(r[c] ?? ''), c: typeof r[c] === 'number' ? 'n' : 'm' }))) });
}

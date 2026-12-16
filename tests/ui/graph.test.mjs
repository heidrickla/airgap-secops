import test from 'node:test';
import assert from 'node:assert/strict';
import { layoutGraph, diamond, neighbors } from '../../ui/graph.js';
import * as pg from '../../ui/playbook-graph.js';

const nodes = [
  { id: 'a1', type: 'alert' }, { id: 'a2', type: 'alert' }, { id: 'a3', type: 'alert' },
  { id: 'ip:1', type: 'entity' }, { id: 'user:x', type: 'entity' }, { id: 'host:h', type: 'entity' },
];
const edges = [
  { from: 'a1', to: 'ip:1' }, { from: 'a1', to: 'user:x' }, { from: 'a2', to: 'user:x' },
  { from: 'a2', to: 'host:h' }, { from: 'a3', to: 'host:h' }, { from: 'a3', to: 'nope' },
];

test('layout places every node inside the box with finite, distinct positions', () => {
  const W = 640, H = 420;
  const pos = layoutGraph(nodes, edges, { width: W, height: H, padX: 80, padY: 40 });
  assert.equal(pos.size, nodes.length);
  const seen = new Set();
  for (const [id, p] of pos) {
    assert.ok(Number.isFinite(p.x) && Number.isFinite(p.y), id);
    assert.ok(p.x >= 80 - 1e-6 && p.x <= W - 80 + 1e-6, `${id} x ${p.x}`);
    assert.ok(p.y >= 40 - 1e-6 && p.y <= H - 40 + 1e-6, `${id} y ${p.y}`);
    seen.add(`${Math.round(p.x)},${Math.round(p.y)}`);
  }
  assert.equal(seen.size, nodes.length);
});

test('layout is deterministic and keeps nodes apart', () => {
  const a = layoutGraph(nodes, edges);
  const b = layoutGraph(nodes, edges);
  assert.deepEqual([...a], [...b]);
  const pts = [...a.values()];
  for (let i = 0; i < pts.length; i++) for (let j = i + 1; j < pts.length; j++) {
    assert.ok(Math.hypot(pts[i].x - pts[j].x, pts[i].y - pts[j].y) > 30);
  }
});

test('linked nodes end up nearer than unlinked ones on average', () => {
  const pos = layoutGraph(nodes, edges);
  const d = (a, b) => Math.hypot(pos.get(a).x - pos.get(b).x, pos.get(a).y - pos.get(b).y);
  const linked = edges.filter((e) => pos.has(e.to)).map((e) => d(e.from, e.to));
  const unlinked = [d('a1', 'host:h'), d('a3', 'user:x'), d('a1', 'a3'), d('ip:1', 'host:h')];
  const avg = (l) => l.reduce((x, y) => x + y, 0) / l.length;
  assert.ok(avg(linked) < avg(unlinked), `${avg(linked)} vs ${avg(unlinked)}`);
});

test('edge cases: empty, single node, ignored unknown ids, two nodes', () => {
  assert.equal(layoutGraph([], []).size, 0);
  const one = layoutGraph([{ id: 'x', type: 'alert' }], [], { width: 200, height: 100 });
  assert.deepEqual(one.get('x'), { x: 100, y: 50 });
  const two = layoutGraph([{ id: 'p', type: 'alert' }, { id: 'q', type: 'entity' }], [{ from: 'p', to: 'q' }]);
  assert.equal(two.size, 2);
  assert.ok(!Number.isNaN(two.get('p').x));
});

test('alert diamonds use numeric math even when given strings', () => {
  assert.equal(diamond('10.5', '20', 5), 'M10.5,15 L15.5,20 L10.5,25 L5.5,20 Z');
  assert.deepEqual([...neighbors(edges, 'user:x')].sort(), ['a1', 'a2']);
});

test('playbook graph: add, link rules and removal', () => {
  const g = pg.blankGraph();
  const q = pg.addNode(g, 'query', 10, 100);
  const n = pg.addNode(g, 'note', 10, 200);
  assert.equal(q, 'query1');
  assert.equal(pg.addNode(g, 'query', 0, 0), 'query2');
  assert.equal(pg.addEdge(g, 'trigger', q), true);
  assert.equal(pg.addEdge(g, 'trigger', q), false, 'no duplicate links');
  assert.equal(pg.addEdge(g, q, q), false, 'no self links');
  assert.equal(pg.addEdge(g, q, 'trigger'), false, 'nothing flows into the trigger');
  assert.equal(pg.addEdge(g, q, 'missing'), false);
  assert.equal(pg.addEdge(g, q, n), true);
  pg.removeEdge(g, q, n);
  assert.equal(g.edges.length, 1);
  pg.addEdge(g, q, n);
  pg.removeNode(g, q);
  assert.ok(!g.nodes.some((x) => x.id === q));
  assert.equal(g.edges.length, 0);
});

test('playbook graph: edge curves leave the bottom of the source and enter the top of the target', () => {
  const d = pg.edgePath({ x: 0, y: 0 }, { x: 100, y: 200 });
  assert.ok(d.startsWith(`M${pg.NODE_W / 2},${pg.NODE_H}`));
  assert.ok(d.endsWith(`${100 + pg.NODE_W / 2},200`));
});

test('playbook graph: nodes without coordinates are layered from the trigger', () => {
  const g = { nodes: [{ id: 'trigger', kind: 'trigger', name: 'T' }, { id: 'a', kind: 'query', name: 'A' }, { id: 'b', kind: 'note', name: 'B' }], edges: [{ from: 'trigger', to: 'a' }, { from: 'a', to: 'b' }] };
  pg.autoLayout(g);
  const y = Object.fromEntries(g.nodes.map((n) => [n.id, n.y]));
  assert.ok(y.trigger < y.a && y.a < y.b);
  const before = JSON.stringify(g);
  pg.autoLayout(g);
  assert.equal(JSON.stringify(g), before, 'placed nodes stay put');
  assert.ok(pg.STEP_KINDS.includes('approve') && !pg.STEP_KINDS.includes('trigger'));
});

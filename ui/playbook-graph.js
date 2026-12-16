// The playbook builder's data model. A graph is {nodes:[{id,kind,name,x,y,params}], edges:[{from,to}]}.
export const NODE_W = 190;
export const NODE_H = 46;

// Step kinds from the design, with the properties each one edits.
export const KINDS = {
  trigger: { label: 'Trigger', props: [['on', 'Runs on (alert, incident_opened, manual)'], ['rules', 'Rule ids or severity']] },
  query: { label: 'Query', props: [['query', 'Query'], ['range', 'Range']] },
  enrich: { label: 'Enrich', props: [['entity', 'Entity']] },
  condition: { label: 'Condition', props: [['expr', 'Expression']] },
  set: { label: 'Set', props: [['field', 'Field (severity, assignee, status, tag)'], ['value', 'Value']] },
  note: { label: 'Note', props: [['text', 'Note text']] },
  notify: { label: 'Notify', props: [['connector', 'Connector'], ['message', 'Message']] },
  http: { label: 'HTTP call', props: [['connector', 'Connector'], ['method', 'Method'], ['path', 'Path']] },
  approve: { label: 'Approve', props: [['message', 'What the analyst approves']] },
  action: { label: 'Action', props: [['connector', 'Connector'], ['action', 'Action'], ['target', 'Target']] },
  script: { label: 'Script', props: [['code', 'Rhai script']] },
  email: { label: 'Email', props: [['subject', 'Subject'], ['body', 'Body (sent to the recipients on the Notifications page)']] },
};

export const STEP_KINDS = Object.keys(KINDS).filter((k) => k !== 'trigger');

export function blankGraph() {
  return { nodes: [{ id: 'trigger', kind: 'trigger', name: 'Trigger', x: 40, y: 30, params: {} }], edges: [] };
}

export function nextId(graph, kind) {
  let i = 1;
  while (graph.nodes.some((n) => n.id === `${kind}${i}`)) i++;
  return `${kind}${i}`;
}

export function addNode(graph, kind, x, y) {
  const id = nextId(graph, kind);
  graph.nodes.push({ id, kind, name: KINDS[kind] ? KINDS[kind].label : kind, x, y, params: {} });
  return id;
}

// No self links, no duplicates, nothing flows into the trigger.
export function addEdge(graph, from, to) {
  const ids = new Set(graph.nodes.map((n) => n.id));
  const target = graph.nodes.find((n) => n.id === to);
  if (from === to || !ids.has(from) || !target || target.kind === 'trigger') return false;
  if (graph.edges.some((e) => e.from === from && e.to === to)) return false;
  graph.edges.push({ from, to });
  return true;
}

export function removeNode(graph, id) {
  graph.nodes = graph.nodes.filter((n) => n.id !== id);
  graph.edges = graph.edges.filter((e) => e.from !== id && e.to !== id);
}

export function removeEdge(graph, from, to) {
  graph.edges = graph.edges.filter((e) => !(e.from === from && e.to === to));
}

// Bottom-centre of the source to top-centre of the target, as a cubic curve.
export function edgePath(a, b) {
  const x0 = a.x + NODE_W / 2, y0 = a.y + NODE_H;
  const x1 = b.x + NODE_W / 2, y1 = b.y;
  const dy = Math.max(Math.abs(y1 - y0) / 2, 24);
  return `M${x0},${y0} C${x0},${y0 + dy} ${x1},${y1 - dy} ${x1},${y1}`;
}

// Places nodes that arrive without coordinates in layers by distance from the trigger.
export function autoLayout(graph) {
  if (graph.nodes.every((n) => Number.isFinite(n.x) && Number.isFinite(n.y))) return graph;
  const depth = new Map();
  const roots = graph.nodes.filter((n) => n.kind === 'trigger' || !graph.edges.some((e) => e.to === n.id));
  const queue = roots.map((r) => (depth.set(r.id, 0), r.id));
  while (queue.length) {
    const id = queue.shift();
    for (const e of graph.edges) {
      if (e.from === id && !depth.has(e.to)) { depth.set(e.to, depth.get(id) + 1); queue.push(e.to); }
    }
  }
  const perLayer = new Map();
  for (const n of graph.nodes) {
    const d = depth.get(n.id) ?? 0;
    const k = perLayer.get(d) || 0;
    perLayer.set(d, k + 1);
    n.x = 40 + k * (NODE_W + 40);
    n.y = 30 + d * (NODE_H + 50);
  }
  return graph;
}

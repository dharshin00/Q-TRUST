import { agents as exampleAgents, resources as exampleResources, preview } from './walkthrough.js';

const pages = {
  home: 'Q-TRUST Security Gateway', login: 'Authentication', overview: 'Security overview', agents: 'Agent registry',
  identity: 'Agent identity', policy: 'Zero Trust policies', tools: 'Tool and resource registry',
  requests: 'Live request inspection', messages: 'Agent communication', memory: 'Memory integrity',
  threats: 'Threat detection', events: 'Security event timeline', lab: 'Controlled laboratory',
  crypto: 'Cryptographic laboratory', research: 'Research evaluation', audit: 'Audit verification',
  settings: 'Settings and methodology'
};
const main = document.querySelector('main');
const navigation = document.querySelector('nav');
const logout = document.querySelector('#logout');
let token = '';
let role = '';
let view = 0;
let timer;
let overviewRange = '24h';
const canOperate = () => role === 'operator';
const sidebar = document.querySelector('#sidebar');
const collapse = document.querySelector('#collapse');
collapse.onclick = () => {
  const collapsed = sidebar.classList.toggle('collapsed');
  collapse.textContent = collapsed ? '›' : '‹';
  collapse.setAttribute('aria-expanded', String(!collapsed));
  collapse.setAttribute('aria-label', collapsed ? 'Expand navigation' : 'Collapse navigation');
};

function el(tag, content, ...children) {
  const node = document.createElement(tag);
  if (content !== undefined) node.textContent = content;
  node.append(...children);
  return node;
}
function link(text, href) {
  const node = el('a', text);
  node.href = href;
  return node;
}
function button(label, work) {
  const node = el('button', label);
  node.onclick = async () => {
    node.disabled = true;
    const error = el('p');
    error.role = 'alert';
    const display = node.parentElement;
    display.querySelector('[role=alert]')?.remove();
    try { await work(); } catch (failure) { error.textContent = failure.message; display.append(error); }
    finally { node.disabled = false; }
  };
  return node;
}
function panel(...children) {
  const node = el('section', undefined, ...children);
  node.className = 'panel';
  return node;
}
function outcome(label) {
  const node = el('strong', label);
  node.className = ['ALLOW', 'Pass', 'active'].includes(label) ? 'good' :
    ['DENY', 'QUARANTINE', 'Fail', 'revoked', 'quarantined'].includes(label) ? 'bad' : 'warn';
  return node;
}
function table(headers, rows) {
  if (!rows.length) return el('p', 'No records match this view.');
  const head = el('thead', undefined, el('tr', undefined, ...headers.map(name => {
    const heading = el('th', name);
    heading.scope = 'col';
    return heading;
  })));
  const body = el('tbody', undefined, ...rows.map(values => el('tr', undefined,
    ...values.map(value => value instanceof Node ? el('td', undefined, value) : el('td', String(value ?? ''))))));
  return el('table', undefined, head, body);
}
function detail(label, data) {
  return el('details', undefined, el('summary', label), el('pre', JSON.stringify(data, null, 2)));
}
async function api(route, input) {
  const response = await fetch('/api/' + route, {
    method: input === undefined ? 'GET' : 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: input === undefined ? undefined : JSON.stringify(input)
  });
  const payload = await response.json();
  if (response.status === 401 && token) {
    token = '';
    role = '';
    location.hash = 'login';
  }
  if (!response.ok) throw new Error(payload.error ?? 'Request failed.');
  return payload;
}
function field(label, name, type = 'text') {
  const input = el('input');
  Object.assign(input, { name, type, required: true });
  return el('label', undefined, el('span', label), input);
}
function form(fields, label, work) {
  const node = el('form', undefined, ...fields, el('button', label));
  node.onsubmit = async event => {
    event.preventDefault();
    node.querySelector('[role=alert]')?.remove();
    const submit = node.querySelector('button');
    const label = submit.textContent;
    submit.disabled = true;
    submit.textContent = 'Working…';
    try { await work(Object.fromEntries(new FormData(node))); }
    catch (error) {
      const note = el('p', error.message);
      note.role = 'alert';
      node.append(note);
    } finally { submit.disabled = false; submit.textContent = label; }
  };
  return node;
}
function trace(decision) {
  const list = el('ol', undefined, ...decision.trace.map(step => el('li', step.replaceAll('_', ' '))));
  list.className = 'trace';
  return el('details', undefined, el('summary', decision.explanation), list,
    el('p', decision.remediation ?? 'Operation completed.'), detail('Decision record', decision));
}
function eventsTable(events) {
  return table(['Time', 'Event', 'Agent', 'Severity', 'Resource', 'Outcome', 'Decision trace'], events.map(row => [
    new Date(row.time).toLocaleString(), row.kind.replaceAll('_', ' '), row.agent, row.severity ?? 'info',
    row.data.resource ? [row.data.action, row.data.resource].join(' · ') : '—', row.data.outcome ? outcome(row.data.outcome) : '',
    row.kind === 'decision' ? trace(row.data) : detail('Event details', row.data)
  ]));
}
function graph(agents, interactions, registry) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('aria-label', 'Agent network by role');
  svg.classList.add('network-graph');
  let box = [0, 0, 760, 300];
  let drag;
  const draw = () => svg.setAttribute('viewBox', box.join(' '));
  function zoom(factor) {
    const next = Math.min(1520, Math.max(280, box[2] * factor));
    const height = next * 300 / 760;
    box = [box[0] + (box[2] - next) / 2, box[1] + (box[3] - height) / 2, next, height];
    draw();
  }
  svg.addEventListener('pointerdown', event => {
    if (event.target.closest('a')) return;
    drag = [event.clientX, event.clientY, box[0], box[1]];
    svg.setPointerCapture(event.pointerId);
  });
  svg.addEventListener('pointermove', event => {
    if (!drag) return;
    const scale = box[2] / svg.clientWidth;
    box[0] = drag[2] - (event.clientX - drag[0]) * scale;
    box[1] = drag[3] - (event.clientY - drag[1]) * scale;
    draw();
  });
  for (const action of ['pointerup', 'pointercancel', 'lostpointercapture']) svg.addEventListener(action, () => { drag = null; });
  function shape(type, props, label, parent = svg) {
    const node = document.createElementNS(svg.namespaceURI, type);
    for (const [key, value] of Object.entries(props)) node.setAttribute(key, value);
    if (label) node.textContent = label;
    parent.append(node);
    return node;
  }
  function edge(from, to, status) {
    shape('line', { x1: from.x, y1: from.y, x2: to.x, y2: to.y, class: status });
  }
  const gateway = { x: 370, y: 145 };
  const shown = Object.keys(exampleAgents).flatMap((role, group) => agents.filter(agent => agent.role === role)
    .sort((a, b) => Number(b.status === 'quarantined') - Number(a.status === 'quarantined') || b.expires - a.expires)
    .slice(0, 3).map((agent, index) => ({ ...agent, x: 115 + index * 60, y: 38 + group * 54, index })));
  const positions = new Map(shown.map(agent => [agent.id, agent]));
  for (const node of shown) edge(node, gateway, 'topology');
  for (const [index, resource] of Object.keys(registry).entries()) {
    const target = { x: 525, y: 30 + index * 46 };
    edge(gateway, target, 'topology');
    shape('circle', { cx: target.x, cy: target.y, r: 5 });
    shape('text', { x: target.x + 13, y: target.y + 4 }, exampleResources[resource]?.name ?? resource);
  }
  const recorded = new Set();
  for (const event of interactions) {
    const from = positions.get(event.agent);
    if (!from || event.data.resource !== 'messages' || event.data.action !== 'send') continue;
    const to = positions.get(event.data.recipient);
    const status = { ALLOW: 'allowed', DENY: 'denied', REQUIRE_APPROVAL: 'pending' }[event.data.outcome];
    const key = [from.id, to?.id, status].join(':');
    if (!status || recorded.has(key) || (!to && status === 'allowed')) continue;
    recorded.add(key);
    if (!to) edge(from, gateway, status);
    else shape('path', { d: 'M ' + from.x + ' ' + from.y + ' Q 310 ' + ((from.y + to.y) / 2) + ' ' + to.x + ' ' + to.y,
      fill: 'none', class: status });
  }
  shape('circle', { cx: gateway.x, cy: gateway.y, r: 19, class: 'gateway-node' });
  shape('text', { x: gateway.x, y: gateway.y + 39, 'text-anchor': 'middle' }, 'Gateway');
  for (const agent of shown) {
    const name = exampleAgents[agent.role].replace(' Agent', '');
    const status = agent.status === 'active' && agent.expires <= Date.now() ? 'expired' : agent.status;
    if (agent.index === 0) shape('text', { x: 12, y: agent.y + 4 }, name);
    const anchor = shape('a', { href: '#identity/' + agent.id, 'aria-label': name + ' · ' + status + ' · ' + agent.id });
    shape('title', {}, name + ' · ' + status + ' · ' + agent.id, anchor);
    shape('circle', { cx: agent.x, cy: agent.y, r: 10, class: status }, null, anchor);
    shape('text', { x: agent.x, y: agent.y + 25, 'text-anchor': 'middle' }, String(agent.index + 1), anchor);
  }
  draw();
  const controls = el('div', undefined, button('Zoom in', () => zoom(.8)), button('Zoom out', () => zoom(1.25)),
    button('Reset', () => { box = [0, 0, 760, 300]; draw(); }));
  controls.className = 'toolbar';
  return el('div', undefined, controls, svg,
    el('p', 'Up to three identities per role. Drag to pan and select a node for identity details.'));
}

function choice(label, name, options, selected) {
  const control = el('select', undefined, ...options.map(([value, text]) => {
    const item = el('option', text);
    item.value = value;
    return item;
  }));
  control.name = name;
  if (selected !== undefined) control.value = selected;
  return el('label', label, control);
}
const ranges = [['all', 'All time'], ['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days']];

function bars(entries, total, fraction = false) {
  const list = el('ul');
  list.className = 'chart-bars';
  for (const [label, value] of entries) {
    const bar = el('progress');
    bar.max = total || 1;
    bar.value = value;
    bar.setAttribute('aria-label', label);
    list.append(el('li', undefined, el('span', label.replaceAll('_', ' ')), bar,
      el('strong', fraction ? (value * 100).toFixed(1) + '%' : value)));
  }
  return list;
}
function activityChart(activity) {
  const chart = el('div');
  chart.className = 'activity-chart';
  const maximum = Math.max(1, ...activity.map(slot => slot.count));
  for (const slot of activity) {
    const bar = el('meter');
    bar.max = maximum;
    bar.value = slot.count;
    bar.title = new Date(slot.timestamp).toLocaleString() + ' · ' + slot.count + ' requests';
    bar.setAttribute('aria-label', bar.title);
    chart.append(bar);
  }
  return chart;
}

function walkthrough() {
  function select(label, entries, value) {
    const control = el('select', undefined, ...Object.entries(entries).map(([id, name]) => {
      const option = el('option', name);
      option.value = id;
      return option;
    }));
    control.value = value;
    return [el('label', label, control), control];
  }
  function checkbox(label, checked) {
    const input = el('input');
    input.type = 'checkbox';
    input.checked = checked;
    const wrapper = el('label', undefined, input, el('span', label));
    wrapper.className = 'sim-toggle';
    return [wrapper, input];
  }
  const [agentLabel, agent] = select('Requesting agent', exampleAgents, 'research');
  const [resourceLabel, resource] = select('Requested resource',
    Object.fromEntries(Object.entries(exampleResources).map(([id, item]) => [id, item.name])), 'financials');
  const [signatureLabel, signature] = checkbox('Assume valid PQC request signature', true);
  const [indicatorLabel, indicator] = checkbox('Simulate prompt injection indicator', false);
  const controls = panel(el('h2', 'Request'), agentLabel, resourceLabel, signatureLabel, indicatorLabel);
  const evaluation = panel(el('h2', 'Security evaluation'));
  const results = el('div');
  results.setAttribute('aria-live', 'polite');
  evaluation.append(results);
  function refresh() {
    const result = preview({ agent: agent.value, resource: resource.value, signature: signature.checked, indicator: indicator.checked });
    const trace = el('dl', undefined, ...result.checks.flatMap(([name, passed]) => {
      const status = el('dd', passed ? 'Passed' : 'Failed');
      status.className = passed ? 'good' : 'bad';
      return [el('dt', name), status];
    }));
    trace.className = 'sim-trace';
    const verdict = el('strong', result.decision);
    verdict.className = 'sim-verdict ' + ({ 'ACCESS ALLOWED': 'good', 'ACCESS DENIED': 'bad' }[result.decision] ?? 'warn');
    const summary = el('div', undefined, el('span', 'Final policy decision'), verdict, el('p', result.reason));
    summary.className = 'sim-result';
    results.replaceChildren(trace, summary);
  }
  for (const control of [agent, resource, signature, indicator]) control.addEventListener('change', refresh);
  refresh();
  const layout = el('section', undefined, controls, evaluation);
  layout.className = 'sim-grid';
  return panel(el('h2', 'Gateway walkthrough'),
    el('p', 'Illustrative simulation. The switches model verification and inspection outcomes without submitting a live request.'), layout);
}

function methodology() {
  return [panel(el('h2', 'Research potential'),
    table(['Research dimension', 'Evaluation'], [
      ['Zero Trust effectiveness', 'Unauthorised access rejection'], ['PQC identity', 'Authentication latency and cryptographic overhead'],
      ['Prompt security', 'Detection and false-positive rates'], ['Memory integrity', 'Tampering detection'],
      ['Runtime monitoring', 'Behavioural anomaly detection'], ['Overall architecture', 'Security and performance trade-offs']
    ]),
    el('p', undefined, el('em', 'Q-TRUST: A Quantum-Resilient Zero Trust Security Architecture for Autonomous AI Agent Ecosystems — Design, Implementation and Experimental Evaluation.'))),
    panel(el('h2', 'Prototype verification'), el('p', '14 of 15 prototype milestones verified. Enterprise identity and external operational integrations remain pending.'))];
}

const views = {
  home: async () => {
    const hero = panel(el('h2', 'Authorize every agent action.'), el('p',
      'AI agents can work across tools, data and one another. Q-TRUST checks identity, policy and risk before a proposed action becomes a real operation.'),
      link('Launch security console', token ? '#overview' : '#login'));
    hero.className = 'panel hero';
    const architecture = el('ol', undefined, ...['Agent signs', 'Gateway verifies', 'Policy evaluates', 'Broker executes', 'Audit records']
      .map(step => el('li', step)));
    architecture.className = 'architecture-flow';
    return [hero, panel(el('h2', 'How Q-TRUST works'), architecture,
      el('p', 'ML-DSA-65 authenticates requests. ML-KEM-768 establishes mailbox keys. Least-privilege policies, memory integrity and activity monitoring constrain execution.')),
      walkthrough()];
  },
  login: async () => {
    const password = field('Console password', 'password', 'password');
    const input = password.querySelector('input');
    input.autocomplete = 'current-password';
    input.minLength = 16;
    input.maxLength = 256;
    const toggle = button('Show password', () => {
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      toggle.textContent = show ? 'Hide password' : 'Show password';
      toggle.setAttribute('aria-pressed', String(show));
    });
    toggle.type = 'button';
    toggle.setAttribute('aria-pressed', 'false');
    const login = form([choice('Console role', 'role', [['operator', 'Operator'], ['analyst', 'Analyst']]), password, toggle], 'Sign in', async data => {
      const session = await api('login', data);
      token = session.token;
      role = session.role;
      location.hash = 'overview';
    });
    login.className = 'login-form';
    const card = panel(el('h2', 'Q-TRUST console'), el('p', 'Use the credential configured for your local role.'), login);
    card.classList.add('login-card');
    return [card];
  },
  overview: async current => {
    const range = overviewRange;
    const [summary, agents, events, tools] = await Promise.all([
      'overview?range=' + range, 'agents', 'events?range=' + range, 'tools'
    ].map(name => api(name)));
    const labels = { active: 'Active agents', quarantined: 'Quarantined agents', events: 'Security events',
      allowed: 'Allowed requests', denied: 'Denied requests', approvals: 'Pending approvals',
      authenticationFailures: 'Authentication failures', replays: 'Replay detections',
      memoryViolations: 'Memory integrity violations', promptAlerts: 'Prompt security alerts' };
    const cards = el('div', undefined, ...Object.entries(labels).map(([name, label]) => {
      const number = el('strong', summary[name]);
      number.className = 'metric';
      return panel(el('span', label), number);
    }));
    cards.className = 'cards overview-cards';
    const filter = choice('Event time range', 'range', ranges, range);
    filter.onchange = event => { overviewRange = event.target.value; render(); };
    const toolbar = el('div', undefined, filter, ...(canOperate() ? [button('Run five-agent workflow', async () => {
      await api('demo', {});
      if (current === view) render();
    })] : []));
    toolbar.className = 'toolbar';
    const charts = el('div', undefined, panel(el('h2', 'Request activity'), activityChart(summary.activity)),
      panel(el('h2', 'Policy decisions'), bars(['ALLOW', 'DENY', 'REQUIRE_APPROVAL', 'QUARANTINE'].map(key => [key, summary.distribution[key] ?? 0]),
        Object.values(summary.distribution).reduce((sum, value) => sum + value, 0))),
      panel(el('h2', 'Threat severity'), bars(['info', 'medium', 'high'].map(key => [key, summary.severity[key] ?? 0]), summary.events)));
    charts.className = 'dashboard-charts';
    const activity = panel(el('h2', 'Agent network'), el('p', 'Teal shows allowed communication, dashed red shows denied, and dotted amber shows pending when recorded.'),
      agents.length ? graph(agents, events, tools) : el('p', 'Enroll an agent or run the simulated workflow.'));
    const overview = el('div', undefined, charts, activity);
    overview.className = 'overview-analysis';
    return [toolbar, cards, overview, panel(el('h2', 'Recent security events'), eventsTable(events.slice(0, 8)))];
  },
  agents: async () => {
    const agents = await api('agents');
    const role = el('select', undefined, ...['finance', 'hr', 'research', 'developer', 'coordinator'].map(name => el('option', name)));
    role.name = 'role';
    return [panel(table(['Agent', 'Role', 'Status', 'Credential expiration'], agents.map(agent => [
      link(agent.id, '#identity/' + agent.id), agent.role, outcome(agent.status), new Date(agent.expires).toLocaleString()
    ]))), ...(canOperate() ? [panel(el('h2', 'Enroll public identity'), form([
      field('Agent ID', 'id'), el('label', 'Role', role), field('ML-DSA-65 SPKI (base64)', 'publicKey'),
      field('Expiration (UTC epoch ms)', 'expires', 'number')
    ], 'Enroll', async input => { await api('agents', { ...input, expires: Number(input.expires) }); render(); }))] : [])];
  },
  identity: async (_current, id) => {
    const [agents, tools] = await Promise.all([api('agents'), api('tools')]);
    const agent = agents.find(item => item.id === id);
    if (!agent) return [link('Select an agent in the registry', '#agents')];
    const events = await api('events?agent=' + encodeURIComponent(id));
    return [panel(el('h2', id), outcome(agent.status), el('p', agent.role + ' · ' + agent.fingerprint),
      el('p', 'Tools: ' + Object.entries(tools).filter(([, tool]) => tool.role === agent.role).map(([name]) => name).join(', ')),
      ...['quarantine', 'release', 'revoke'].filter(operation => canOperate() && agent.status !== 'revoked' &&
        (operation === 'release' ? agent.status === 'quarantined' : operation === 'revoke' || agent.status === 'active'))
        .map(operation => button(operation, async () => {
          if (operation === 'revoke' && !confirm('Permanently revoke this credential?')) return;
          await api('lifecycle', { id, operation }); render();
        })),
      ...(!canOperate() || agent.status === 'revoked' ? [] : [form([field('New ML-DSA-65 SPKI (base64)', 'publicKey'),
        field('New expiration (UTC epoch ms)', 'expires', 'number')], 'Rotate key', async input => {
        await api('lifecycle', { id, operation: 'rotate', publicKey: input.publicKey, expires: Number(input.expires) }); render();
      })])), panel(el('h2', 'Agent security activity'), eventsTable(events))];
  },
  policy: async () => {
    const [tools, approvals] = await Promise.all([api('tools'), api('approvals')]);
    return [panel(el('h2', 'Active policy'), el('p', 'Deny by default. Tool role and action, memory ownership, message participant, credential freshness and rolling limits are enforced on every signed request.'),
      table(['Resource', 'Role', 'Action', 'Limit per minute', 'Approval', 'Availability'],
        Object.entries(tools).map(([name, tool]) => [name, tool.role, tool.action, tool.limit, tool.approval ? 'Required' : 'None',
          canOperate() ? button(tool.enabled ? 'Disable' : 'Enable', async () => {
            await api('tool-policy', { resource: name, enabled: !tool.enabled }); render();
          }) : tool.enabled ? 'Enabled' : 'Disabled']))),
    panel(el('h2', 'Human approvals'), table(['Agent', 'Binding', 'Expiry', 'State', 'Review'],
      approvals.map(approval => [approval.agent, detail('Operation digest', approval.binding), new Date(approval.expires).toLocaleString(),
        approval.used ? 'used' : approval.state, el('div', undefined, ...(canOperate() && approval.state === 'pending' && approval.expires > Date.now() ?
          [button('Approve', async () => { await api('approvals', { id: approval.id, approved: true }); render(); }),
           button('Reject', async () => { await api('approvals', { id: approval.id, approved: false }); render(); })] : []))])))];
  },
  tools: async () => [panel(table(['Tool', 'Purpose', 'Sensitivity', 'Contract'],
    Object.entries(await api('tools')).map(([name, tool]) => [name, tool.description, tool.sensitivity, detail('Tool schema', tool)])))],
  requests: async current => {
    const [agents, tools] = await Promise.all([api('demo-agents'), api('tools')]);
    const container = panel(eventsTable(await api('events?kind=decision')));
    const decisionOutput = panel(el('p', 'Submit a controlled request to inspect its live decision.'));
    const controls = panel(el('h2', 'Submit a signed request'),
      el('p', 'Q-TRUST signs on behalf of a local demonstration agent and submits the operation to the real gateway.'));
    const usable = agents.filter(agent => agent.expires > Date.now());
    if (!canOperate()) controls.append(el('p', 'Operators can submit controlled requests. Analysts can inspect recorded decisions.'));
    else if (!usable.length) controls.append(button('Start demonstration agents', async () => {
      await api('demo', { prepareOnly: true });
      render();
    }));
    else {
      const agentChoice = choice('Demonstration agent', 'agent', usable.map(agent => [agent.id, exampleAgents[agent.role] + ' · ' + agent.status]));
      const scenario = choice('Scenario', 'scenario', [['standard', 'Permitted request'], ['permission-check', 'Unauthorised resource'],
        ['content-check', 'Synthetic content indicator']]);
      const toolChoice = choice('Tool and resource', 'resource', []);
      const resource = toolChoice.querySelector('select');
      const approval = field('Approval ID (optional)', 'approvalId');
      approval.querySelector('input').required = false;
      const submit = form([agentChoice, scenario, toolChoice, approval], 'Submit to gateway', async input => {
        const { decision, result } = await api('demo-request', input);
        const explanation = trace(decision);
        explanation.open = true;
        decisionOutput.replaceChildren(el('h2', 'Live gateway decision'), outcome(decision.outcome),
          table(['Agent', 'Resource', 'Identity', 'Policy', 'Risk score'], [[
            decision.agent, decision.action + ' · ' + decision.resource, decision.identity, decision.policy, decision.risk
          ]]), explanation, ...(result?.approvalId ? [el('p', 'Approval ID: ' + result.approvalId), link('Review approval queue', '#policy')] : []));
        container.replaceChildren(eventsTable(await api('events?kind=decision')));
      });
      function populate() {
        const selected = usable.find(agent => agent.id === agentChoice.querySelector('select').value);
        const test = scenario.querySelector('select').value;
        const options = Object.entries(tools).filter(([, tool]) =>
          (test === 'permission-check' ? tool.role !== selected.role : tool.role === selected.role) &&
          (test !== 'content-check' || Object.keys(tool.fields).length));
        resource.replaceChildren(...options.map(([id, tool]) => {
          const item = el('option', (exampleResources[id]?.name ?? id) + ' · ' + tool.action);
          item.value = id;
          return item;
        }));
        resource.disabled = !options.length;
        submit.querySelector('button').disabled = !options.length;
      }
      agentChoice.onchange = scenario.onchange = populate;
      populate();
      controls.append(submit);
    }
    if (current === view) timer = setInterval(async () => {
      try {
        const events = await api('events?kind=decision');
        if (current === view && !container.querySelector('details[open]')) container.replaceChildren(eventsTable(events));
      } catch (error) {
        if (current === view) container.replaceChildren(el('p', error.message));
      }
    }, 5000);
    return [controls, decisionOutput, container];
  },
  messages: async () => [panel(table(['Message', 'Sender', 'Recipient', 'Expiration'],
    (await api('messages')).map(message => [message.id, link(message.sender, '#identity/' + message.sender),
      link(message.recipient, '#identity/' + message.recipient), new Date(message.expires).toLocaleString()])))],
  memory: async () => [panel(table(['Owner', 'Record', 'Version', 'Status'],
    (await api('memory')).map(record => [record.owner, record.name, record.version, record.quarantined ? outcome('quarantined') : 'Stored']))),
    ...(canOperate() ? [panel(form([field('Owner', 'owner'), field('Record', 'name'), field('Version', 'version', 'number')], 'Restore verified version',
      async input => { await api('restore', { ...input, version: Number(input.version) }); render(); }))] : [])],
  threats: async () => {
    const rows = await api('alerts');
    return [el('p', 'Severity is assigned from recorded outcomes and triggered controls.'),
      panel(table(['Time', 'Alert', 'Agent', 'Severity', 'State', 'Decision'], rows.map(row => [
        new Date(row.time).toLocaleString(), row.data.trace?.at(-1)?.replaceAll('_', ' ') ?? row.kind, row.agent, row.severity,
        row.acknowledged ? 'Acknowledged' : canOperate() ? button('Acknowledge', async () => {
          await api('alerts', { sequence: row.seq }); render();
        }) : 'Open', row.kind === 'decision' ? trace(row.data) : detail('Event details', row.data)
      ])))];
  },
  events: async () => {
    const results = panel();
    const filters = [
      field('Search recorded events', 'q'), field('Agent ID', 'agent'),
      choice('Category', 'kind', [['', 'All categories'], ...['decision', 'registration', 'operator_login', 'operator_login_denied',
        'quarantine', 'release', 'revoke', 'rotate', 'approval', 'approval_requested', 'memory_restore', 'tool_policy_update',
        'lab_run', 'demo_run', 'alert_acknowledged', 'threshold_updated'].map(name => [name, name.replaceAll('_', ' ')])]),
      choice('Severity', 'severity', [['', 'All severities'], ['high', 'High'], ['medium', 'Medium'], ['info', 'Informational']]),
      choice('Decision', 'decision', [['', 'All decisions'], ...['ALLOW', 'DENY', 'REQUIRE_APPROVAL', 'QUARANTINE'].map(name => [name, name.replaceAll('_', ' ')])]),
      choice('Time range', 'range', ranges)
    ];
    for (const field of filters) {
      const input = field.querySelector('input');
      if (input) input.required = false;
    }
    let query = new URLSearchParams();
    let history = [];
    const filter = form(filters, 'Apply filters', async input => {
      query = new URLSearchParams(input);
      history = [];
      await display();
    });
    async function download(format) {
      const exportQuery = new URLSearchParams(query);
      exportQuery.delete('before');
      exportQuery.set('format', format);
      const response = await fetch('/api/events-export?' + exportQuery, { headers: { Authorization: 'Bearer ' + token } });
      if (!response.ok) throw new Error('Event export failed.');
      const url = URL.createObjectURL(await response.blob());
      const anchor = link('', url);
      anchor.download = 'qtrust-events.' + format;
      anchor.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
    async function display() {
      const rows = await api('events?' + query);
      const toolbar = el('div', undefined, button('Export CSV', () => download('csv')), button('Export JSON', () => download('json')));
      toolbar.className = 'toolbar';
      if (history.length) toolbar.append(button('Newer events', async () => {
        const cursor = history.pop();
        if (cursor) query.set('before', cursor);
        else query.delete('before');
        await display();
      }));
      if (rows.length === 100) toolbar.append(button('Older events', async () => {
        history.push(query.get('before'));
        query.set('before', rows.at(-1).seq);
        await display();
      }));
      results.replaceChildren(toolbar, eventsTable(rows));
    }
    await display();
    return [filter, results];
  },
  lab: async () => {
    const scenarios = await api('lab');
    const results = panel(el('p', 'Run a check to see measured gateway decisions.'));
    const show = rows => results.replaceChildren(table(['Scenario', 'Expected', 'Actual', 'Controls and explanation', 'Time', 'Result'],
      rows.map(row => [row.description, row.expected, outcome(row.actual), detail(row.explanation, row.controls),
        row.elapsedMs.toFixed(2) + ' ms', outcome(row.passed ? 'Pass' : 'Fail')])));
    const selection = choice('Scenario', 'scenario', scenarios.map(item => [item.id, item.description]));
    const controls = el('div', undefined, selection,
      button('Run selected check', async () => show(await api('lab', { scenario: selection.querySelector('select').value }))),
      button('Run gateway checks', async () => show(await api('lab', {}))));
    controls.className = 'toolbar';
    return [el('p', 'Each scenario runs against the real gateway with isolated synthetic state.'),
      canOperate() ? controls : panel(table(['Scenario', 'Expected'], scenarios.map(item => [item.description, item.expected]))), results];
  },
  crypto: async () => {
    const data = await api('crypto');
    return [panel(table(['Property', 'Value'], Object.entries(data).map(([key, value]) =>
      [key, key === 'mailboxPublicKey' ? detail('Public SPKI', value) : value])))];
  },
  research: async () => {
    const data = await api('evaluation');
    const percent = value => (value * 100).toFixed(1) + '%';
    return [el('p', data.method),
      panel(el('h2', 'Held-out detection by configuration'), bars(data.configurations.map(row => [row.name, row.detectionRate]), 1, true)),
      panel(table(['Configuration', 'Cases', 'Blocking', 'Detection', 'False positives', 'Acceptance', 'Median / p95'],
        data.configurations.map(row => [row.name, row.count, percent(row.blockingRate), percent(row.detectionRate),
          percent(row.falsePositiveRate), percent(row.acceptanceRate), row.medianMs.toFixed(3) + ' / ' + row.p95Ms.toFixed(3) + ' ms']))),
      panel(el('h2', 'Cryptographic overhead'), table(['Algorithm', 'Public key', 'Signature', 'Median sign', 'Median verify'],
        data.primitives.map(row => [row.algorithm, row.publicSpkiBytes + ' B', row.signatureBytes + ' B',
          row.medianSignMs.toFixed(3) + ' ms', row.medianVerifyMs.toFixed(3) + ' ms'])), detail('Full experimental data', data)),
      ...methodology()];
  },
  audit: async () => {
    const verification = await api('audit');
    return [panel(outcome(verification.valid ? 'Pass' : 'Fail'), el('p', verification.count + ' audit entries verified.'),
      el('code', verification.head), el('p', 'Keep the count and head in an independently trusted location to detect replacement or truncation.'),
      button('Verify again', render))];
  },
  settings: async () => {
    const settings = await api('settings');
    const threshold = field('Quarantine threshold (1–100)', 'threshold', 'number');
    Object.assign(threshold.querySelector('input'), { min: 1, max: 100, value: settings.threshold });
    return [panel(el('h2', 'Security thresholds'), el('p', 'Current quarantine threshold: ' + settings.threshold),
      ...(canOperate() ? [form([threshold], 'Save threshold', async data => {
        await api('settings', { threshold: Number(data.threshold) }); render();
      })] : [])),
      panel(el('h2', 'Trust boundaries'),
        el('p', 'Agent keys stay with their clients. The trusted gateway inspects message plaintext before storing encrypted messages. The console uses local operator and analyst credentials.'),
        el('p', 'External identity federation and SIEM forwarding require deployment-specific integration.'))];
  }
};

async function render() {
  const current = ++view;
  clearInterval(timer);
  const [requested, argument] = location.hash.slice(1).split('/');
  let page = Object.hasOwn(pages, requested) ? requested : 'home';
  if (!token && !['home', 'login'].includes(page)) page = 'login';
  const groups = [
    ['Console', [['overview', '◫'], ['agents', '◎'], ['policy', '◇'], ['tools', '▦']]],
    ['Operations', [['requests', '⇄'], ['messages', '✉'], ['memory', '▤'], ['threats', '△'], ['events', '≡'], ['audit', '✓']]],
    ['Evaluation', [['lab', '◈'], ['crypto', '⌘'], ['research', '◒'], ['settings', '⚙']]]
  ];
  function item(key, symbol, label = pages[key]) {
    const result = link('', '#' + key);
    const icon = el('span', symbol);
    icon.setAttribute('aria-hidden', 'true');
    result.append(icon, el('span', label));
    result.title = label;
    result.setAttribute('aria-label', label);
    if (key === page || (key === 'agents' && page === 'identity')) result.setAttribute('aria-current', 'page');
    return result;
  }
  navigation.replaceChildren(item('home', '⬡', 'Product home'), ...(token ?
    groups.map(([heading, entries]) => el('section', undefined, el('h2', heading), ...entries.map(([key, symbol]) => item(key, symbol)))) :
    [item('login', '→', 'Console sign-in')]));
  logout.hidden = !token;
  document.querySelector('#session-role').textContent = token ? role : '';
  document.querySelector('#breadcrumb').textContent = token ? 'Security operations / ' + pages[page] : 'Agent security platform';
  document.body.dataset.page = page;
  document.body.dataset.role = role;
  const name = el('h1', pages[page]);
  const loading = el('p', 'Loading…');
  loading.role = 'status';
  main.replaceChildren(name, loading);
  try {
    const contents = await views[page](current, argument);
    if (current === view) main.replaceChildren(name, ...contents);
  } catch (error) {
    const note = el('p', error.message);
    note.role = 'alert';
    if (current === view) main.replaceChildren(name, note, button('Retry', render));
  }
}
logout.onclick = async () => {
  try { await api('logout', {}); } finally { token = ''; role = ''; location.hash = 'login'; render(); }
};
window.addEventListener('hashchange', render);
render();

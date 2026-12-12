const ranked = `SELECT seq,time,kind,agent,data,
  COALESCE(json_extract(data,'$.outcome'),'') AS decision,
  CASE
    WHEN kind IN ('quarantine','revoke') OR json_extract(data,'$.outcome')='QUARANTINE'
      OR json_extract(data,'$.trace[#-1]') IN ('memory_integrity','message_integrity') THEN 'high'
    WHEN kind='operator_login_denied' OR json_extract(data,'$.outcome') IN ('DENY','REQUIRE_APPROVAL') THEN 'medium'
    ELSE 'info'
  END AS severity FROM events`;

export function timeScope(range, now = Date.now()) {
  const lengths = { '1h': 3600000, '24h': 86400000, '7d': 604800000 };
  const length = Object.hasOwn(lengths, range) ? lengths[range] : 0;
  return { now, since: length ? now - length : 0, length };
}

const tokens = (values, count = 30) => Array.isArray(values) ? values.filter(value =>
  typeof value === 'string' && /^[a-z][a-z0-9_]{0,63}$/.test(value)).slice(0, count) : [];
const code = value => typeof value === 'string' && /^[a-z][a-z0-9_.-]{0,79}$/i.test(value) ? value : undefined;
const identifier = value => typeof value === 'string' && /^[a-z0-9_-]{1,64}$/i.test(value) ? value : undefined;

export function events(store, query, limit = 100) {
  const { since } = timeScope(query.get('range'));
  const text = (query.get('q') ?? '').slice(0, 100).toLowerCase();
  const before = Number(query.get('before'));
  const after = Number(query.get('after'));
  const forward = Number.isSafeInteger(after) && after > 0;
  const boundary = forward ? after : Number.isSafeInteger(before) && before > 0 ? before : Number.MAX_SAFE_INTEGER;
  const rows = store.all(`WITH ranked AS (${ranked})
    SELECT * FROM ranked
    WHERE time>=? AND seq ${forward ? '>' : '<'} ?
      AND (?='' OR kind=?) AND (?='' OR agent=?)
      AND (?='' OR severity=?) AND (?='' OR decision=?)
      AND (?='' OR instr(lower(kind || ' ' || agent || ' ' || data),?)>0)
    ORDER BY seq ${forward ? 'ASC' : 'DESC'} LIMIT ?`,
  since, boundary, ...['kind', 'agent', 'severity', 'decision'].flatMap(key => {
    const value = query.get(key) ?? '';
    return [value, value];
  }), text, text, limit);
  return (forward ? rows.reverse() : rows).map(row => ({ ...row, data: JSON.parse(row.data) }));
}

export function exportEvents(store, query) {
  return events(store, query, 1000).map(row => {
    const data = row.data;
    return {
      sequence: row.seq, time: new Date(row.time).toISOString(), category: code(row.kind), severity: row.severity,
      agent: identifier(row.agent), decision: row.decision, resource: code(data.resource), action: code(data.action),
      identity: code(data.identity), policy: code(data.policy), controls: tokens(data.trace), indicators: tokens(data.indicators),
      correlationId: identifier(data.correlationId)
    };
  });
}

export function csv(rows) {
  const columns = ['sequence', 'time', 'category', 'severity', 'agent', 'decision', 'resource', 'action',
    'identity', 'policy', 'controls', 'indicators', 'correlationId'];
  const cell = value => {
    let text = Array.isArray(value) ? value.join('|') : String(value ?? '');
    if (/^\s*[=+\-@\t\r]/.test(text)) text = "'" + text;
    return '"' + text.replaceAll('"', '""') + '"';
  };
  return columns.join(',') + '\r\n' + rows.map(row => columns.map(name => cell(row[name])).join(',')).join('\r\n');
}

export function overview(store, range) {
  const { since, length, now } = timeScope(range);
  const span = length || Math.max(3600000, now - (store.get('SELECT MIN(time) AS oldest FROM events').oldest ?? now));
  const bin = Math.max(1, Math.ceil(span / 16));
  const start = now - bin * 16;
  const activity = Array.from({ length: 16 }, (_, index) => ({ timestamp: start + index * bin, count: 0 }));
  for (const row of store.all(`SELECT CAST((time-?)/? AS INTEGER) AS slot, COUNT(*) AS total
    FROM events WHERE kind='decision' AND time>=? AND time<=? GROUP BY slot`, start, bin, Math.max(since, start), now)) {
    activity[Math.min(row.slot, 15)].count += row.total;
  }
  const counts = store.get(`SELECT COUNT(*) AS events,
    COUNT(CASE WHEN kind='operator_login_denied' OR json_extract(data,'$.trace[#-1]') IN ('signature','credential','freshness') THEN 1 END) AS authenticationFailures,
    COUNT(CASE WHEN json_extract(data,'$.trace[#-1]')='replay' THEN 1 END) AS replays,
    COUNT(CASE WHEN json_extract(data,'$.trace[#-1]')='memory_integrity' THEN 1 END) AS memoryViolations,
    COUNT(CASE WHEN json_extract(data,'$.trace[#-1]')='content_inspection' THEN 1 END) AS promptAlerts
    FROM events WHERE time>=?`, since);
  const distribution = Object.fromEntries(store.all(`WITH ranked AS (${ranked})
    SELECT decision, COUNT(*) AS total FROM ranked WHERE time>=? AND decision<>'' GROUP BY decision`, since)
    .map(row => [row.decision, row.total]));
  const severity = Object.fromEntries(store.all(`WITH ranked AS (${ranked})
    SELECT severity, COUNT(*) AS total FROM ranked WHERE time>=? GROUP BY severity`, since)
    .map(row => [row.severity, row.total]));
  const agents = store.get(`SELECT COUNT(CASE WHEN status='active' AND expires>? THEN 1 END) AS active,
    COUNT(CASE WHEN status='quarantined' THEN 1 END) AS quarantined FROM agents`, now);
  const approvals = store.get("SELECT COUNT(*) AS pending FROM approvals WHERE state='pending' AND expires>?", now).pending;
  return { ...counts, ...agents, approvals, allowed: distribution.ALLOW ?? 0, denied: distribution.DENY ?? 0,
    distribution, severity, activity };
}

export function alerts(store) {
  return store.all(`WITH ranked AS (${ranked})
    SELECT ranked.*, metadata.name IS NOT NULL AS acknowledged FROM ranked
    LEFT JOIN metadata ON metadata.name='alert:' || ranked.seq
    WHERE severity IN ('high','medium') ORDER BY seq DESC LIMIT 100`)
    .map(row => ({ ...row, data: JSON.parse(row.data) }));
}

export function acknowledge(store, sequence, actor) {
  if (!Number.isSafeInteger(sequence) || sequence < 1) throw new Error('Invalid alert');
  return store.transaction(() => {
    const row = store.get(`WITH ranked AS (${ranked})
      SELECT seq FROM ranked WHERE seq=? AND severity IN ('high','medium')`, sequence);
    if (!row) throw new Error('Unknown alert');
    if (store.run('INSERT OR IGNORE INTO metadata VALUES (?,?)', 'alert:' + sequence, actor).changes) {
      store.event(Date.now(), 'alert_acknowledged', actor, { sequence });
    }
    return { sequence, acknowledged: true };
  });
}

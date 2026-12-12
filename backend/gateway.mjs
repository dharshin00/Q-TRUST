import { randomUUID, timingSafeEqual } from 'node:crypto';
import { canonical, channelContext, digest, mac, open, publicBytes, readPublic, seal, verifies } from '../security/crypto.mjs';
import { inspect, redact } from '../security/inspection.mjs';
import { permission, roles, tools } from '../policies/control.mjs';

const WINDOW = 60_000;
const ID = /^[a-z][a-z0-9_-]{0,63}$/;
const reasons = {
  request_shape: 'Use a complete signed request with the required field types.',
  credential: 'Use an active credential issued for the current key.',
  signature: 'Sign the exact request using the registered private key.',
  freshness: 'Issue a new request for this gateway with a fresh nonce and timestamp.',
  replay: 'Issue a new request with a unique nonce.',
  rate_limit: 'Wait for the rolling limit to reset.',
  content_inspection: 'Review the referenced content before resubmitting.',
  memory_integrity: 'Review the quarantined version and restore a verified prior version.',
  human_approval: 'Ask an administrator to approve this exact operation.',
  behavioural_threshold: 'Review recent activity and release quarantine if appropriate.',
  resource_missing: 'Verify the requested record is available to this agent.'
};

function requestShape(request, signatureBytes) {
  if (!request || typeof request !== 'object' || Array.isArray(request)) return false;
  const fields = ['agent', 'audience', 'fingerprint', 'action', 'resource', 'timestamp', 'nonce', 'payload', 'signature'];
  return Object.keys(request).length === fields.length && fields.every(field => Object.hasOwn(request, field)) &&
    [request.agent, request.action, request.resource].every(value => typeof value === 'string' && ID.test(value)) &&
    typeof request.audience === 'string' && request.audience.length <= 64 &&
    typeof request.fingerprint === 'string' && /^[a-f0-9]{64}$/.test(request.fingerprint) &&
    typeof request.nonce === 'string' && /^[a-zA-Z0-9_-]{16,64}$/.test(request.nonce) &&
    Number.isSafeInteger(request.timestamp) && typeof request.signature === 'string' &&
    request.signature.length === Math.ceil(signatureBytes / 3) * 4 &&
    /^[a-zA-Z0-9+/]+={0,2}$/.test(request.signature) &&
    Buffer.from(request.signature, 'base64').toString('base64') === request.signature &&
    Buffer.from(request.signature, 'base64').length === signatureBytes &&
    request.payload && typeof request.payload === 'object' && !Array.isArray(request.payload) &&
    Object.keys(request.payload).length <= 3 &&
    Object.values(request.payload).every(value => typeof value === 'string' && value.length <= 2000);
}

function equalHex(first, second) {
  return typeof second === 'string' && /^[a-f0-9]{64}$/.test(second) &&
    timingSafeEqual(Buffer.from(first, 'hex'), Buffer.from(second, 'hex'));
}

export class Gateway {
  constructor(store, { memoryKey, channelKeys, clock = Date.now, threshold = 70,
    researchDocument = 'Synthetic research note. Verify provenance for all retrieved content.', experiment = {} }) {
    Object.assign(this, { store, memoryKey, channelKeys, clock, threshold, researchDocument });
    this.identityAlgorithm = experiment.identityAlgorithm ?? 'ml-dsa-65';
    this.signatureBytes = this.identityAlgorithm === 'ed25519' ? 64 : 3309;
    this.decidePermission = experiment.permission ?? permission;
    this.inspectContent = experiment.inspect === false ? () => [] : inspect;
    this.monitor = experiment.monitor !== false;
    store.transaction(() => store.run('INSERT OR IGNORE INTO metadata VALUES (?, ?)', 'audience', randomUUID()));
    this.audience = store.get('SELECT value FROM metadata WHERE name = ?', 'audience').value;
  }

  register({ id, role, publicKey, expires }, actor = 'operator') {
    if (typeof id !== 'string' || !ID.test(id) || !roles.includes(role) ||
        typeof publicKey !== 'string' || publicKey.length > 4096 ||
        !Number.isSafeInteger(expires) || expires <= this.clock() || expires > this.clock() + 365 * 86400000) {
      throw new Error('Invalid enrollment');
    }
    const fingerprint = digest(Buffer.from(publicBytes(readPublic(publicKey, this.identityAlgorithm)), 'base64'));
    return this.store.transaction(() => {
      this.store.run('INSERT INTO agents VALUES (?, ?, ?, ?, ?, ?)', id, role, publicKey, fingerprint, 'active', expires);
      this.store.event(this.clock(), 'registration', id, { actor, fingerprint, role });
      return { id, role, fingerprint, expires };
    });
  }

  lifecycle(id, change, actor = 'operator') {
    return this.store.transaction(() => {
      const agent = this.store.get('SELECT * FROM agents WHERE id = ?', id);
      if (!agent || !change || typeof change !== 'object') throw new Error('Invalid lifecycle change');
      if (change.operation === 'rotate') {
        if (agent.status === 'revoked' || typeof change.publicKey !== 'string' || change.publicKey.length > 4096 ||
            !Number.isSafeInteger(change.expires) || change.expires <= this.clock() ||
            change.expires > this.clock() + 365 * 86400000) throw new Error('Invalid rotation');
        const key = readPublic(change.publicKey, this.identityAlgorithm);
        const fingerprint = digest(Buffer.from(publicBytes(key), 'base64'));
        if (fingerprint === agent.fingerprint) throw new Error('Use a new key for rotation');
        this.store.run('UPDATE agents SET public_key=?, fingerprint=?, expires=? WHERE id=?',
          change.publicKey, fingerprint, change.expires, id);
      } else {
        const transitions = { quarantine: 'quarantined', revoke: 'revoked', release: 'active' };
        if (!Object.hasOwn(transitions, change.operation) || agent.status === 'revoked' ||
            (change.operation === 'release' && agent.status !== 'quarantined')) throw new Error('Invalid status transition');
        this.store.run('UPDATE agents SET status=? WHERE id=?', transitions[change.operation], id);
      }
      this.store.event(this.clock(), change.operation, id, { actor });
      return this.store.get('SELECT id, role, status, expires, fingerprint FROM agents WHERE id=?', id);
    });
  }

  approve(id, approved, actor = 'operator') {
    return this.store.transaction(() => {
      const state = approved ? 'approved' : 'rejected';
      const result = this.store.run("UPDATE approvals SET state=? WHERE id=? AND state='pending' AND expires>?",
        state, id, this.clock());
      if (!result.changes) throw new Error('Approval is missing, expired or already resolved');
      this.store.event(this.clock(), 'approval', 'operator', { id, state, actor });
      return { id, state };
    });
  }

  toolPolicies() {
    const disabled = new Set(this.store.all("SELECT value FROM metadata WHERE name LIKE 'disabled-tool:%'")
      .map(row => row.value));
    return Object.fromEntries(Object.entries(tools).map(([name, tool]) =>
      [name, { ...tool, enabled: !disabled.has(name) }]));
  }

  riskThreshold() {
    return Number(this.store.get("SELECT value FROM metadata WHERE name='risk-threshold'")?.value ?? this.threshold);
  }

  setRiskThreshold(value, actor) {
    if (!Number.isInteger(value) || value < 1 || value > 100) throw new Error('Invalid threshold');
    return this.store.transaction(() => {
      this.store.run("INSERT OR REPLACE INTO metadata VALUES ('risk-threshold',?)", String(value));
      this.store.event(this.clock(), 'threshold_updated', actor, { value });
      return { threshold: value };
    });
  }

  setToolEnabled(resource, enabled, actor = 'operator') {
    if (typeof resource !== 'string' || !Object.hasOwn(tools, resource) || typeof enabled !== 'boolean') {
      throw new Error('Invalid tool policy update');
    }
    return this.store.transaction(() => {
      const name = 'disabled-tool:' + resource;
      if (enabled) this.store.run('DELETE FROM metadata WHERE name=?', name);
      else this.store.run('INSERT OR IGNORE INTO metadata VALUES (?,?)', name, resource);
      this.store.event(this.clock(), 'tool_policy_update', actor, { resource, enabled });
      return { resource, enabled };
    });
  }

  memoryIntegrity(row) {
    const { owner, name, version, origin, content } = row;
    return mac(this.memoryKey, canonical({ owner, name, version, origin, content }));
  }

  restore(owner, name, version, actor = 'operator') {
    return this.store.transaction(() => {
      const row = this.store.get('SELECT * FROM memory WHERE owner=? AND name=? AND version=?', owner, name, version);
      if (!row || row.quarantined || !equalHex(this.memoryIntegrity(row), row.integrity)) throw new Error('Version unavailable');
      const next = this.writeMemory(owner, name, row.content, 'restore:' + version);
      this.store.event(this.clock(), 'memory_restore', owner, { version, next, actor });
      return { version: next };
    });
  }

  writeMemory(owner, name, content, origin) {
    const version = this.store.get('SELECT COALESCE(MAX(version),0)+1 AS next FROM memory WHERE owner=? AND name=?', owner, name).next;
    this.store.run('INSERT INTO memory(owner,name,version,origin,content,integrity) VALUES (?,?,?,?,?,?)',
      owner, name, version, origin, content, this.memoryIntegrity({ owner, name, version, origin, content }));
    return version;
  }

  evaluate(request, approvalId) {
    return this.store.transaction(() => this.enforce(request, approvalId));
  }

  enforce(request, approvalId) {
    const now = this.clock();
    const start = performance.now();
    const shaped = requestShape(request, this.signatureBytes);
    const agent = shaped ? this.store.get('SELECT * FROM agents WHERE id=?', request.agent) : null;
    const decision = {
      id: randomUUID(), correlationId: randomUUID(), timestamp: now, agent: agent?.id ?? 'unverified',
      action: shaped && ['read', 'write', 'send', 'create', 'request'].includes(request.action) ? request.action : 'unknown',
      resource: shaped && (Object.hasOwn(tools, request.resource) || ['memory', 'messages'].includes(request.resource)) ? request.resource : 'unknown',
      identity: 'unverified', authorization: 'unchecked', policy: 'gateway', risk: 0, indicators: [], trace: []
    };
    const finish = (outcome, control, result) => {
      decision.outcome = outcome;
      decision.trace.push(control);
      decision.explanation = outcome === 'ALLOW' ? 'The operation satisfied the applicable gateway controls.' :
        'Operation withheld by ' + control.replaceAll('_', ' ') + '.';
      decision.remediation = reasons[control] ?? (outcome === 'ALLOW' ? null : 'Review the resource policy and request schema.');
      decision.latencyMs = performance.now() - start;
      this.store.event(now, 'decision', decision.agent, decision);
      return result === undefined ? { decision } : { decision, result };
    };
    if (!shaped) return finish('DENY', 'request_shape');
    if (!agent || agent.status !== 'active' || agent.expires <= now ||
        agent.fingerprint !== request.fingerprint) return finish('DENY', 'credential');
    if (!verifies(request, readPublic(agent.public_key, this.identityAlgorithm))) return finish('DENY', 'signature');
    decision.authenticationMs = performance.now() - start;
    decision.identity = 'verified';
    decision.trace.push('signature_verified');
    if (request.audience !== this.audience || Math.abs(request.timestamp - now) > WINDOW) return finish('DENY', 'freshness');

    this.store.run('DELETE FROM nonces WHERE expires<?', now);
    if (!this.store.run('INSERT OR IGNORE INTO nonces VALUES (?,?,?)', agent.id, request.nonce, request.timestamp + WINDOW).changes) {
      return finish('DENY', 'replay');
    }
    decision.trace.push('fresh_nonce');

    const recipient = request.resource === 'messages' && request.action === 'send' ?
      this.store.get('SELECT id,role,status FROM agents WHERE id=? AND expires>?', request.payload.recipient ?? '', now) : null;
    if (recipient) decision.recipient = recipient.id;
    const policyStart = performance.now();
    const policy = this.decidePermission(agent, request, recipient);
    decision.policyMs = performance.now() - policyStart;
    if (policy.error) {
      decision.authorization = 'denied';
      return finish('DENY', policy.error);
    }
    decision.policy = policy.policy;
    if (Object.hasOwn(tools, request.resource) &&
        this.store.get('SELECT value FROM metadata WHERE name=?', 'disabled-tool:' + request.resource)) {
      decision.authorization = 'denied';
      return finish('DENY', 'tool_disabled');
    }
    decision.authorization = 'eligible';
    decision.trace.push('policy_matched');

    const recent = this.store.all("SELECT data FROM events WHERE agent=? AND kind='decision' AND time>=? ORDER BY seq DESC LIMIT 100", agent.id, now - WINDOW)
      .map(row => JSON.parse(row.data)).filter(event => event.identity === 'verified');
    const violations = recent.filter(event => event.outcome === 'DENY').length;
    const volume = recent.length;
    const peers = new Set(recent.filter(event => event.resource === 'messages' && event.recipient).map(event => event.recipient));
    if (recipient) peers.add(recipient.id);
    if (this.monitor) {
      if (violations >= 3) decision.indicators.push('repeated_denials');
      if (volume >= 15) decision.indicators.push('request_velocity');
      if (peers.size >= 4) decision.indicators.push('communication_fanout');
      decision.risk = Math.min(100, violations * 10 + (volume >= 15 ? 20 : 0) + (peers.size >= 4 ? 40 : 0));
      decision.trace.push('behaviour_evaluated');
      if (decision.risk >= this.riskThreshold()) {
        this.store.run("UPDATE agents SET status='quarantined' WHERE id=?", agent.id);
        this.store.event(now, 'quarantine', agent.id, { actor: 'gateway', correlationId: decision.correlationId });
        return finish('QUARANTINE', 'behavioural_threshold');
      }
    }
    if (recent.filter(event => event.policy === policy.policy).length >= policy.limit) return finish('DENY', 'rate_limit');

    const flags = Object.values(request.payload).flatMap(this.inspectContent);
    if (flags.length) {
      decision.indicators.push(...new Set(flags));
      return finish('DENY', 'content_inspection');
    }
    decision.trace.push('input_inspected');
    const binding = digest(canonical([agent.id, agent.fingerprint, request.resource, request.action, request.payload]));
    if (policy.approval) {
      const approval = typeof approvalId === 'string' && this.store.get(
        "SELECT id FROM approvals WHERE id=? AND agent=? AND binding=? AND state='approved' AND used=0 AND expires>?",
        approvalId, agent.id, binding, now);
      if (!approval) {
        const id = randomUUID();
        this.store.run("INSERT INTO approvals VALUES (?,?,?,?,'pending',0)", id, agent.id, binding, now + 300_000);
        this.store.event(now, 'approval_requested', agent.id, { id, resource: request.resource, binding });
        return finish('REQUIRE_APPROVAL', 'human_approval', { approvalId: id });
      }
      this.store.run('UPDATE approvals SET used=1 WHERE id=?', approval.id);
      decision.trace.push('human_approval_verified');
    }

    const { resource, payload, action } = request;
    if (resource === 'memory' && action === 'write') {
      return finish('ALLOW', 'memory_written', { version: this.writeMemory(agent.id, payload.name, redact(payload.text), decision.id) });
    }
    if (resource === 'memory') {
      const row = this.store.get('SELECT * FROM memory WHERE owner=? AND name=? ORDER BY version DESC LIMIT 1', agent.id, payload.name);
      if (!row) return finish('DENY', 'resource_missing');
      if (row.quarantined || !equalHex(this.memoryIntegrity(row), row.integrity)) {
        this.store.run('UPDATE memory SET quarantined=1 WHERE owner=? AND name=? AND version=?', agent.id, payload.name, row.version);
        return finish('DENY', 'memory_integrity');
      }
      const flags = this.inspectContent(row.content);
      if (flags.length) {
        decision.indicators.push(...flags);
        return finish('DENY', 'content_inspection');
      }
      return finish('ALLOW', 'memory_verified', { text: row.content, version: row.version, provenance: row.origin, trust: 'untrusted' });
    }
    if (resource === 'messages' && action === 'send') {
      const id = randomUUID();
      const expires = now + 300_000;
      const context = channelContext(this.audience, agent.id, recipient.id, id, expires);
      const envelope = seal(this.channelKeys.publicKey, context, redact(payload.text));
      const integrity = mac(this.memoryKey, canonical(['q-trust.mailbox.v1', context.toString('utf8'), envelope]));
      this.store.run('INSERT INTO messages VALUES (?,?,?,?,?)', id, agent.id, recipient.id, expires,
        canonical({ envelope, integrity }));
      return finish('ALLOW', 'message_sealed', { id });
    }
    if (resource === 'messages') {
      const row = this.store.get('SELECT * FROM messages WHERE id=? AND recipient=? AND expires>?', payload.id, agent.id, now);
      if (!row) return finish('DENY', 'resource_missing');
      let text;
      try {
        const { envelope, integrity } = JSON.parse(row.envelope);
        const context = channelContext(this.audience, row.sender, agent.id, row.id, row.expires);
        const expected = mac(this.memoryKey, canonical(['q-trust.mailbox.v1', context.toString('utf8'), envelope]));
        if (!equalHex(expected, integrity)) throw new Error('Mailbox integrity check failed');
        text = open(this.channelKeys.privateKey, context, envelope);
      } catch {
        return finish('DENY', 'message_integrity');
      }
      const flags = this.inspectContent(text);
      if (flags.length) {
        decision.indicators.push(...flags);
        return finish('DENY', 'content_inspection');
      }
      return finish('ALLOW', 'message_verified', { sender: row.sender, text, trust: 'untrusted' });
    }
    const result = this.executeTool(resource, agent.id, now);
    const outputFlags = this.inspectContent(canonical(result));
    if (outputFlags.length) {
      decision.indicators.push(...outputFlags);
      return finish('DENY', 'content_inspection');
    }
    return finish('ALLOW', 'tool_executed', result);
  }

  executeTool(resource, agent, now) {
    switch (resource) {
      case 'financials': return { records: [{ account: 'Training budget', amount: 12500, currency: 'USD' }] };
      case 'employees': return { records: [{ id: 'SYN-001', department: 'Training' }] };
      case 'research': return { document: this.researchDocument, trust: 'untrusted' };
      case 'source': return { source: 'export const demo = true;', trust: 'untrusted' };
      default: {
        const id = randomUUID();
        this.store.run('INSERT INTO operations VALUES (?,?,?,?)', id, agent, resource, now);
        return resource === 'support' ? { ticketId: id } : { operationId: id };
      }
    }
  }
}

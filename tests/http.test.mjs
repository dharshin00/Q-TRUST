import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout } from 'node:timers/promises';
import { test } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { digest, identity, publicBytes, signRequest } from '../security/crypto.mjs';

test('HTTP operator and signed-agent boundaries, frontend routes and persisted audit', async t => {
  const listener = createServer();
  await new Promise(resolve => listener.listen(0, '127.0.0.1', resolve));
  const { port } = listener.address();
  await new Promise(resolve => listener.close(resolve));
  const dir = await mkdtemp(join(tmpdir(), 'qtrust-test-'));
  const password = randomUUID();
  const analystPassword = randomUUID();
  const base = 'http://127.0.0.1:' + port;
  let child;
  async function stop() {
    if (!child || child.exitCode !== null) return;
    await new Promise(resolve => { child.once('exit', resolve); child.kill(); });
  }
  t.after(async () => {
    await stop();
    await rm(dir, { recursive: true, force: true });
  });
  async function start() {
    child = spawn(process.execPath, ['backend/server.mjs'], {
      env: { ...process.env, QTRUST_HOST: '127.0.0.1', QTRUST_PORT: String(port),
        QTRUST_ADMIN_PASSWORD: password, QTRUST_ANALYST_PASSWORD: analystPassword, QTRUST_DATA_DIR: dir }
    });
    let error = '';
    child.stderr.on('data', chunk => { error += chunk; });
    let connectionError;
    for (let count = 0; count < 100; count++) {
      if (child.exitCode !== null) break;
      try { if ((await fetch(base + '/health')).ok) return; }
      catch (failure) { connectionError = failure.cause?.code ?? failure.message; }
      await setTimeout(30);
    }
    assert.fail('Server failed to start: ' + (error || connectionError || 'Health check returned an error'));
  }
  const api = (route, { input, token } = {}) => fetch(base + '/api/' + route, {
    method: input === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: input === undefined ? undefined : JSON.stringify(input)
  });
  async function login() {
    const response = await api('login', { input: { password } });
    assert.equal(response.status, 200);
    return (await response.json()).token;
  }
  await start();
  assert.equal((await api('agents')).status, 401);
  assert.equal((await api('login', { input: { password: 'invalid' } })).status, 401);
  assert.equal((await api('agents', { input: {} })).status, 401);
  assert.equal((await fetch(base + '/backend/gateway.mjs')).status, 401);
  const landing = await fetch(base);
  assert.match(landing.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.match(await landing.text(), /<title>Q-TRUST/);
  assert.equal((await fetch(base + '/app.js')).status, 200);

  let token = await login();
  for (const route of ['summary', 'overview', 'agents', 'tools', 'approvals', 'messages', 'memory', 'events', 'alerts', 'audit', 'evaluation', 'settings', 'lab']) {
    assert.equal((await api(route, { token })).status, 200, route);
  }
  const crypto = await (await api('crypto', { token })).json();
  const keys = identity();
  const publicKey = publicBytes(keys.publicKey);
  const expires = Date.now() + 3600000;
  assert.equal((await api('agents', { token, input: { id: 'test-finance', role: 'finance', publicKey, expires } })).status, 201);
  const request = signRequest({ agent: 'test-finance', audience: crypto.audience,
    fingerprint: digest(Buffer.from(publicKey, 'base64')), action: 'read', resource: 'financials',
    timestamp: Date.now(), nonce: randomUUID(), payload: {} }, keys.privateKey);
  const response = await api('request', { input: { request } });
  assert.equal((await response.json()).decision.outcome, 'ALLOW');
  const invalid = await api('request', { input: { request: { ...request, resource: 'employees' } } });
  assert.equal(invalid.status, 403);
  assert.deepEqual(Object.keys(await invalid.json()).sort(), ['id', 'outcome']);
  const duplicate = await api('request', { input: { request } });
  assert.equal((await duplicate.json()).decision.trace.at(-1), 'replay');
  const analyst = (await (await api('login', { input: { role: 'analyst', password: analystPassword } })).json()).token;
  assert.equal((await api('events', { token: analyst })).status, 200);
  for (const route of ['agents', 'settings', 'approvals', 'tool-policy', 'lifecycle', 'restore', 'alerts', 'demo', 'demo-request', 'lab']) {
    assert.equal((await api(route, { input: {}, token: analyst })).status, 403, route);
  }
  assert.equal((await (await api('demo', { input: {}, token })).json()).length, 11);
  const batch = await (await api('demo-agents', { token })).json();
  const finance = batch.find(agent => agent.role === 'finance').id;
  const coordinator = batch.find(agent => agent.role === 'coordinator').id;
  const live = async input => (await api('demo-request', { token, input })).json();
  const operations = () => {
    const db = new DatabaseSync(join(dir, 'qtrust.sqlite'), { readOnly: true });
    try { return db.prepare('SELECT COUNT(*) AS count FROM operations').get().count; }
    finally { db.close(); }
  };
  const before = operations();
  assert.equal((await live({ agent: finance, resource: 'support', scenario: 'permission-check' })).decision.outcome, 'DENY');
  assert.equal((await live({ agent: coordinator, resource: 'support', scenario: 'content-check' })).decision.outcome, 'DENY');
  const operation = { agent: coordinator, resource: 'administration', scenario: 'standard' };
  const pending = await live(operation);
  assert.equal(pending.decision.outcome, 'REQUIRE_APPROVAL');
  assert.equal(operations(), before);
  const approvalId = pending.result.approvalId;
  assert.equal((await api('approvals', { token, input: { id: approvalId, approved: true } })).status, 200);
  assert.equal((await live({ ...operation, approvalId })).decision.outcome, 'ALLOW');
  assert.equal(operations(), before + 1);
  const exported = await api('events-export?decision=DENY&format=csv', { token: analyst });
  assert.equal(exported.status, 200);
  assert.match(await exported.text(), /tool_permission/);
  const filtered = await (await api('events?decision=DENY&severity=medium&q=tool_permission', { token })).json();
  assert.ok(filtered.length && filtered.every(row => row.decision === 'DENY'));
  assert.equal((await api('alerts', { token, input: { sequence: filtered[0].seq } })).status, 200);
  assert.equal((await api('settings', { token, input: { threshold: 85 } })).status, 200);
  await setTimeout(1550);
  const selected = await (await api('lab', { input: { scenario: 'duplicate' }, token })).json();
  assert.equal(selected.length, 1);
  assert.equal(selected[0].passed, true);
  await setTimeout(1550);
  await api('demo', { input: { prepareOnly: true }, token });
  assert.deepEqual(await (await api('demo-agents', { token })).json(), batch);
  await setTimeout(1550);
  const results = await (await api('lab', { input: {}, token })).json();
  assert.equal(results.length, 15);
  assert.ok(results.every(row => row.passed));

  await stop();
  await start();
  assert.equal((await api('audit', { token })).status, 401);
  token = await login();
  const audit = await (await api('audit', { token })).json();
  assert.equal(audit.valid, true);
  assert.ok(audit.count > 20);
  assert.equal((await (await api('crypto', { token })).json()).audience, crypto.audience);
  assert.equal((await (await api('crypto', { token })).json()).mailboxPublicKey, crypto.mailboxPublicKey);
  assert.equal((await (await api('settings', { token })).json()).threshold, 85);
  assert.equal((await api('logout', { token, input: {} })).status, 200);
  assert.equal((await api('audit', { token })).status, 401);
});

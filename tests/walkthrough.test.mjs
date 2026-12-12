import assert from 'node:assert/strict';
import { test } from 'node:test';
import { preview } from '../frontend/walkthrough.js';

test('illustrative policy preview shows independent controls and prioritizes hard denials', () => {
  const defaults = { agent: 'research', resource: 'financials', signature: true, indicator: false };
  const result = preview(defaults);
  assert.deepEqual(result.checks.map(([, passed]) => passed), [true, false, true]);
  assert.equal(result.decision, 'ACCESS DENIED');
  assert.equal(preview({ ...defaults, agent: 'finance' }).decision, 'ACCESS ALLOWED');
  assert.equal(preview({ ...defaults, agent: 'finance', indicator: true }).decision, 'ACCESS DENIED');
  assert.equal(preview({ ...defaults, agent: 'finance', signature: false }).decision, 'ACCESS DENIED');
  assert.equal(preview({ ...defaults, agent: 'coordinator', resource: 'administration' }).decision, 'APPROVAL REQUIRED');
});

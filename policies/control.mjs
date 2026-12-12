export const roles = Object.freeze(['finance', 'hr', 'research', 'developer', 'coordinator']);
export const tools = Object.freeze({
  financials: { role: 'finance', sensitivity: 'restricted', description: 'Read synthetic finance records', action: 'read', fields: {}, output: 'records[]', limit: 8 },
  employees: { role: 'hr', sensitivity: 'restricted', description: 'Read synthetic employee records', action: 'read', fields: {}, output: 'records[]', limit: 8 },
  research: { role: 'research', sensitivity: 'internal', description: 'Read approved synthetic research notes', action: 'read', fields: {}, output: 'document', limit: 12 },
  source: { role: 'developer', sensitivity: 'internal', description: 'Read a sample source file', action: 'read', fields: {}, output: 'source', limit: 12 },
  support: { role: 'coordinator', sensitivity: 'internal', description: 'Create a simulated support ticket', action: 'create', fields: { subject: 160 }, output: 'ticketId', limit: 8 },
  administration: { role: 'coordinator', sensitivity: 'restricted', description: 'Request a simulated administrative change', action: 'request', fields: { reason: 160 }, output: 'operationId', limit: 4, approval: true }
});

export function schema(value, fields) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === Object.keys(fields).length &&
    Object.entries(fields).every(([field, max]) => Object.hasOwn(value, field) &&
      typeof value[field] === 'string' && value[field].length > 0 && value[field].length <= max);
}

export function permission(agent, request, recipient) {
  const { action, resource, payload } = request;
  if (Object.hasOwn(tools, resource)) {
    const tool = tools[resource];
    if (agent.role !== tool.role || action !== tool.action) return { error: 'tool_permission' };
    if (!schema(payload, tool.fields)) return { error: 'tool_schema' };
    return { policy: 'tool.' + resource, limit: tool.limit, approval: tool.approval };
  }
  if (resource === 'memory') {
    const fields = { name: 64 };
    if (action === 'write') fields.text = 2000;
    if (!['read', 'write'].includes(action) || !schema(payload, fields) ||
        !/^[a-z0-9_-]+$/.test(payload.name)) return { error: 'memory_permission' };
    return { policy: 'memory.owner', limit: 18 };
  }
  if (resource === 'messages' && action === 'read' && schema(payload, { id: 36 })) {
    return { policy: 'messages.recipient', limit: 18 };
  }
  if (resource === 'messages' && action === 'send') {
    if (!schema(payload, { recipient: 64, text: 2000 }) || !recipient ||
        recipient.status !== 'active' || recipient.id === agent.id ||
        ![agent.role, recipient.role].includes('coordinator')) return { error: 'communication_permission' };
    return { policy: 'messages.coordinator', limit: 8 };
  }
  return { error: 'deny_by_default' };
}

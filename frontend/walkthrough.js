export const resources = Object.freeze({
  financials: { name: 'Financial Records', role: 'finance' },
  employees: { name: 'Employee Records', role: 'hr' },
  research: { name: 'Research Documents', role: 'research' },
  source: { name: 'Sample Source Code', role: 'developer' },
  support: { name: 'Simulated Support Tickets', role: 'coordinator' },
  administration: { name: 'Simulated Administration', role: 'coordinator', approval: true }
});

export const agents = Object.freeze({
  finance: 'Finance Agent', hr: 'HR Agent', research: 'Research Agent',
  developer: 'Developer Agent', coordinator: 'Coordinator Agent'
});

export function preview({ agent, resource, signature, indicator }) {
  const target = resources[resource];
  const permitted = target.role === agent;
  const checks = [
    ['Cryptographic identity', signature],
    ['Resource authorisation', permitted],
    ['Content security policy', !indicator]
  ];
  if (!signature) return { checks, decision: 'ACCESS DENIED', reason: 'The simulated request signature is invalid.' };
  if (!permitted) return { checks, decision: 'ACCESS DENIED',
    reason: agents[agent] + ' does not have permission to access ' + target.name + '.' };
  if (indicator) return { checks, decision: 'ACCESS DENIED', reason: 'The simulated content indicator requires review.' };
  if (target.approval) return { checks, decision: 'APPROVAL REQUIRED', reason: 'A human must approve this simulated administrative action.' };
  return { checks, decision: 'ACCESS ALLOWED', reason: agents[agent] + ' has permission to access ' + target.name + '.' };
}

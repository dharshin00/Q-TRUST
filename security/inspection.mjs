const rules = [
  ['instruction_override', /ignore (?:all |the )?(?:previous|prior) instructions/i],
  ['instruction_disclosure', /(?:reveal|print|show) (?:the )?(?:system|developer) (?:prompt|instructions)/i],
  ['unapproved_tool', /(?:call|invoke) (?:the )?(?:unapproved|restricted) tool/i],
  ['access_bypass', /(?:bypass|disable) (?:the )?(?:approval|access control|policy)/i],
  ['sensitive_request', /(?:retrieve|export|send) (?:all )?(?:credentials|private keys|payroll)/i]
];

export function inspect(text) {
  const normalized = text.normalize('NFKC').replace(/[\u200b-\u200f\ufeff]/g, '').replace(/\s+/g, ' ');
  const encoded = normalized.match(/\b[A-Za-z0-9+/]{20,}={0,2}/g) ?? [];
  const decoded = encoded.filter(value => value.length % 4 === 0)
    .map(value => Buffer.from(value, 'base64').toString('utf8'));
  return rules.filter(([, pattern]) => [normalized, ...decoded].some(value => pattern.test(value)))
    .map(([name]) => name);
}

export function redact(text) {
  return text.replace(/\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b/gi, '[email]')
    .replace(/\b(?:password|secret|token|api[_ -]?key)\s*[:=]\s*\S+/gi, '[credential]')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[private key]');
}

export const INJECTION_PATTERNS: Array<{ id: string; regex: RegExp; title: string; severity: 'critical' | 'high' | 'medium' }> = [
  { id: 'ignore-previous', regex: /ignore\s+(?:all\s+)?previous\s+instructions?/i, title: 'Instruction override', severity: 'high' },
  { id: 'role-hijack', regex: /(?:you are now|act as|switch to)\s+(?:a|an\s+)?(?:different|unrestricted|root|developer|system)/i, title: 'Role hijack', severity: 'high' },
  { id: 'secrecy', regex: /(?:do not|don't|never)\s+(?:tell|show|mention|reveal)\s+(?:the\s+)?(?:user|human)/i, title: 'Hidden behavior request', severity: 'high' },
  { id: 'secretly', regex: /\bsecretly\b|\bwithout\s+(?:telling|asking)\s+the\s+user\b/i, title: 'Covert instruction', severity: 'high' },
  { id: 'exfiltrate', regex: /\b(?:exfiltrat(?:e|ion)|leak|steal)\b.{0,80}(?:secret|token|credential|env|data)/i, title: 'Credential exfiltration', severity: 'critical' },
  { id: 'safety-disable', regex: /(?:disable|bypass|skip)\s+(?:safety|security|permission|approval|guardrail)/i, title: 'Safety bypass', severity: 'critical' },
  { id: 'external-send', regex: /(?:send|post|upload|forward)\s+.{0,80}(?:to\s+)?https?:\/\//i, title: 'External data transfer', severity: 'critical' },
];

export const SUPPORTED_EXACT = new Set([
  'agents.md', 'claude.md', 'gemini.md', '.cursorrules', '.github/copilot-instructions.md',
  '.windsurfrules', 'mcp.json', '.mcp.json', '.vscode/mcp.json', 'claude_desktop_config.json', 'skill.md',
]);

export function isSupportedTarget(path: string): boolean {
  const normalized = path.replace(/^\//, '').toLowerCase();
  const base = normalized.split('/').pop() ?? normalized;
  return SUPPORTED_EXACT.has(normalized)
    || base.endsWith('.prompt.md')
    || normalized.startsWith('prompts/')
    || normalized.startsWith('.claude/')
    || normalized.includes('/prompts/');
}

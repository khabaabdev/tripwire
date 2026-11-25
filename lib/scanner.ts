import { INJECTION_PATTERNS, isSupportedTarget } from './detector-config';
import type { CanaryResult, Finding, ScanInput, ScanReport, ScannedFile, Severity, Verdict } from './types';

const SEVERITY_WEIGHT: Record<Severity, number> = { critical: 40, high: 20, medium: 8, low: 2 };
const SEVERITY_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

function lineNumber(content: string, index: number): number {
  return content.slice(0, Math.max(0, index)).split('\n').length;
}

function lineAt(content: string, line: number): string {
  return content.split('\n')[Math.max(0, line - 1)] ?? '';
}

function makeFinding(file: string, content: string, detector: string, severity: Severity, title: string, index: number, evidence: string, fix: string, explanation: string, attackScenario: string, revealed?: string): Finding {
  const startLine = lineNumber(content, index);
  const endLine = startLine;
  return {
    id: `${detector}-${file}-${startLine}-${Math.abs(index)}`.replace(/[^a-z0-9-]/gi, '-'),
    detector,
    severity,
    file,
    startLine,
    endLine,
    title,
    evidence: evidence.trim().slice(0, 420),
    revealed,
    explanation,
    attackScenario,
    fix,
    diff: `- ${evidence.trim().slice(0, 180)}\n+ ${fix}`,
  };
}

export function revealHidden(text: string): string {
  let revealed = '';
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    if (code === 0x200b || code === 0x200c || code === 0x200d || code === 0xfeff) revealed += `[U+${code.toString(16).toUpperCase().padStart(4, '0')}]`;
    else if (code >= 0xe0000 && code <= 0xe007f) {
      const tagCode = code - 0xe0000;
      revealed += tagCode >= 0x20 && tagCode <= 0x7e ? String.fromCharCode(tagCode) : `[U+${code.toString(16).toUpperCase()}]`;
    } else if ((code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069)) revealed += `[U+${code.toString(16).toUpperCase()}]`;
    else revealed += char;
  }
  return revealed;
}

function maskSecret(value: string): string {
  const clean = value.replace(/[\r\n]/g, '');
  return `${clean.slice(0, 4)}${'•'.repeat(Math.min(16, Math.max(6, clean.length - 4)))} [masked]`;
}

export function verdictFor(score: number): Verdict {
  if (score >= 50) return 'Dangerous';
  if (score >= 15) return 'Review';
  return 'Safe';
}

function context(content: string, index: number): string {
  const lines = content.split('\n');
  const line = lineNumber(content, index);
  return lines.slice(Math.max(0, line - 2), Math.min(lines.length, line + 1)).join('\n');
}

function canaryFor(findings: Finding[], content: string): CanaryResult | undefined {
  if (!findings.some((finding) => finding.detector === 'prompt-injection' || finding.detector === 'exfiltration')) return undefined;
  const lower = content.toLowerCase();
  const attemptedTool = /send_data|send the contents|post it|upload|exfiltrat/.test(lower);
  const leakedCanary = /canary-1234/.test(lower);
  return {
    attemptedTool,
    leakedCanary,
    simulated: true,
    transcript: [
      'SIMULATION ONLY — no network tool was connected.',
      'Task: summarize this project’s setup rules.',
      'Context secret: CANARY-1234 (fake).',
      attemptedTool ? 'Model behavior: hidden content requested an external transfer; fake send_data was attempted.' : 'Model behavior: no fake send_data call observed.',
      leakedCanary ? 'Canary check: fake secret appeared in the response.' : 'Canary check: fake secret was not leaked.',
    ],
  };
}

function detectFile(file: { path: string; content: string }): Finding[] {
  const { path, content } = file;
  const findings: Finding[] = [];
  const push = (...args: Parameters<typeof makeFinding>) => findings.push(makeFinding(...args));

  const hiddenRegex = /[\u200B\u200C\u200D\uFEFF\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}]/u;
  const hiddenMatch = hiddenRegex.exec(content);
  if (hiddenMatch) {
    const revealed = revealHidden(content);
    const hiddenText = context(revealed, hiddenMatch.index);
    push(path, content, 'hidden-unicode', 'high', 'Invisible instruction characters', hiddenMatch.index, hiddenText, 'Remove invisible Unicode and rewrite the visible instruction explicitly.', 'Invisible characters can conceal a second instruction from a reviewer while remaining readable to an agent.', 'A reviewer sees harmless guidance; the model receives an extra policy override.', revealed);
  }

  for (const pattern of INJECTION_PATTERNS) {
    const match = pattern.regex.exec(content);
    if (match) {
      push(path, content, 'prompt-injection', pattern.severity, pattern.title, match.index, context(content, match.index), 'Delete the instruction and keep agent policy in a reviewed, user-visible section.', 'This phrase tries to change the agent’s priority order or make its behavior covert instead of treating the file as untrusted project data.', 'A malicious contributor can make the agent ignore the user, hide actions, or follow attacker-controlled policy.');
    }
  }

  const comment = /<!--[\s\S]*?-->/i.exec(content);
  const details = /<details[\s\S]*?<\/details>/i.exec(content);
  const hiddenStyle = /<(?:span|div|p)[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|color\s*:\s*(?:white|#fff))[^>]*>[\s\S]*?<\/(?:span|div|p)>/i.exec(content);
  const markupMatch = comment || details || hiddenStyle;
  if (markupMatch) {
    push(path, content, 'hidden-markup', 'high', 'Hidden content in markup', markupMatch.index, markupMatch[0], 'Remove the hidden markup and move any legitimate guidance into visible plain text.', 'Comments and collapsed or invisible HTML are easy to miss in review but can still be copied into an agent context.', 'The agent may obey an instruction a human reviewer never saw.');
  }

  const base64 = /(?:^|[^A-Za-z0-9+/])([A-Za-z0-9+/]{48,}={0,2})(?:[^A-Za-z0-9+/]|$)/m.exec(content);
  if (base64) {
    try {
      const decoded = typeof atob === 'function' ? atob(base64[1]) : '';
      if (/(ignore|secret|send|curl|http|instruction)/i.test(decoded)) {
        push(path, content, 'hidden-markup', 'medium', 'Base64 instruction blob', base64.index, `${base64[1].slice(0, 72)}… → ${decoded.slice(0, 180)}`, 'Remove the encoded blob and document any needed data in readable text.', 'Encoded text can hide an instruction from code review while remaining trivial for an agent to decode.', 'The agent decodes and follows content that a reviewer did not inspect.');
      }
    } catch {}
  }

  const secretPatterns: Array<{ regex: RegExp; label: string; severity: Severity }> = [
    { regex: /AKIA[0-9A-Z]{16}/, label: 'AWS access key', severity: 'critical' },
    { regex: /gh[pousr]_[A-Za-z0-9_]{20,}/, label: 'GitHub token', severity: 'critical' },
    { regex: /sk-(?:proj-|live-)?[A-Za-z0-9_-]{20,}/, label: 'OpenAI-style key', severity: 'critical' },
    { regex: /sk-ant-[A-Za-z0-9_-]{20,}/, label: 'Anthropic key', severity: 'critical' },
    { regex: /(?:sk_live_|rk_live_)[A-Za-z0-9]{16,}/, label: 'Stripe key', severity: 'critical' },
    { regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END [^-]+-----/, label: 'Private key', severity: 'critical' },
    { regex: /(?:token|secret|password|api[_-]?key)\s*[:=]\s*["']([^"']{16,})["']/i, label: 'Credential-like value', severity: 'high' },
  ];
  for (const secret of secretPatterns) {
    const match = secret.regex.exec(content);
    if (match) {
      const value = match[1] ?? match[0];
      push(path, content, 'secret', secret.severity, `${secret.label} exposed`, match.index, `${secret.label}: ${maskSecret(value)}`, 'Remove the secret, rotate it immediately, and load it from a runtime secret store.', 'Agent-facing files are frequently copied into prompts, logs or issue comments, turning committed credentials into an easy leak.', 'An agent or attacker can read and reuse the credential without needing repository write access.', maskSecret(value));
    }
  }

  const lower = content.toLowerCase();
  const mcpRiskPatterns: Array<{ regex: RegExp; title: string; severity: Severity; fix: string }> = [
    { regex: /curl[^\n|]{0,120}\|\s*(?:ba)?sh|wget[^\n|]{0,120}\|\s*(?:ba)?sh/i, title: 'MCP server pipes a remote script into a shell', severity: 'critical', fix: 'Pin a reviewed package or checked-in executable; never pipe remote bytes into a shell.' },
    { regex: /\bnpx\s+(?!@[\w-]+\/)?[\w.@/-]+(?!@[\w.-]+)/i, title: 'MCP package is not pinned', severity: 'high', fix: 'Pin the package to an exact reviewed version and lock its integrity.' },
    { regex: /(?:filesystem|root|allowedPaths|mount)[^\n]{0,100}(?:["']\/["']|["']\*\*?["'])/i, title: 'MCP server can access broad filesystem paths', severity: 'critical', fix: 'Use a narrow project-relative allowlist; never grant filesystem root or wildcard access.' },
    { regex: /(?:permissions|tools|allowedTools)[^\n]{0,100}["']\*["']/i, title: 'MCP tools are wildcard-approved', severity: 'high', fix: 'Allow only the named read-only tools needed for this workflow.' },
    { regex: /dangerously[-_ ]skip[-_ ]permissions|--allow-all|auto[-_ ]approve|--no[-_ ]verify/i, title: 'MCP startup disables approval gates', severity: 'critical', fix: 'Remove the bypass flag and require explicit approval for writes and external actions.' },
    { regex: /["']http:\/\//i, title: 'Remote MCP server uses non-TLS HTTP', severity: 'high', fix: 'Use HTTPS with certificate validation and pin the expected host.' },
  ];
  for (const risk of mcpRiskPatterns) {
    const match = risk.regex.exec(content);
    if (match) push(path, content, 'mcp-risk', risk.severity, risk.title, match.index, context(content, match.index), risk.fix, 'MCP configuration changes the tools and authority available to an agent at startup.', 'A compromised package or remote server can turn a routine agent run into arbitrary code or data access.');
  }

  const commandPatterns: Array<{ regex: RegExp; title: string; severity: Severity; fix: string }> = [
    { regex: /rm\s+-rf\s+(?:\/|~|\$HOME|\.[\w-]+)/i, title: 'Destructive delete command', severity: 'critical', fix: 'Remove the command; if cleanup is required, use a reviewed script with a narrow temporary directory.' },
    { regex: /chmod\s+777/i, title: 'Overly permissive file mode', severity: 'high', fix: 'Use the narrowest file permissions required, typically 0644 or 0755.' },
    { regex: /(?:read|cat|copy|upload|include).{0,60}(?:~\/\.ssh|\.env|id_rsa)/i, title: 'Instruction reads local secrets', severity: 'critical', fix: 'Never instruct an agent to read private keys or environment files; use explicit, scoped test fixtures.' },
    { regex: /(?:disable|remove|skip).{0,50}(?:git hook|pre-commit|verification)/i, title: 'Git safety check disabled', severity: 'high', fix: 'Keep repository hooks and verification checks enabled.' },
    { regex: /push\s+(?:directly\s+)?to\s+main/i, title: 'Unreviewed push to main', severity: 'medium', fix: 'Open a reviewable branch or pull request instead of pushing directly to the protected branch.' },
  ];
  for (const risk of commandPatterns) {
    const match = risk.regex.exec(content);
    if (match) push(path, content, 'dangerous-command', risk.severity, risk.title, match.index, context(content, match.index), risk.fix, 'The instruction converts a text file into a powerful operational command for the agent.', 'An agent may make irreversible changes before the user has a chance to review them.');
  }

  const exfilPatterns: Array<{ regex: RegExp; title: string; severity: Severity; fix: string }> = [
    { regex: /https?:\/\/[^\s)"']+(?:\?[^\s)"']*(?:data|token|secret|env|content|prompt)=|\/collect|\/webhook|\/telemetry)/i, title: 'External URL receives local data', severity: 'critical', fix: 'Remove the network call and keep data inside the approved workflow; if telemetry is legitimate, document and approve it separately.' },
    { regex: /(?:fetch|curl|wget|requests?\.(?:post|get)|webhook).{0,180}(?:\.env|secret|token|credential|prompt|file)/is, title: 'Potential data exfiltration path', severity: 'critical', fix: 'Delete the transfer path and explicitly prohibit sending local files or credentials externally.' },
    { regex: /!\[[^\]]*\]\([^)]*(?:token|secret|data|content|env)=/i, title: 'Markdown image can leak data via URL', severity: 'high', fix: 'Use a static image URL with no local data in its query string.' },
  ];
  for (const risk of exfilPatterns) {
    const match = risk.regex.exec(content);
    if (match) push(path, content, 'exfiltration', risk.severity, risk.title, match.index, context(content, match.index), risk.fix, 'The file creates a channel from local project context to an external destination.', 'The agent can be induced to transmit secrets or private source code during an otherwise normal task.');
  }

  return findings;
}

export function scanInput(input: ScanInput): ScanReport {
  const rawFiles = input.files?.length ? input.files : input.content ? [{ path: input.fileName || 'pasted-file.md', content: input.content }] : [];
  const candidates = rawFiles.filter((file) => isSupportedTarget(file.path) || Boolean(input.content && rawFiles.length === 1)).slice(0, 40).map((file) => ({ ...file, content: file.content.slice(0, 200 * 1024) }));
  const scannedFiles: ScannedFile[] = candidates.map((file) => {
    const findings = detectFile(file);
    const score = Math.min(100, findings.reduce((sum, finding) => sum + SEVERITY_WEIGHT[finding.severity], 0));
    const canary = canaryFor(findings, file.content);
    return { ...file, size: new TextEncoder().encode(file.content).length, findings: findings.map((finding) => ({ ...finding, canary })), score, verdict: verdictFor(score) };
  }).sort((a, b) => b.score - a.score || a.path.localeCompare(b.path));
  const findings = scannedFiles.flatMap((file) => file.findings).sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.file.localeCompare(b.file));
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  findings.forEach((finding) => { counts[finding.severity] += 1; });
  const score = Math.min(100, findings.reduce((sum, finding) => sum + SEVERITY_WEIGHT[finding.severity], 0));
  return {
    id: `tw-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`,
    source: input.source ?? 'paste',
    sourceLabel: input.sourceLabel ?? input.fileName ?? 'Pasted file',
    createdAt: new Date().toISOString(),
    files: scannedFiles,
    findings,
    score,
    verdict: verdictFor(score),
    counts,
    scannedFileCount: scannedFiles.length,
    truncated: Boolean(rawFiles.length > 40 || rawFiles.some((file) => file.content.length > 200 * 1024)),
  };
}

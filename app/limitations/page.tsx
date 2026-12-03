import Link from 'next/link';

const sections = [
  ['Heuristic by design', 'Tripwire uses pattern-based detectors for hidden Unicode, prompt injection, markup, secrets, MCP permissions, dangerous commands and exfiltration. It is a fast review aid, not a formal proof of safety.'],
  ['False positives and negatives', 'A harmless phrase can resemble a risky pattern, and a clever attack can evade simple heuristics. Review the evidence and the surrounding repository context before making a trust decision.'],
  ['No content is executed', 'Scanned files are treated as untrusted data. Tripwire does not run commands, launch MCP servers, follow instructions from a file, or make network calls on a scanned file’s behalf.'],
  ['Canary simulation', 'The canary uses a fake CANARY-1234 secret and a fake send_data tool. It is a simulation only; the fake tool is never executed and no real data is sent.'],
  ['GitHub scope', 'Repository scans accept public github.com/owner/repo URLs and inspect only supported agent-facing surfaces, capped at 40 files and 200KB per file.'],
  ['Accounts and saved reports', 'Scanning stays available anonymously. Sign-in uses the platform OAuth screen, and saved reports are scoped to the authenticated account. Tripwire redacts credential-like values and private keys before storing a report; do not treat saved reports as a secret vault.'],
  ['Provider enrichment', 'Optional explanation enrichment is best-effort. Credential-like values and private keys are redacted before provider requests, but avoid scanning highly sensitive material unless your organization approves the configured provider.'],
];

export default function LimitationsPage() {
  return <main className="app-shell"><header className="topbar"><Link className="brand" href="/"><span className="brand-mark" /><span className="wordmark">TRIPWIRE</span></Link><div className="topbar-meta"><span>HOW IT WORKS</span><span>RESPONSIBLE USE</span></div></header><section className="intake limitations-page"><div className="kicker">Operator note / scope and trust boundaries</div><h1 className="hero-title">Read the result in <em>context.</em></h1><p className="hero-copy">Tripwire helps you spot suspicious agent-facing instructions quickly. It does not replace a security review, least-privilege design, secret rotation or a careful look at the repository’s provenance.</p><div className="limitations-grid">{sections.map(([title, body], index) => <article className="limitation-card" key={title}><span className="capability-number">{String(index + 1).padStart(2, '0')} / NOTE</span><h2>{title}</h2><p>{body}</p></article>)}</div><Link className="secondary-btn back-link" href="/">← Back to scanner</Link></section></main>;
}

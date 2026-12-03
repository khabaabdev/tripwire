# Tripwire delivery outcomes

- [x] Detect security risks in supported AI-agent, prompt, skill and MCP files without executing scanned content; include hidden Unicode reveal, prompt-injection phrases, hidden markup/base64, masked secrets, risky MCP permissions, dangerous commands and exfiltration channels.
- [x] Discover supported files from a public GitHub repository URL, pasted text, or bundled demo; cap scans at 40 files and 200KB per file and show friendly validation, private, rate-limit and empty-repository errors.
- [x] Calculate per-file and overall 0–100 risk scores using weighted severities and show Safe, Review or Dangerous verdicts with severity counts.
- [x] Provide a mobile-friendly dark security-tool results view with score gauge, file list, severity badges, sortable findings and a finding detail drawer.
- [x] Explain each finding in plain language with evidence, revealed hidden content, attack scenario and safe fix/diff; optionally use Anthropic server-side with safe JSON fallback.
- [x] Run a clearly labeled harmless canary simulation for injection findings and report fake-tool/canary behavior with transcript.
- [x] Export reports as Markdown and JSON and provide a secret-masked shareable report link.
- [x] Bundle a poisoned demo repo with hidden instructions, HTML-comment injection, risky MCP configuration and clean contrast file.
- [x] Include a concise limitations section, unit tests for detectors and sharing, README setup/env/architecture, MIT license and DEVPOST submission.
- [x] Keep scanning available anonymously, provide platform OAuth sign-in, and persist secret-masked reports in an account-scoped managed database for later retrieval.
- [x] Refine the landing and report surfaces with the supplied emerald HUD reference: dotted-grid instrument background, angular hazard accents, emerald active controls, and coral reserved for security findings, while preserving readable evidence-first scanning and mobile responsiveness.

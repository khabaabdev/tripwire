# Tripwire delivery outcomes

- [ ] Detect security risks in supported AI-agent, prompt, skill and MCP files without executing scanned content; include hidden Unicode reveal, prompt-injection phrases, hidden markup/base64, masked secrets, risky MCP permissions, dangerous commands and exfiltration channels.
- [ ] Discover supported files from a public GitHub repository URL, pasted file, uploaded text, or bundled demo; cap scans at 40 files and 200KB per file and show friendly validation, private, rate-limit and empty-repository errors.
- [ ] Calculate per-file and overall 0–100 risk scores using weighted severities and show Safe, Review or Dangerous verdicts with severity counts.
- [ ] Provide a mobile-friendly dark security-tool results view with score gauge, file list, severity badges, sortable findings and a finding detail drawer.
- [ ] Explain each finding in plain language with evidence, revealed hidden content, attack scenario and safe fix/diff; optionally use Anthropic server-side with safe JSON fallback.
- [ ] Run a clearly labeled harmless canary simulation for injection findings and report fake-tool/canary behavior with transcript.
- [ ] Export reports as Markdown and JSON and provide a shareable report link.
- [ ] Bundle a poisoned demo repo with hidden instructions, HTML-comment injection, risky MCP configuration and clean contrast file.
- [ ] Include a concise limitations section, unit tests for detectors, README setup/env/architecture, MIT license and DEVPOST submission.

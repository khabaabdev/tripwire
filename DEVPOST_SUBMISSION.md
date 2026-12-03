# Tripwire — Devpost submission draft

## Project story

AI coding agents have an uncomfortable property: the files that look like project documentation can behave like policy code. A single sentence in `AGENTS.md`, a hidden HTML comment in `.cursorrules`, or a permissive MCP config can change what an agent sees, what it can touch and whether it sends data elsewhere. Tripwire turns that vague concern into a fast review ritual: paste a file or point it at a public repo, then inspect the evidence in context.

The demo is intentionally theatrical but useful. One click loads a bundled poisoned repository with invisible characters, covert instructions and unsafe MCP servers. The report lights up, sorts the findings by severity and lets the reviewer open a drawer that says exactly what was found, why it matters, what an attacker could do and how to rewrite it. The fake canary simulation shows the blast-radius idea without executing content or making any network call.

## How it was built

Tripwire is a Next.js App Router + TypeScript app with a small Tailwind/PostCSS setup and a pure detector engine. The engine owns supported-file discovery, seven detector families, masked-secret evidence, severity weighting, verdicts and deterministic fallback explanations. A Next.js route handler validates public GitHub URLs, fetches the file tree and raw contents, and optionally calls Claude server-side for JSON-only explanation enrichment. The browser never receives provider keys. Scanning remains anonymous, while Manus OAuth and managed MySQL provide account-scoped saved reports for visitors who want to return to their case archive.

The interface is a quiet forensic workstation rather than a generic dashboard: a graphite canvas, coral alert color, monospaced evidence and a split case-file workspace. The report can be exported as Markdown or JSON, copied as a masked URL fragment, or saved to a signed-in account for retrieval across devices.

## Challenges

The hardest product challenge was making “prompt injection” legible to someone who is not already thinking like an agent-runtime engineer. We chose to show three layers together: the exact line, a short plain-language explanation and a concrete rewrite. The second challenge was responsible simulation. The canary test is deliberately constrained to fake context and a no-op fake tool, and the UI labels the result as a simulation at the point of use.

The detector boundary was another important choice. Tripwire does not recursively scan an entire codebase; it scans the surfaces likely to be consumed as agent policy, prompt or tool configuration. That keeps the demo fast and makes false positives easier to reason about, while leaving room for a future “deep audit” mode.

## Accomplishments

The finished MVP has seven detector families, weighted scoring, a keyboard-accessible evidence drawer, masked exports, compressed share links, server-only batched explanations, an on-demand canary simulation, strict repository validation, a fully offline poisoned demo, OAuth sign-in and account-scoped saved reports. It also ships with unit tests, a limitations page, a favicon, an OG asset and a production container contract.

## What we learned

The most useful signal is not the score by itself; it is the connection between a suspicious line, a realistic attack scenario and a safe rewrite. We also learned that a demo scanner must fail safely: no provider key, malformed model JSON, GitHub rate limits and even a broken canary should still leave the reviewer with a useful deterministic report.

## What is next

Next, I would add a review queue with signed report snapshots, SARIF export for CI, GitHub App installation for private repositories, and a policy pack format so teams can define organization-specific rules. The canary could become a provider-comparison harness with explicit opt-in, replayable transcripts and model/version metadata. Finally, a CI action could fail a pull request when a newly introduced critical finding crosses a configured threshold.

## Responsible AI

Tripwire never executes scanned content. It treats content as untrusted data, masks secrets in the interface and uses a server-only provider key when present. The report is heuristic and explicitly not a substitute for a security review.

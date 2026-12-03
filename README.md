# Tripwire

Tripwire is a small security workbench for the files an AI coding agent reads before it starts working. Paste a file, scan a public GitHub repository, or load the bundled poisoned demo. Tripwire detects hidden Unicode, prompt injection, malicious markup, secrets, risky MCP permissions, dangerous commands and data-exfiltration channels, then explains each finding in plain language with a safe fix.

## Why it exists

Agent-facing files are executable policy even when they look like documentation. A poisoned `AGENTS.md`, `.cursorrules`, prompt, skill or MCP config can silently change what an agent does, what it can access, and where it sends data. Tripwire is built to make the first review fast and concrete: every score links back to a file, line and evidence snippet.

## Run locally

```bash
pnpm install
pnpm dev
```

Open `http://localhost:3000`. The demo repo is fully bundled, so the headline flow works without network access or API keys.

The available scripts are `pnpm dev`, `pnpm build`, `pnpm start`, `pnpm typecheck` and `pnpm test`.

When running locally with the bound Webdev project, the platform supplies the Manus OAuth and managed database environment. Visitors can scan anonymously; choose **Sign in to save** to use the platform sign-in screen (including the email/Google methods available to that account), then return to the app and save reports to the signed-in account.

## Optional environment variables

`GITHUB_TOKEN` is an optional server-only token that increases the public GitHub API rate limit. `ANTHROPIC_API_KEY` is an optional server-only key used to replace templated finding explanations with JSON-only Claude explanations. The key is read only in the route handler and is never sent to the browser; credential-like values and private keys are redacted before provider enrichment. If the key is missing, invalid or the response cannot be parsed, Tripwire uses the deterministic fallback explanation.

## Architecture

```mermaid
flowchart LR
  A[Browser intake] --> B[Next.js route handler]
  B --> C{Source}
  C -->|demo / paste| D[Bundled or supplied text]
  C -->|public GitHub URL| E[GitHub tree + raw API]
  D --> F[Pure detector engine]
  E --> F
  F --> G[Weighted report]
  G --> H[Optional Anthropic JSON enrichment]
  H --> I[Results UI + drawer]
  G --> I[Results UI + drawer]
  I --> J[Markdown / JSON / masked share link]
  I --> K[Manus OAuth]
  K --> L[(Managed MySQL: user-owned saved reports)]
```

The detector core in `lib/scanner.ts` is pure and does not execute scanned content. Discovery is capped at 40 supported files and 200KB per file. Supported surfaces include `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*`, `.github/copilot-instructions.md`, `.windsurfrules`, MCP configs, `SKILL.md`, `*.prompt.md`, `/prompts` and `/.claude` files.

Scores are capped at 100 and use the requested weights: critical 40, high 20, medium 8 and low 2. `0–14` is Safe, `15–49` is Review, and `50+` is Dangerous. The canary is explicitly a simulation: it uses a fake `send_data` tool and fake `CANARY-1234` secret, but never makes a real network call.

## Responsible AI and limitations

Tripwire treats every scanned file as untrusted data and never executes it. Heuristics can produce false positives and false negatives. A clean report is not proof that a repository is safe, and this project is not a substitute for a security review, least-privilege design or secret rotation. The GitHub scanner accepts public `github.com` repository URLs only and reports friendly errors for invalid, private, empty and rate-limited repositories.

## Screenshots

The landing page is designed for a fast three-minute demo on desktop and a compact mobile review flow.

![Tripwire landing page on desktop](./public/screenshots/landing-desktop.png)

![Tripwire landing page at 390px](./public/screenshots/landing-mobile.png)

## Project shape

`app/page.tsx` contains the responsive case-file interface and account archive. `app/api/auth/*` implements the platform-supported Manus OAuth callback and session cookie; `app/api/reports` enforces authenticated per-user save/list/delete access. `app/api/scan/route.ts` validates input and performs optional GitHub work; `/api/explain` handles batched, server-side explanation enrichment. `lib/` contains the shared report types, target allowlist, demo fixtures, detector engine, secret-masked share-link codec, OAuth utilities and pooled MySQL schema/data access. `demo/` is the ready-made fake repository content. The managed database stores only redacted reports, keyed by the authenticated Manus identity.

## Deploy

The app is a standard Next.js App Router project and can be deployed to Vercel or a container host. The repository includes a root `Dockerfile` that installs the pinned pnpm toolchain, builds the production app, and starts Next.js on the deployment-provided `PORT`; the configured unauthenticated health path is `/`. Add `GITHUB_TOKEN` and/or `ANTHROPIC_API_KEY` as server environment variables in the hosting platform settings. The bound Webdev project enables managed MySQL for user-owned saved reports; the published app also requires the platform-provided Manus OAuth variables and `MANUS_JWT_SECRET` at runtime. Anonymous scanning, Markdown/JSON export, and masked share links remain available without an account.

## License

MIT. See [LICENSE](./LICENSE).

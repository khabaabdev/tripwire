# Tripwire implementation plan

## Product shape
Tripwire is a focused, demo-first web scanner for AI-agent files. The MVP keeps the scan core deterministic and dependency-light, adds optional server-side GitHub and Anthropic integrations, and makes the bundled poisoned repo the fastest path through the product.

## Architecture
- `lib/scanner.ts`: pure discovery, detectors, scoring, report shaping, masking and canary simulation. Scanned content is data only and is never executed.
- `lib/demo.ts`: bundled fake-repo fixtures for the zero-network demo.
- `app/api/scan/route.ts`: validates input, fetches public GitHub trees/raw files, scans paste/file payloads, and optionally enriches findings with Anthropic JSON responses when `ANTHROPIC_API_KEY` is configured.
- `app/page.tsx`: client-facing landing/results experience with URL, paste, demo, drawer, export and share actions.
- `app/globals.css`: security-tool visual system and responsive layout.

## Design
Three possible styles: cyberpunk terminal observatory (0.06), editorial red-team field manual (0.08), quiet forensic workstation (0.07). Chosen: **quiet forensic workstation with an emerald defensive HUD layer**.

- **Design movement:** Swiss information design filtered through incident-response consoles: calm structure, strong evidence hierarchy, no decorative noise.
- **Core principles:** evidence before opinion; red means actionable; every score has a reason; motion is reserved for scan state and focus.
- **Color philosophy:** near-black graphite and a restrained dotted grid establish a controlled instrument surface; emerald marks the active defensive system and trusted actions; oxidized coral remains reserved for danger; warm text keeps long evidence readable.
- **Layout paradigm:** a split “case file” workspace: a narrow intake rail and a broad evidence surface, with the selected finding becoming a focused forensic drawer instead of another modal.
- **Signature elements:** angular emerald HUD brackets and hazard stripes, monospaced evidence blocks, and tiny uppercase “instrument readout” labels.
- **Interaction philosophy:** fast, reversible, inspectable. Demo loads immediately; every finding is one click from its exact line; copy/export never hides the underlying report.
- **Animation:** subtle gauge sweep and row reveal only; no looping glow. Drawer slides from the right on desktop and rises from the bottom on mobile.
- **Typography:** Geist-style system sans for interface text paired with ui-monospace for evidence, labels and scores.
- **Brand essence:** a pocket security review for the instructions your AI agent reads; precise, plainspoken, skeptical. Personality: forensic, direct, protective.
- **Brand voice:** headlines state the risk (“Your agent files are executable policy.”); CTAs are decisive (“Scan the poisoned demo”).
- **Wordmark & logo:** a tripwire line interrupted by a small emerald diamond, paired with the wordmark in compact monospace.
- **Signature brand colors:** `#48f2b0` defensive emerald for active controls and `#ff624d` warning coral for findings, so the palette carries product meaning instead of becoming decorative neon.

## Project structure
```text
app/                 Next.js app router, UI and route handlers
components/          Reusable report components
lib/                 Scanner core, demo data and shared types
demo/                Ready-made fake repository files
fixtures/            Detector test fixtures
tests/               Vitest detector coverage
public/              Route manifest and static metadata
```

## Constraints and defaults
No database. Reports are generated on demand. GitHub scans only public repositories, are capped at 40 supported files and 200KB/file, and use a friendly fallback if rate limited. Anthropic is optional and never exposes its key to the browser; templated explanations are the fallback. The canary is an explicit simulation with no real network tools.

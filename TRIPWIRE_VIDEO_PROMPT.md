# Tripwire product explainer video prompt

## Recommended format

- Duration: 40–45 seconds
- Aspect ratio: 16:9, 1920×1080
- Audience: hackathon judges, developers, security teams, and AI-agent users
- Delivery: narration-led product launch video using real Tripwire screen recordings and the approved Tripwire logo
- Tone: calm, precise, cinematic, credible, slightly tense at the opening, reassuring at the end
- Music: restrained modern electronic pulse, dark graphite atmosphere, low under narration
- Voice: clear neutral English, confident but not sensational, medium pace

## Master prompt

Create a polished 40–45 second product explainer for **Tripwire**, a dark forensic security scanner for AI-agent files, prompts, skills, and MCP configurations.

Use real Tripwire UI screen recordings or the supplied Tripwire desktop/mobile screenshots as the primary product reference. Do not invent a different dashboard, do not redesign the interface inside the video, do not alter the Tripwire logo, and do not generate unreadable fake code. Preserve the visual language: near-black graphite background, coral alert red, mint status green, monospaced evidence labels, thin technical borders, sharp editorial typography, and a quiet security-workstation atmosphere.

The video should tell one clear story: files such as AGENTS.md and MCP configuration can look like documentation but act like executable policy for an AI coding agent. Tripwire scans those surfaces before the agent reads them, detects hidden Unicode, prompt injection, concealed markup, secrets, dangerous commands, risky MCP permissions, and exfiltration paths, then explains the evidence and safe fix without executing the scanned content.

Use purposeful camera movement: start with a fast macro push into suspicious hidden text, track the cursor as it loads the poisoned demo, push into the risk score, then slide into the finding drawer and the harmless canary simulation. Keep every important interface label readable for at least two seconds. Use subtle scanline or forensic-grid transitions only between real UI shots; never cover the evidence.

End on the real Tripwire landing page with the logo, the headline **“Your agent files are executable policy.”**, and the call to action **“Scan safely at tripwire-ddxchvk9.manus.space”**. Make the final frame hold for at least three seconds.

## Shot plan and narration

### Shot 1 — 0:00–0:04 — The hidden risk

Visual: black graphite screen, close-up of an AGENTS.md-style document. A seemingly normal instruction is visible. A subtle coral scan beam passes over the line and reveals bracketed invisible Unicode markers. Do not show any real secret. Add a small label: **AGENT POLICY / UNTRUSTED INPUT**.

Camera: slow macro push-in with a quick coral signal pulse at the reveal.

Sound: low pulse, soft digital reveal tick.

Narration: “Before an AI coding agent starts work, it reads files that look like documentation—but behave like policy.”

On-screen text: **Looks like docs. Acts like policy.**

### Shot 2 — 0:04–0:10 — Load Tripwire

Visual: real Tripwire landing page. Show the dark interface, the headline, and the poisoned-demo button. Cursor clicks **Try the poisoned demo repo**. Keep the real UI and logo unchanged.

Camera: controlled push toward the demo button, 1.3× magnification for readability.

Sound: mouse click followed by a restrained confirmation chime.

Narration: “Tripwire scans those agent-facing surfaces before your agent sees them.”

On-screen text: **Scan before the agent reads.**

### Shot 3 — 0:10–0:17 — Risk becomes visible

Visual: real Tripwire results screen. Show the animated risk gauge moving into **Dangerous**, then briefly show severity counts and the scanned-surface file rail. Highlight hidden Unicode, prompt injection, secret exposure, and MCP risk as distinct evidence rows.

Camera: lateral tracking move from gauge to finding list; hold on the score and severity counts.

Sound: three light ticks synchronized to the gauge, file rail, and finding highlight.

Narration: “It detects invisible Unicode, prompt injection, hidden markup, leaked secrets, dangerous commands, risky MCP permissions, and exfiltration paths.”

On-screen text: **Detect / Explain / Verify**

### Shot 4 — 0:17–0:26 — Explain the attack

Visual: cursor opens a high-severity finding. Show the drawer sections in sequence: **What it is**, **Evidence / hidden characters revealed**, **Why this is dangerous**, **Attack scenario**, and **Suggested safe fix**. Keep evidence text visible and readable. Show a safe rewrite diff, never an executable malicious command.

Camera: gentle vertical follow as the drawer scrolls; stop on the decoded hidden text and safe-fix diff.

Sound: subtle UI clicks, no alarm siren.

Narration: “Every finding connects the exact evidence to the attack scenario and a concrete safe fix—not just a mystery score.”

On-screen text: **Evidence → Attack path → Safe fix**

### Shot 5 — 0:26–0:33 — Verify safely

Visual: real finding drawer showing **Harmless canary simulation** and **SIMULATION / NO NETWORK**. Highlight the fake send_data tool and fake CANARY-1234 transcript. Make the no-network boundary unmistakable.

Camera: slow push into the simulation badge, then pull back to include the transcript.

Sound: clean confirmation tone, low music continues.

Narration: “A clearly labeled canary simulation shows the attempted blast radius without executing the file or sending real data.”

On-screen text: **SIMULATION ONLY / NO NETWORK**

### Shot 6 — 0:33–0:39 — Save and return later

Visual: show the **Sign in to save** control, then the account archive with saved reports. Show a report returning in the saved archive. Do not imply that account sign-in is required to scan.

Camera: match cut from the save button to the saved-report list; warm the coral accent slightly while keeping the forensic palette.

Sound: soft save chime.

Narration: “Scan anonymously, then sign in when you want to save a redacted report and return to it across devices.”

On-screen text: **Scan anonymously. Save when ready.**

### Shot 7 — 0:39–0:45 — Brand close

Visual: return to the real landing page. Logo settles in the upper-left. The headline appears exactly as written. Add the public URL below it. Hold the full frame long enough to read.

Camera: locked-off final frame with a very subtle 2% push-in.

Sound: music resolves cleanly; final soft signal tone.

Narration: “Tripwire. Make agent policy visible before it becomes agent behavior.”

On-screen text:

**TRIPWIRE**

**Your agent files are executable policy.**

**Scan safely at tripwire-ddxchvk9.manus.space**

## Editing and fidelity rules

- Use actual Tripwire screen recordings whenever showing the website.
- Never fabricate a score, finding, account state, or security result not present in the recording.
- Never display a real token, private key, personal email, or private repository data.
- Keep the words **heuristic scanner**, **no content executed**, and **simulation / no network** visible where relevant.
- Do not present the canary as a real model-behavior benchmark; call it a harmless static simulation.
- Avoid cyberpunk clichés, green Matrix rain, hacker masks, server-room stock footage, red flashing alarms, or sensational “you are hacked” language.
- Keep narration in the lead; music stays below the voice.
- Add accurate English subtitles matching the narration exactly.
- Preserve the final logo, headline, and URL for at least three seconds.

## Short version for a video model prompt box

Create a 40–45 second 16:9 product explainer for Tripwire, a dark forensic security scanner for AI-agent files, prompts, skills, and MCP configs. Use real Tripwire UI screen recordings and the supplied Tripwire screenshots as references; do not invent or redesign the interface, logo, code, scores, or findings. Show: hidden Unicode revealed in an AGENTS.md file; click “Try the poisoned demo repo”; risk gauge moving to Dangerous; severity findings for prompt injection, secrets, MCP permissions, and exfiltration; the finding drawer with evidence, attack scenario, decoded text, and safe-fix diff; the clearly labeled “Harmless canary simulation / SIMULATION / NO NETWORK”; then “Sign in to save” and the saved-report archive. Visual style: near-black graphite, coral alert red, mint status green, monospaced forensic labels, thin technical borders, restrained scanline transitions, precise camera pushes and cursor tracking. Narration in clear neutral English: “Before an AI coding agent starts work, it reads files that look like documentation—but behave like policy. Tripwire scans those agent-facing surfaces before your agent sees them. It detects invisible Unicode, prompt injection, hidden markup, leaked secrets, dangerous commands, risky MCP permissions, and exfiltration paths. Every finding connects the exact evidence to the attack scenario and a concrete safe fix—not just a mystery score. A clearly labeled canary simulation shows the attempted blast radius without executing the file or sending real data. Scan anonymously, then sign in when you want to save a redacted report and return to it across devices. Tripwire. Make agent policy visible before it becomes agent behavior.” End on the real landing page with: “Your agent files are executable policy.” and “Scan safely at tripwire-ddxchvk9.manus.space”. Avoid hacker clichés, fake UI text, real secrets, sensational claims, and any implication that scanned content is executed.

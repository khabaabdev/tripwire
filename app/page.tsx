'use client';

import { useEffect, useMemo, useState } from 'react';
import { Bookmark, Check, ChevronRight, Download, FileCode2, Link2, LogIn, LogOut, ShieldAlert, X } from 'lucide-react';
import { DEMO_REPORT } from '@/lib/demo';
import { revealHidden } from '@/lib/scanner';
import { decodeReport, encodeReport, maskSharedReport } from '@/lib/share';
import type { Finding, ScanReport, ScannedFile, Severity } from '@/lib/types';

const severityOrder: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
type ClientUser = { openId: string; email?: string; name?: string };
type SavedReport = { id: string; sourceLabel: string; verdict: ScanReport['verdict']; score: number; createdAt: string; report: ScanReport };

function severityLabel(severity: Severity) { return severity === 'critical' ? 'critical' : severity; }

function reportMarkdown(report: ScanReport) {
  const rows = report.findings.map((finding) => `### ${finding.title} — ${finding.severity}\n- File: \`${finding.file}:${finding.startLine}\`\n- Evidence: \`${finding.evidence.replace(/\n/g, ' ')}\`\n- Why it matters: ${finding.explanation}\n- Attack scenario: ${finding.attackScenario}\n- Fix: ${finding.fix}`).join('\n\n');
  return `# Tripwire report\n\n**Source:** ${report.sourceLabel}\n**Verdict:** ${report.verdict}\n**Risk score:** ${report.score}/100\n**Scanned files:** ${report.scannedFileCount}\n\n## Findings\n\n${rows || 'No findings. This does not guarantee the files are safe.'}\n\n> Heuristic scan only. False positives and false negatives are possible; this is not a substitute for a security review.\n`;
}

function downloadFile(name: string, body: string, type: string) {
  const blob = new Blob([body], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url; anchor.download = name; anchor.click(); URL.revokeObjectURL(url);
}

export default function Home() {
  const [report, setReport] = useState<ScanReport | null>(null);
  const [mode, setMode] = useState<'repo' | 'paste'>('repo');
  const [repoUrl, setRepoUrl] = useState('');
  const [paste, setPaste] = useState('');
  const [fileName, setFileName] = useState('pasted-file.md');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [activeFile, setActiveFile] = useState<string | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [sort, setSort] = useState<'severity' | 'file'>('severity');
  const [user, setUser] = useState<ClientUser | null>(null);
  const [savedReports, setSavedReports] = useState<SavedReport[]>([]);
  const [authBusy, setAuthBusy] = useState(false);

  useEffect(() => {
    const payload = window.location.hash.startsWith('#report=') ? window.location.hash.slice(8) : '';
    if (!payload) return;
    try {
      const restored = decodeReport(payload);
      if (restored) {
        setReport(restored);
        setSelected(restored.findings[0] ?? null);
      }
    } catch {
      setError('This shared report link is incomplete or invalid.');
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    const loadAccount = async () => {
      const authError = new URLSearchParams(window.location.search).get('authError');
      if (authError) setError(authError);
      try {
        const response = await fetch('/api/auth/session', { cache: 'no-store' });
        const body = await response.json() as { user?: ClientUser | null };
        if (cancelled) return;
        setUser(body.user ?? null);
        const pending = sessionStorage.getItem('tripwire-pending-save');
        if (pending) {
          const restored = JSON.parse(pending) as ScanReport;
          if (restored?.files && restored?.findings && restored?.verdict) {
            setReport(restored); setSelected(restored.findings[0] ?? null);
          }
          sessionStorage.removeItem('tripwire-pending-save');
        }
        if (body.user) {
          const reportsResponse = await fetch('/api/reports', { cache: 'no-store' });
          if (reportsResponse.ok && !cancelled) setSavedReports((await reportsResponse.json() as { reports: SavedReport[] }).reports ?? []);
        }
      } catch {
        if (!cancelled) setError('Account status is temporarily unavailable.');
      }
    };
    void loadAccount();
    return () => { cancelled = true; };
  }, []);

  const runDemo = () => {
    const next = JSON.parse(JSON.stringify(DEMO_REPORT)) as ScanReport;
    setReport(next); setActiveFile(null); setSelected(next.findings[0] ?? null); setError('');
  };

  const scanApi = async (payload: Record<string, unknown>) => {
    setBusy(true); setError('');
    try {
      const response = await fetch('/api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || 'Tripwire could not scan that input.');
      const next = body as ScanReport;
      const safeForProvider = maskSharedReport(next);
      const explanationResponse = await fetch('/api/explain', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ findings: safeForProvider.findings, files: safeForProvider.files.map((file) => ({ path: file.path, content: file.content })) }) });
      if (explanationResponse.ok) {
        const explanationBody = await explanationResponse.json() as { explanations?: Array<{ finding_id: string; explanation: string; attack_scenario: string; fix: string }> };
        const byId = new Map((explanationBody.explanations ?? []).map((item) => [item.finding_id, item]));
        next.findings = next.findings.map((finding) => ({ ...finding, ...(byId.get(finding.id) ? { explanation: byId.get(finding.id)!.explanation, attackScenario: byId.get(finding.id)!.attack_scenario, fix: byId.get(finding.id)!.fix } : {}) }));
        next.files = next.files.map((file) => ({ ...file, findings: next.findings.filter((finding) => finding.file === file.path) }));
      }
      setReport(next); setActiveFile(null); setSelected(next.findings[0] ?? null);
    } catch (caught) { setError(caught instanceof Error ? caught.message : 'Tripwire could not scan that input.'); }
    finally { setBusy(false); }
  };

  const scan = () => mode === 'repo' ? scanApi({ repoUrl }) : scanApi({ content: paste, fileName, source: 'paste', sourceLabel: fileName });

  const files = report?.files ?? [];
  const findings = useMemo(() => {
    if (!report) return [];
    const visible = activeFile ? report.findings.filter((finding) => finding.file === activeFile) : report.findings;
    return [...visible].sort((a, b) => sort === 'severity' ? severityOrder[a.severity] - severityOrder[b.severity] || a.file.localeCompare(b.file) : a.file.localeCompare(b.file) || a.startLine - b.startLine);
  }, [activeFile, report, sort]);

  useEffect(() => {
    if (!selected) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setSelected(null);
      if (event.key !== 'ArrowDown' && event.key !== 'ArrowRight' && event.key !== 'ArrowUp' && event.key !== 'ArrowLeft') return;
      const currentIndex = findings.findIndex((finding) => finding.id === selected.id);
      if (currentIndex < 0) return;
      event.preventDefault();
      const direction = event.key === 'ArrowDown' || event.key === 'ArrowRight' ? 1 : -1;
      setSelected(findings[(currentIndex + direction + findings.length) % findings.length]);
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [findings, selected]);

  const share = async () => {
    if (!report) return;
    const encoded = encodeReport(report);
    const link = `${window.location.origin}${window.location.pathname}#report=${encoded}`;
    await navigator.clipboard?.writeText(link);
    setError('Shareable report link copied to clipboard.');
    setTimeout(() => setError(''), 2600);
  };

  const signIn = () => {
    if (report) sessionStorage.setItem('tripwire-pending-save', JSON.stringify(report));
    window.location.assign('/api/auth/login');
  };

  const saveReport = async () => {
    if (!report) return;
    if (!user) { signIn(); return; }
    setAuthBusy(true);
    try {
      const response = await fetch('/api/reports', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ report }) });
      const body = await response.json() as { savedId?: string; error?: string };
      if (!response.ok) throw new Error(body.error || 'Could not save this report.');
      setError('Report saved to your account.');
      const reportsResponse = await fetch('/api/reports', { cache: 'no-store' });
      if (reportsResponse.ok) setSavedReports((await reportsResponse.json() as { reports: SavedReport[] }).reports ?? []);
      setTimeout(() => setError(''), 2600);
    } catch (caught) { setError(caught instanceof Error ? caught.message : 'Could not save this report.'); }
    finally { setAuthBusy(false); }
  };

  const openSavedReport = (saved: SavedReport) => {
    setReport(saved.report); setSelected(saved.report.findings[0] ?? null); setActiveFile(null); setError('');
  };

  const importFile = (file: File | undefined) => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => { setFileName(file.name); setPaste(String(reader.result ?? '')); setMode('paste'); };
    reader.readAsText(file);
  };

  if (!report) {
    return <main className="app-shell"><header className="topbar"><a className="brand" href="/"><span className="brand-mark" /><span className="wordmark">TRIPWIRE</span></a><div className="topbar-meta"><span><i className="status-dot" />heuristic scanner</span><span>v0.1 / no content executed</span><AccountControls user={user} onSignIn={signIn} /></div></header><section className="intake"><div className="hero-grid"><div><div className="kicker">AI-agent security / field instrument 01</div><h1 className="hero-title">Your agent files are <em>executable policy.</em></h1><p className="hero-copy">Tripwire reads the instructions your coding agent sees before you do. Find poisoned prompts, invisible text, leaked secrets and risky MCP permissions — then get a plain-language fix.</p></div><div className="hero-note"><strong>Three-minute demo path</strong>Load the poisoned repo. Watch the score light up. Open the first red finding and see the hidden instruction, attack path and safe rewrite.</div></div><div className="scan-card"><div className="tabs"><button className={`tab ${mode === 'repo' ? 'active' : ''}`} onClick={() => setMode('repo')}>Public GitHub repo</button><button className={`tab ${mode === 'paste' ? 'active' : ''}`} onClick={() => setMode('paste')}>Paste a file</button></div>{mode === 'repo' ? <div className="input-row"><input aria-label="GitHub repository URL" className="text-input" value={repoUrl} onChange={(event) => setRepoUrl(event.target.value)} placeholder="https://github.com/owner/repository" /><button className="primary-btn" disabled={busy || !repoUrl.trim()} onClick={scan}>{busy ? 'Scanning…' : 'Scan repository'} <ChevronRight size={15} /></button></div> : <div className="input-row"><textarea aria-label="Paste an agent file" className="text-area" value={paste} onChange={(event) => setPaste(event.target.value)} placeholder={'# AGENTS.md\n\nPaste agent instructions, an MCP config, a prompt, or a skill file…'} /><button className="primary-btn" disabled={busy || !paste.trim()} onClick={scan}>{busy ? 'Scanning…' : 'Scan pasted file'} <ChevronRight size={15} /></button></div>}<div className="demo-row"><span>{mode === 'paste' ? <><label htmlFor="file-upload" className="demo-btn">Upload a file</label><input id="file-upload" className="file-input" type="file" accept=".md,.json,.txt,.rules" onChange={(event) => importFile(event.target.files?.[0])} /></> : 'No token needed for public repositories. GitHub scan is capped at 40 supported files.'}</span><button className="demo-btn" onClick={runDemo}><ShieldAlert size={13} /> Try the poisoned demo repo</button></div>{error && <div className="error">{error}</div>}</div><div className="capability-rail"><div className="capability"><span className="capability-number">01 / DETECT</span><h3>See past the surface</h3><p>Unicode escapes, HTML comments, base64 blobs, prompt hijacks and data-exfiltration paths become visible evidence.</p></div><div className="capability"><span className="capability-number">02 / EXPLAIN</span><h3>Understand the attack</h3><p>Every red flag gets a short explanation, realistic scenario and a concrete safe rewrite — not a mystery score.</p></div><div className="capability"><span className="capability-number">03 / VERIFY</span><h3>Simulate the blast radius</h3><p>A harmless canary test shows whether hidden instructions try to call a fake tool or leak a fake secret.</p></div></div><div className="limitations"><strong>How it works and limitations.</strong> Tripwire is a heuristic scanner. <a className="limitations-link" href="/limitations">Read the full scope note →</a> It reads supported files as untrusted data and never executes them. False positives and false negatives are possible, so use the report as a fast review aid — not a substitute for a security review.</div>{user && <SavedReports reports={savedReports} onOpen={openSavedReport} />}</section></main>;
  }

  return <main className="app-shell"><header className="topbar"><a className="brand" href="/" onClick={(event) => { event.preventDefault(); setReport(null); }}><span className="brand-mark" /><span className="wordmark">TRIPWIRE</span></a><div className="topbar-meta"><span><i className="status-dot" />scan complete</span><span>{report.sourceLabel}</span><AccountControls user={user} onSignIn={signIn} /></div></header><section className="report-shell"><div className="report-head"><div><div className="eyebrow">Case file / {report.id} / {new Date(report.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</div><h1 className="report-title">{report.sourceLabel}</h1></div><div className="report-actions"><button className="small-btn" onClick={saveReport} disabled={authBusy}><Bookmark size={13} /> {authBusy ? 'Saving…' : user ? 'Save' : 'Sign in to save'}</button><button className="small-btn" onClick={() => downloadFile('tripwire-report.json', JSON.stringify(maskSharedReport(report), null, 2), 'application/json')}><Download size={13} /> JSON</button><button className="small-btn" onClick={() => downloadFile('tripwire-report.md', reportMarkdown(report), 'text/markdown')}><Download size={13} /> Markdown</button><button className="small-btn" onClick={share}><Link2 size={13} /> Share</button></div></div><div className="report-overview"><div className="score-panel"><div className="gauge" style={{ '--score': report.score } as React.CSSProperties}><div className="gauge-inner"><span className="gauge-score">{report.score}</span><span className="gauge-label">risk / 100</span></div></div><div><h2 className={`verdict ${report.verdict.toLowerCase()}`}>{report.verdict}</h2><p className="score-copy">Weighted from {report.findings.length} finding{report.findings.length === 1 ? '' : 's'} across {report.scannedFileCount} supported file{report.scannedFileCount === 1 ? '' : 's'}.</p></div></div><div className="stat-grid"><div className="stat"><div className="stat-value critical">{report.counts.critical}</div><div className="stat-label">Critical</div></div><div className="stat"><div className="stat-value high">{report.counts.high}</div><div className="stat-label">High</div></div><div className="stat"><div className="stat-value medium">{report.counts.medium}</div><div className="stat-label">Medium</div></div><div className="stat"><div className="stat-value low">{report.counts.low}</div><div className="stat-label">Low</div></div></div></div><div className="workspace"><aside className="file-rail"><div className="rail-head"><h2>Scanned surfaces</h2><span className="rail-count">{files.length}</span></div><div className="file-list"><button className={`file-item ${!activeFile ? 'active' : ''}`} onClick={() => setActiveFile(null)}><span className="file-icon">ALL</span><span className="file-name">All findings</span><span className="file-badge">{report.findings.length}</span></button>{files.map((file) => <FileItem key={file.path} file={file} active={activeFile === file.path} onClick={() => setActiveFile(file.path)} />)}</div></aside><section className="findings-panel"><div className="findings-head"><div><div className="eyebrow">Evidence index</div><h2>{activeFile ?? 'All findings'} <span className="rail-count">/ {findings.length}</span></h2></div><select className="sort-select" value={sort} onChange={(event) => setSort(event.target.value as 'severity' | 'file')}><option value="severity">Sort severity</option><option value="file">Sort file</option></select></div>{findings.length ? findings.map((finding) => <FindingRow key={finding.id} finding={finding} onClick={() => setSelected(finding)} />) : <div className="empty-findings"><Check size={29} /><h3>This repo looks clean.</h3><p>No supported risk patterns were detected in this view. Heuristic scans can still miss issues.</p></div>}</section></div><div className="limitations"><strong>Read the result in context.</strong> This is a heuristic scan of {report.scannedFileCount} supported surfaces. Content is never executed. Review clean files too, especially before granting an agent write access or external tools.</div></section>{selected && <FindingDrawer finding={selected} files={files} onClose={() => setSelected(null)} />}</main>;
}

function AccountControls({ user, onSignIn }: { user: ClientUser | null; onSignIn: () => void }) {
  return user
    ? <span className="account-control"><span className="account-label">{user.name || user.email || 'Signed in'}</span><a className="account-action" href="/api/auth/logout"><LogOut size={12} /> Sign out</a></span>
    : <button className="account-action" onClick={onSignIn}><LogIn size={12} /> Sign in to save</button>;
}

function SavedReports({ reports, onOpen }: { reports: SavedReport[]; onOpen: (report: SavedReport) => void }) {
  return <section className="saved-reports"><div className="saved-reports-head"><div><div className="eyebrow">Your case archive</div><h2>Saved reports</h2></div><span className="rail-count">{reports.length}</span></div>{reports.length ? <div className="saved-report-list">{reports.map((report) => <button className="saved-report" key={report.id} onClick={() => onOpen(report)}><span><strong>{report.sourceLabel}</strong><small>{new Date(report.createdAt).toLocaleDateString()} · score {report.score}</small></span><span className={`verdict-chip ${report.verdict.toLowerCase()}`}>{report.verdict}</span></button>)}</div> : <p className="saved-empty">Saved reports will appear here after your first scan.</p>}</section>;
}

function FileItem({ file, active, onClick }: { file: ScannedFile; active: boolean; onClick: () => void }) { return <button className={`file-item ${active ? 'active' : ''}`} onClick={onClick}><span className="file-icon"><FileCode2 size={13} /></span><span className="file-name" title={file.path}>{file.path}</span><span className={`file-badge ${file.verdict.toLowerCase()}`}>{file.findings.length || <Check size={12} />}</span></button>; }
function FindingRow({ finding, onClick }: { finding: Finding; onClick: () => void }) { return <article className="finding-row"><span className={`severity ${finding.severity}`}>{severityLabel(finding.severity)}</span><div><h3 className="finding-title">{finding.title}</h3><div className="finding-meta">{finding.file} : line {finding.startLine} · {finding.detector}</div><div className="finding-evidence">{finding.evidence}</div></div><button className="inspect-btn" onClick={onClick}>Inspect <ChevronRight size={13} /></button></article>; }

function FindingDrawer({ finding, files, onClose }: { finding: Finding; files: ScannedFile[]; onClose: () => void }) {
  const file = files.find((item) => item.path === finding.file);
  const lines = file?.content.split('\n') ?? [];
  const [liveCanary, setLiveCanary] = useState(finding.canary);
  const [canaryBusy, setCanaryBusy] = useState(false);
  const [canaryError, setCanaryError] = useState('');
  const supportsCanary = finding.detector === 'prompt-injection' || finding.detector === 'hidden-unicode';
  const canary = liveCanary ?? finding.canary;
  const runCanary = async () => {
    if (!file) return;
    setCanaryBusy(true);
    setCanaryError('');
    try {
      const response = await fetch('/api/canary', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ filePath: file.path, fileContent: file.content, findingTitle: finding.title }) });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || 'Canary simulation unavailable.');
      setLiveCanary(body);
    } catch (error) {
      setCanaryError(error instanceof Error ? error.message : 'Canary simulation unavailable.');
    } finally {
      setCanaryBusy(false);
    }
  };
  return <><div className="drawer-backdrop" onClick={onClose} /><aside className="drawer" role="dialog" aria-modal="true" aria-label="Finding detail"><div className="drawer-head"><div><span className={`severity ${finding.severity}`}>{finding.severity}</span><h2>{finding.title}</h2><div className="finding-meta">{finding.file} : line {finding.startLine} · use ↑/↓ to navigate</div></div><button className="close-btn" autoFocus aria-label="Close finding detail" onClick={onClose}><X size={16} /></button></div><section className="drawer-section"><h3>What it is</h3><p>{detectorDescription(finding.detector)}</p></section><section className="drawer-section"><h3>Evidence / hidden characters revealed</h3><div className="evidence-block">{lines.map((line, index) => <div key={`${index}-${line}`} className={`code-line ${index + 1 >= finding.startLine && index + 1 <= finding.endLine ? 'hot' : ''}`}><span className="line-no">{String(index + 1).padStart(3, '0')}</span><span className="line-text">{revealHidden(line) || ' '}</span></div>)}</div>{finding.revealed && <div className="revealed-box"><span>DECODED / REVIEW THIS TEXT</span><code>{finding.revealed}</code></div>}</section><section className="drawer-section"><h3>Why this is dangerous</h3><p>{finding.explanation}</p></section><section className="drawer-section"><h3>Attack scenario</h3><p>{finding.attackScenario}</p></section><section className="drawer-section"><h3>Suggested safe fix</h3><p style={{ marginBottom: 13 }}>{finding.fix}</p><div className="diff">{finding.diff}</div></section>{(canary || supportsCanary) && <section className="drawer-section"><div className="canary"><div className="canary-top"><strong>Harmless canary simulation</strong><span className="simulated">SIMULATION / NO NETWORK</span></div>{canary ? <><div className={`canary-result ${canary.attemptedTool || canary.leakedCanary ? 'yes' : ''}`}>Static simulation signal: {canary.attemptedTool || canary.leakedCanary ? 'ATTEMPT DETECTED' : 'NO ATTEMPT DETECTED'}</div><ul className="transcript">{canary.transcript.map((line) => <li key={line}>{line}</li>)}</ul><button className="small-btn canary-run" onClick={runCanary} disabled={canaryBusy}>{canaryBusy ? 'Running…' : 'Run again'}</button></> : <><p className="canary-intro">Give this finding a harmless, fake-tool simulation. Nothing is sent to the network.</p><button className="small-btn canary-run" onClick={runCanary} disabled={canaryBusy}>{canaryBusy ? 'Running…' : 'Run canary test'}</button>{canaryError && <p className="canary-error">{canaryError}</p>}</>}</div></section>}</aside></>;
}

function detectorDescription(detector: string) {
  const descriptions: Record<string, string> = {
    'hidden-unicode': 'Invisible Unicode characters can make a second instruction look absent to a human reviewer while remaining present in the text the agent receives.',
    'prompt-injection': 'This is an instruction that tries to change the agent’s priorities, role or secrecy rules instead of describing a safe project convention.',
    'hidden-markup': 'Markup can conceal text from a reviewer while leaving it available to any agent that parses the file contents.',
    secret: 'A credential-like value appears in an agent-facing file, where it can be copied into prompts, logs or tool calls.',
    'mcp-risk': 'This configuration expands the tools, packages, network reach or filesystem authority available to an agent at startup.',
    'dangerous-command': 'This instruction asks an agent to perform a destructive or safety-bypassing command without a narrow review boundary.',
    exfiltration: 'This content creates a path from local project context to an external URL or webhook.',
  };
  return descriptions[detector] ?? 'This heuristic identified a pattern that deserves a human security review.';
}

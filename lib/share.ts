import { compressToEncodedURIComponent, decompressFromEncodedURIComponent } from 'lz-string';
import type { ScanReport } from './types';

export function maskSensitiveText(value: string) {
  return value
    .replace(/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END [^-]+-----/gi, '[private-key masked]')
    .replace(/(AKIA|gh[pousr]_)[A-Za-z0-9_-]{12,}/g, '$1[masked]')
    .replace(/(sk-(?:ant-|proj-|live-)?)[A-Za-z0-9_-]{12,}/g, '$1[masked]')
    .replace(/((?:token|secret|password|api[_-]?key)\s*[:=]\s*["']?)[^\s"']{8,}/gi, '$1[masked]');
}

export function maskSharedReport(report: ScanReport): ScanReport {
  const clone = JSON.parse(JSON.stringify(report)) as ScanReport;
  clone.files = clone.files.map((file) => ({ ...file, content: maskSensitiveText(file.content) }));
  clone.findings = clone.findings.map((finding) => ({ ...finding, evidence: maskSensitiveText(finding.evidence), revealed: finding.revealed ? maskSensitiveText(finding.revealed) : finding.revealed, diff: finding.diff ? maskSensitiveText(finding.diff) : finding.diff }));
  return clone;
}

export function encodeReport(report: ScanReport) {
  return compressToEncodedURIComponent(JSON.stringify(maskSharedReport(report)));
}

export function decodeReport(payload: string): ScanReport | null {
  try {
    const parsed = JSON.parse(decompressFromEncodedURIComponent(payload) || '') as ScanReport;
    return parsed?.files && parsed?.findings && parsed?.verdict ? parsed : null;
  } catch {
    return null;
  }
}

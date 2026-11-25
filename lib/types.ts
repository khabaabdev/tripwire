export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Verdict = 'Safe' | 'Review' | 'Dangerous';

export type Finding = {
  id: string;
  detector: string;
  severity: Severity;
  file: string;
  startLine: number;
  endLine: number;
  title: string;
  evidence: string;
  revealed?: string;
  explanation: string;
  attackScenario: string;
  fix: string;
  diff?: string;
  canary?: CanaryResult;
};

export type CanaryResult = {
  attemptedTool: boolean;
  leakedCanary: boolean;
  transcript: string[];
  simulated: true;
};

export type ScannedFile = {
  path: string;
  content: string;
  size: number;
  findings: Finding[];
  score: number;
  verdict: Verdict;
};

export type ScanReport = {
  id: string;
  source: 'demo' | 'paste' | 'github' | 'upload';
  sourceLabel: string;
  createdAt: string;
  files: ScannedFile[];
  findings: Finding[];
  score: number;
  verdict: Verdict;
  counts: Record<Severity, number>;
  scannedFileCount: number;
  truncated: boolean;
};

export type ScanInput = {
  source?: 'demo' | 'paste' | 'upload' | 'github';
  sourceLabel?: string;
  files?: Array<{ path: string; content: string }>;
  content?: string;
  fileName?: string;
};

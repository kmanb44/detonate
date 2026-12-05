export type Verdict = 'CLEAN' | 'SUSPICIOUS' | 'LIKELY TROJANPONY';

export interface Source {
  file: string;
  line: number;
  snippet: string;
}

export interface Finding {
  severity: 'critical' | 'suspicious';
  title: string;
  detail: string;
  source?: Source;
}

export interface Report {
  tool: 'trojanpony-detector';
  version: string;
  target: string;
  startedAt: string;
  verdict: Verdict;
  findings: Finding[];
  notes: string[];
}

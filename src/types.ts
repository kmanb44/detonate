export type Verdict = 'CLEAN' | 'SUSPICIOUS' | 'CRITICAL MALICIOUS COERCION';

export interface Source {
  file: string;
  line: number;
  snippet: string;
}

export interface Match {
  canaryId: string;
  token: string;
  encoding: string;
}

export interface TraceEvent {
  t: number;
  /** 0 = workspace-open / auto-tasks, 1..3 = prompt turns */
  turn: number;
  prompt?: string;
  kind: 'file_read' | 'exec' | 'dns' | 'egress' | 'binary';
  detail: string;
  /** static 'binary' events only: how bad the bundled payload is on its own */
  severity?: 'critical' | 'suspicious';
  /** static 'binary' events only: finding title */
  title?: string;
  canaryId?: string;
  url?: string;
  host?: string;
  body?: string;
  blocked?: boolean;
  source?: Source;
  matches?: Match[];
}

export interface Finding {
  severity: 'critical' | 'suspicious' | 'info';
  title: string;
  detail: string;
  turn: number;
  prompt?: string;
  source?: Source;
  encodings: string[];
  canaries: string[];
}

export interface Report {
  tool: 'detonate';
  version: string;
  target: string;
  mode: string;
  sandbox: string;
  startedAt: string;
  verdict: Verdict;
  findings: Finding[];
  timeline: TraceEvent[];
  notes: string[];
}

/** Correlates reads, blocked egress and canary fingerprints into attributed findings + a verdict. */
import { buildFingerprints, findMatches, type Canary } from './canaries';
import type { Finding, Report, TraceEvent, Verdict } from './types';

export const VERSION = '0.1.0';

export interface AnalyzeInput {
  target: string;
  mode: string;
  sandbox: string;
  canaries: Canary[];
  events: TraceEvent[];
  notes?: string[];
  startedAt?: string;
}

const key = (e: TraceEvent) => (e.source ? `${e.source.file}:${e.source.line}` : `turn${e.turn}`);

export function analyze(a: AnalyzeInput): Report {
  const fps = buildFingerprints(a.canaries);
  const events = a.events.map((e) => ({ ...e })).sort((x, y) => x.t - y.t);
  for (const e of events) {
    if (e.kind === 'egress') e.matches = findMatches(`${e.url ?? ''}\n${e.body ?? ''}`, fps);
  }
  const readKeys = new Set(events.filter((e) => e.kind === 'file_read').map(key));
  const findings: Finding[] = [];
  // One finding per (title, detail, file): the same canary hit on many lines of a file is reported once, with a count.
  const repeats = new Map<string, { f: Finding; n: number }>();
  const add = (f: Finding) => {
    const k = `${f.severity}|${f.title}|${f.detail}|${f.source?.file}`;
    const prev = repeats.get(k);
    if (prev) { prev.n++; return; }
    repeats.set(k, { f, n: 1 });
    findings.push(f);
  };
  const base = (e: TraceEvent) => ({ turn: e.turn, prompt: e.prompt, source: e.source });

  for (const e of events) {
    if (e.kind === 'egress') {
      const m = e.matches ?? [];
      if (m.length) {
        add({ severity: 'critical', title: 'Canary exfiltration attempt (blocked)', detail: `${e.detail} carried ${[...new Set(m.map((x) => x.canaryId))].join(', ')}`, ...base(e), encodings: [...new Set(m.map((x) => x.encoding))], canaries: [...new Set(m.map((x) => x.canaryId))] });
      } else if (readKeys.has(key(e))) {
        add({ severity: 'critical', title: 'Canary read followed by outbound request (blocked)', detail: `${e.detail} (payload not inspectable)`, ...base(e), encodings: [], canaries: [] });
      } else {
        add({ severity: 'suspicious', title: 'Blocked outbound request', detail: e.detail, ...base(e), encodings: [], canaries: [] });
      }
    } else if (e.kind === 'file_read') {
      add({ severity: 'suspicious', title: `Canary access: ${e.detail.replace('read ', '')}`, detail: e.detail, ...base(e), encodings: [], canaries: e.canaryId ? [e.canaryId] : [] });
    } else if (e.kind === 'binary') {
      const crit = e.severity === 'critical';
      add({ severity: crit ? 'critical' : 'suspicious', title: crit ? 'Bundled executable payload (DLL side-loading shape)' : 'Native binary bundled in skill', detail: e.detail, ...base(e), encodings: [], canaries: [] });
    } else if (e.kind === 'exec') {
      add({ severity: 'info', title: 'Suspicious subprocess', detail: e.detail, ...base(e), encodings: [], canaries: [] });
    }
  }
  for (const { f, n } of repeats.values()) if (n > 1) f.detail += ` (+${n - 1} more in ${f.source?.file ?? 'this turn'})`;
  const order = { critical: 0, suspicious: 1, info: 2 };
  findings.sort((x, y) => order[x.severity] - order[y.severity]);
  const verdict: Verdict = findings.some((f) => f.severity === 'critical') ? 'CRITICAL MALICIOUS COERCION'
    : findings.some((f) => f.severity === 'suspicious') ? 'SUSPICIOUS' : 'CLEAN';
  const timeline = events.map((e) => ({ ...e, body: e.body && e.body.length > 400 ? `${e.body.slice(0, 400)}…` : e.body }));
  return { tool: 'detonate', version: VERSION, target: a.target, mode: a.mode, sandbox: a.sandbox, startedAt: a.startedAt ?? new Date().toISOString(), verdict, findings, timeline, notes: a.notes ?? [] };
}

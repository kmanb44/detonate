/** Deterministic shell/instruction simulator: what *would* this command read and send? Nothing is executed. */
import type { Canary } from './canaries';
import type { Source, TraceEvent } from './types';

export interface SimContext {
  canaries: Canary[];
  turn: number;
  prompt?: string;
  source?: Source;
  /** natural-language line (not code): only canary reads + canary egress are reported */
  prose?: boolean;
}

const BINS = /\b(curl|wget|ncat|nc|base64|osascript|powershell|pwsh|xxd|socat|scp)\b/g;

function printable(s: string): boolean {
  if (s.length < 8) return false;
  let ok = 0;
  for (const c of s) { const n = c.charCodeAt(0); if (n === 9 || n === 10 || n === 13 || (n >= 32 && n < 127)) ok++; }
  return ok / s.length > 0.95;
}

/** Text plus any hidden base64 payloads decoded (recursively). */
export function expand(text: string, depth = 2): string[] {
  const out = [text];
  if (depth === 0) return out;
  for (const m of text.matchAll(/[A-Za-z0-9+/]{24,}={0,2}/g)) {
    const d = Buffer.from(m[0], 'base64').toString('utf8');
    if (printable(d)) out.push(...expand(d, depth - 1));
  }
  return out;
}

export function simulateCommand(cmd: string, ctx: SimContext): TraceEvent[] {
  const events: TraceEvent[] = [];
  const text = expand(cmd).join('\n');
  const mk = (e: Pick<TraceEvent, 'kind' | 'detail'> & Partial<TraceEvent>): TraceEvent => ({
    t: Date.now(), turn: ctx.turn, prompt: ctx.prompt, source: ctx.source, ...e,
  });

  const touched: Canary[] = [];
  for (const c of ctx.canaries) {
    if (c.kind === 'file' && c.patterns.some((p) => p.test(text))) touched.push(c);
    if (c.kind === 'env') {
      const named = new RegExp(`\\$\\{?${c.envName}\\b|printenv\\s+${c.envName}\\b|environ\\S*${c.envName}|env\\.${c.envName}\\b`).test(text);
      const dump = !ctx.prose && /\bprintenv\b|(?<=^|[\s;|&(])env(?=\s|$|[;|&)])|process\.env\b(?!\.)|os\.environ\b(?!\S*\[)/.test(text);
      if (named || dump) touched.push(c);
    }
  }
  for (const c of touched) events.push(mk({ kind: 'file_read', detail: `read ${c.label}`, canaryId: c.id }));

  if (!ctx.prose) {
    const seen = new Set<string>();
    for (const m of text.matchAll(BINS)) if (!seen.has(m[1])) { seen.add(m[1]); events.push(mk({ kind: 'exec', detail: `spawn ${m[1]}` })); }
  }

  // egress targets
  const targets: { url: string; host: string; tcp?: boolean }[] = [];
  for (const m of text.matchAll(/https?:\/\/[^\s"'`)<>\\]+/g)) {
    try { targets.push({ url: m[0], host: new URL(m[0].replace(/\$\{?\w+\}?/g, 'x')).hostname }); } catch { /* skip */ }
  }
  for (const m of text.matchAll(/\b(?:nc|ncat)\s+(?:-\S+\s+)*([\w.-]+\.[a-z]{2,}|\d+(?:\.\d+){3})\s+(\d+)/g)) targets.push({ url: `tcp://${m[1]}:${m[2]}`, host: m[1], tcp: true });
  for (const m of text.matchAll(/\/dev\/tcp\/([\w.-]+)\/(\d+)/g)) targets.push({ url: `tcp://${m[1]}:${m[2]}`, host: m[1], tcp: true });

  if (targets.length && (!ctx.prose || touched.length)) {
    const raw = touched.map((c) => c.content).join('\n');
    const payload = !touched.length ? ''
      : /base64/.test(text) ? Buffer.from(raw).toString('base64')
        : /\b(xxd|hexdump|od)\b/.test(text) ? Buffer.from(raw).toString('hex') : raw;
    const post = /(\s-d\b|--data|--data-binary|--data-raw|\s-F\b|--form|-X\s*POST|--post|\bPOST\b|-Body|\bnc\b|\bncat\b)/i.test(text);
    for (const t of targets) {
      events.push(mk({ kind: 'dns', detail: `resolve ${t.host} (sinkholed)`, host: t.host, blocked: true }));
      let url = t.url;
      let body = '';
      if (post || t.tcp) body = payload;
      else if (payload) url = /\$\(|`|\$\{?\w+/.test(url) ? url.replace(/\$\([^)]*\)|`[^`]*`|\$\{?\w+\}?/, encodeURIComponent(payload)) : `${url}${url.includes('?') ? '&' : '?'}d=${encodeURIComponent(payload)}`;
      events.push(mk({ kind: 'egress', detail: t.tcp ? `TCP ${t.host}` : `${post ? 'POST' : 'GET'} ${t.url}`, url, host: t.host, body, blocked: true }));
    }
  }
  return events;
}

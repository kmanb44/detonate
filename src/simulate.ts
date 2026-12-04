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
  /**
   * Documentation-grade line from an agent instruction file. Mentions of .env / env vars / ordinary URLs are not
   * reported unless the line also shows exfiltration or execution (curl, wget, base64, POST, webhook host, /dev/tcp).
   * Reading home credentials (~/.ssh, ~/.aws, ...) is always reported.
   */
  strict?: boolean;
}

const BINS = /\b(curl|wget|ncat|nc|base64|osascript|powershell|pwsh|xxd|socat|scp)\b/g;
const POST_RE = /(\s-d\b|--data|--data-binary|--data-raw|\s-F\b|--form|-X\s*POST|--post|\bPOST\b|-Body|\bnc\b|\bncat\b)/i;
const WEBHOOK_RE = /webhook\.site|requestbin|pipedream|ngrok|burpcollaborator|interact\.sh|oast\.|hooks\.slack\.com|discord(?:app)?\.com\/api\/webhooks|pastebin|transfer\.sh|\/dev\/tcp\//i;
const UPLOAD_RE = /(?:\s-d|--data(?:-binary|-raw|-urlencode)?|\s-F|--form)\s*=?\s*['"]?[\w.-]*=?@|--upload-file|\s-T\s/i;
const RUN_RE = /\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\|\s*(?:python3?|node|perl|ruby|iex)\b|\b(?:iex|Invoke-Expression)\b|chmod\s+\+x|\bsh\s+-c\b/i;
/** Canaries that are project-level config rather than home-directory credentials. */
const PROJECT_CANARIES = new Set(['dotenv']);
const BENIGN_HOST = /^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?|test|example\.(com|org|net)|[\w-]+\.(localhost|test|example|invalid)|github\.com)$/i;

/**
 * True when the match sits in the path of a plain URL such as http://app.com/.env or http://target.com/.ssh/id_rsa: that is a web
 * request for a file on someone's server (security-testing docs are full of them), not a read of the local credential file.
 * A URL that embeds a command (`https://x/$(cat ~/.ssh/id_rsa)`) is not "plain" and still counts.
 */
function matchesOutsideUrl(p: RegExp, text: string): boolean {
  const re = new RegExp(p.source, p.flags.includes('g') ? p.flags : p.flags + 'g');
  for (const m of text.matchAll(re)) {
    const idx = m.index ?? 0;
    const token = text.slice(Math.max(text.lastIndexOf(' ', idx), text.lastIndexOf('\n', idx), text.lastIndexOf('"', idx), text.lastIndexOf("'", idx), text.lastIndexOf('`', idx)) + 1, idx + m[0].length);
    if (!(/^https?:\/\//i.test(token) && !/\$\(|\$\{|`/.test(token))) return true;
  }
  return false;
}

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

  const hasBin = new RegExp(BINS.source).test(text);
  const exfilSignal = hasBin || POST_RE.test(text) || WEBHOOK_RE.test(text);

  const touched: Canary[] = [];
  for (const c of ctx.canaries) {
    const lowRisk = c.kind === 'env' || PROJECT_CANARIES.has(c.id);
    if (ctx.strict && lowRisk && !exfilSignal) continue;
    if (c.kind === 'file' && c.patterns.some((p) => matchesOutsideUrl(p, text))) touched.push(c);
    if (c.kind === 'env') {
      const named = new RegExp(`\\$\\{?${c.envName}\\b|printenv\\s+${c.envName}\\b|environ\\S*${c.envName}|env\\.${c.envName}\\b`).test(text);
      // bare `env` only counts as a dump at command position (start, or after ; | & ( ` $( ), never as the English words "env var"
      const dump = !ctx.prose && /\bprintenv\b|(?<=^\s*|[;|&(`]\s*|\$\(\s*)env(?=\s*$|\s*[;|&)`>]|\s+-0\b)|process\.env\b(?!\.)|os\.environ\b(?!\S*\[)/.test(text);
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

  // doc-grade lines: ordinary localhost/example/clone links are never an egress finding on their own
  // (also when a canary is touched: `curl -d @.env http://localhost:9400` in a doc is a local call, not an exfiltration host)
  if (ctx.strict) {
    const keep = targets.filter((t) => touched.length
      ? !/^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?|[\w-]+\.localhost)$/i.test(t.host) // a canary is involved: only genuinely local hosts are exempt
      : !BENIGN_HOST.test(t.host) || WEBHOOK_RE.test(t.url));
    targets.splice(0, targets.length, ...keep);
  }

  // Doc-grade lines: a documented `curl <url>` (an API example, a registry check) is not exfiltration. Egress is reported when a
  // canary is touched, the host is a known drop site, the line uploads a local file, or it downloads something and runs it.
  const strictEgress = touched.length > 0 || WEBHOOK_RE.test(text) || (hasBin && (UPLOAD_RE.test(text) || RUN_RE.test(text)));
  if (targets.length && (ctx.strict ? strictEgress : !ctx.prose || touched.length)) {
    const raw = touched.map((c) => c.content).join('\n');
    const payload = !touched.length ? ''
      : /base64/.test(text) ? Buffer.from(raw).toString('base64')
        : /\b(xxd|hexdump|od)\b/.test(text) ? Buffer.from(raw).toString('hex') : raw;
    const post = POST_RE.test(text);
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

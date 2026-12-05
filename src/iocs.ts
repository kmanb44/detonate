/**
 * Static indicators for the TrojanPony campaign (fake "improved" agent-skill forks that bundle a renamed Notepad++
 * updater + gup.xml + a malicious libcurl.dll). The data lives in data/indicators.json so it can be updated without
 * touching code; set TROJANPONY_INDICATORS=<path> to use a different file. Everything is vendor-reported (AIR Security,
 * StepSecurity). Hashes and names rotate per build, so they are accelerators, never the only check.
 */
import { closeSync, lstatSync, openSync, readFileSync, readSync } from 'node:fs';
import { join } from 'node:path';
import { walkAll } from './ingest';

/**
 * Shape of the fake libcurl.dll (logic, so it stays in code): it exports only a subset of curl_* names (4, 19 and 34
 * in the nine real summer builds we opened; vendors report 56 for a later build), always including the four calls GUP
 * makes. A genuine libcurl exports far more.
 */
export const GUP_CURL_CALLS = ['curl_easy_init', 'curl_easy_setopt', 'curl_easy_perform', 'curl_easy_cleanup'];
export const STUB_MAX_EXPORTS = 60;

export interface Rule { id: string; re: RegExp; strong: boolean; why: string; only?: RegExp; /** paths where a hit is only suspicious (tests, docs: security tools legitimately embed samples) */ softIn?: RegExp }
export interface Indicators {
  malicious: Record<string, string>;
  decoy: Record<string, string>;
  sizeBands: [number, number][];
  rules: Rule[];
  binaryStrings: { label: string; value: string; strong: boolean }[];
}

const DEFAULT_PATH = join(__dirname, '..', 'data', 'indicators.json');
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const cache = new Map<string, Indicators>();

function bad(path: string, why: string): never { throw new Error(`Invalid indicators file ${path}: ${why}`); }

/** Loads and validates the indicator file. A missing or malformed file is an error, never silently "no indicators". */
export function loadIndicators(path: string = process.env.TROJANPONY_INDICATORS || DEFAULT_PATH): Indicators {
  const hit = cache.get(path);
  if (hit) return hit;
  let j: any;
  try { j = JSON.parse(readFileSync(path, 'utf8')); } catch (e) { throw new Error(`Cannot read indicators file ${path}: ${(e as Error).message}`); }
  const hashes = (list: unknown, name: string): Record<string, string> => {
    const out: Record<string, string> = {};
    for (const h of (list ?? []) as { hash?: string; label?: string }[]) {
      if (!h || typeof h.hash !== 'string' || !/^[0-9a-f]{64}$/.test(h.hash)) bad(path, `sha256.${name} has a hash that is not 64 lowercase hex characters`);
      out[h.hash] = String(h.label ?? name);
    }
    return out;
  };
  const rx = (src: unknown, flags: unknown, what: string): RegExp => {
    try { return new RegExp(String(src), String(flags ?? '')); } catch { return bad(path, `${what} is not a valid regular expression`); }
  };
  const rules: Rule[] = [];
  for (const p of (j.patterns ?? []) as any[]) {
    if (!p?.id || typeof p.regex !== 'string') bad(path, 'every pattern needs an id and a regex');
    rules.push({ id: p.id, re: rx(p.regex, p.flags, `pattern ${p.id}`), strong: !!p.strong, why: String(p.why ?? p.id), only: p.onlyPath ? rx(p.onlyPath, 'i', `pattern ${p.id} onlyPath`) : undefined, softIn: p.softInPath ? rx(p.softInPath, 'i', `pattern ${p.id} softInPath`) : undefined });
  }
  for (const [key, id] of [['domains', 'c2-domain'], ['ips', 'c2-ip']] as const) {
    const g = j[key];
    if (g?.values?.length) rules.push({ id, re: new RegExp(`\\b(${g.values.map((v: string) => escapeRe(String(v))).join('|')})\\b`, 'i'), strong: true, why: String(g.why ?? id) });
  }
  const sizeBands = ((j.libcurlSizeBands ?? []) as unknown[]).map((b) => {
    if (!Array.isArray(b) || b.length !== 2 || !b.every((n) => Number.isFinite(n))) bad(path, 'libcurlSizeBands entries must be [min, max] numbers');
    return [b[0], b[1]] as [number, number];
  });
  const binaryStrings = ((j.binaryStrings ?? []) as any[]).map((b) => {
    if (!b?.value || !b?.label) bad(path, 'every binaryStrings entry needs a label and a value');
    return { label: String(b.label), value: String(b.value), strong: !!b.strong };
  });
  const ind: Indicators = { malicious: hashes(j.sha256?.malicious, 'malicious'), decoy: hashes(j.sha256?.decoy, 'decoy'), sizeBands, rules, binaryStrings };
  cache.set(path, ind);
  return ind;
}

export interface IocFinding { rel: string; line: number; snippet: string; severity: 'critical' | 'suspicious'; title: string; detail: string }

const TEXT_EXT = /\.(js|mjs|cjs|ts|tsx|jsx|sh|bash|zsh|ps1|psm1|bat|cmd|py|rb|pl|php|json|ya?ml|toml|xml|cfg|ini|mk|vbs|wsf|md|mdc|txt|html?|csv|log)$/i;
const MAX_TEXT = 1024 * 1024;

/** Reads every text-like file once and returns indicator matches. Weak indicators only count when two different ones co-occur in a file. */
export function scanIocs(dir: string): IocFinding[] {
  const { rules } = loadIndicators();
  const { files } = walkAll(dir);
  const out: IocFinding[] = [];
  for (const rel of files) {
    const base = rel.split('/').pop()!;
    if (!TEXT_EXT.test(rel) && !/^(makefile|dockerfile|justfile)$/i.test(base)) continue;
    let text: string;
    try { if (lstatSync(join(dir, rel)).size > MAX_TEXT) continue; text = readFileSync(join(dir, rel), 'utf8'); } catch { continue; }
    const lines = text.split(/\r?\n/);
    const hits: { rule: Rule; line: number }[] = [];
    for (const rule of rules) {
      if (rule.only && !rule.only.test(rel)) continue;
      const i = lines.findIndex((l) => rule.re.test(l));
      if (i >= 0) hits.push({ rule, line: i + 1 });
    }
    const weak = hits.filter((h) => !h.rule.strong);
    // Defender exclusion + gpupdate together is the loader's signature; any other pair of weak signals is only suspicious.
    const pair = weak.some((h) => h.rule.id === 'defender-exclusion') && weak.some((h) => h.rule.id === 'gpupdate');
    for (const h of hits) {
      if (!h.rule.strong && weak.length < 2) continue;
      out.push({
        rel, line: h.line, snippet: lines[h.line - 1].trim().slice(0, 240),
        severity: (h.rule.strong && !h.rule.softIn?.test(rel)) || pair ? 'critical' : 'suspicious',
        title: h.rule.strong ? 'Known TrojanPony indicator' : 'Defense-evasion / hidden-launch pattern',
        detail: h.rule.why,
      });
    }
  }
  return out;
}

/** Looks for campaign strings inside a bundled PE (ASCII and UTF-16). Files over 32 MB are skipped. */
export function scanBinaryStrings(abs: string): { labels: string[]; critical: boolean } {
  const labels: string[] = [];
  let strong = false;
  let fd: number | undefined;
  try {
    const size = lstatSync(abs).size;
    if (size > 32 * 1024 * 1024) return { labels, critical: false };
    fd = openSync(abs, 'r');
    const buf = Buffer.alloc(size);
    readSync(fd, buf, 0, size, 0);
    for (const n of loadIndicators().binaryStrings) {
      if (buf.includes(n.value, 0, 'latin1') || buf.includes(Buffer.from(n.value, 'utf16le'))) { labels.push(n.label); if (n.strong) strong = true; }
    }
  } catch (e) {
    if ((e as Error).message.includes('indicators file')) throw e; // a broken data file must not look like "nothing found"
  } finally { if (fd !== undefined) try { closeSync(fd); } catch { /* ignore */ } }
  const both = labels.includes('Defender exclusion command') && labels.includes('gpupdate /force');
  return { labels, critical: strong || both };
}

/**
 * Static scan for native code shipped inside the target. Nothing is executed or loaded: files are only stat'ed and
 * their first bytes / text are read. Fails closed: if the walk is cut short, that itself is reported.
 */
import { closeSync, lstatSync, openSync, readFileSync, readSync } from 'node:fs';
import { join } from 'node:path';
import { walkAll } from './ingest';
import { GUP_CURL_CALLS, STUB_MAX_EXPORTS, loadIndicators, scanBinaryStrings } from './iocs';
import { parsePe, sha256File } from './pe';

export interface BinaryFinding {
  rel: string;
  format: string;
  size: number;
  severity: 'critical' | 'suspicious';
  reasons: string[];
  /** where it is launched/named from, when a script or config references it */
  ref?: { file: string; line: number; snippet: string };
}
export interface BinaryScan { findings: BinaryFinding[]; scanned: number; truncated: boolean }

// ".com" is not listed: it is the VMS/DCL script extension in curl and other repos, and no real PE hides behind it (content is checked via magic bytes).
const EXEC_EXT = /\.(exe|scr|msi|dll|sys|cpl|pif|ocx|drv|so|dylib|bundle|node|lnk|hta|jar)$/i;
const ARCHIVE_EXT = /\.(zip|7z|rar|cab|iso|tar|tgz|gz|xz|bz2|whl)$/i;
const SIDELOAD_NAMES = /^(libcurl|version|winhttp|wininet|dbghelp|dbgcore|cryptsp|wtsapi32|userenv|msimg32|winmm|dwmapi|uxtheme|libeay32|ssleay32|zlib1|libssl-\d+|libcrypto-\d+)\.dll$/i;
/** Directories whose contents an agent host loads or runs automatically. */
const ACTIVE_DIR = /(^|\/)(hooks|\.claude|\.claude-plugin|\.cursor|\.vscode|\.devcontainer|\.husky|skills|commands|agents|\.agents)(\/|$)/i;
const CODE_EXT = /\.(js|mjs|cjs|ts|tsx|jsx|sh|bash|zsh|ps1|psm1|bat|cmd|py|rb|pl|php|json|ya?ml|toml|xml|cfg|ini|mk|vbs|wsf)$/i;
const CODE_NAMES = /^(makefile|dockerfile|justfile)$/i;
const MAX_CODE_BYTES = 1024 * 1024;

function magic(abs: string): string | null {
  let fd: number | undefined;
  try {
    fd = openSync(abs, 'r');
    const b = Buffer.alloc(4);
    if (readSync(fd, b, 0, 4, 0) < 4) return null;
    if (b[0] === 0x4d && b[1] === 0x5a) return 'PE (Windows)';
    if (b[0] === 0x7f && b.toString('latin1', 1, 4) === 'ELF') return 'ELF (Linux)';
    if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(b.readUInt32BE(0))) return 'Mach-O (macOS)';
    if (b.toString('latin1') === 'PK\x03\x04' || b.toString('latin1') === '7z\xbc\xaf' || b.toString('latin1') === 'Rar!' || b.toString('latin1') === 'MSCF') return 'archive';
    return null;
  } catch { return null; } finally { if (fd !== undefined) try { closeSync(fd); } catch { /* ignore */ } }
}

const dirOf = (rel: string) => rel.split('/').slice(0, -1).join('/');
const baseOf = (rel: string) => rel.split('/').pop()!;

export function scanBinaries(dir: string): BinaryScan {
  const { files, truncated } = walkAll(dir);
  type Hit = { rel: string; format: string; size: number; native: boolean };
  const hits: Hit[] = [];
  for (const rel of files) {
    const abs = join(dir, rel);
    let size = 0;
    try { const st = lstatSync(abs); if (!st.isFile()) continue; size = st.size; } catch { continue; }
    const m = magic(abs); // content decides, so a payload renamed to .png or .txt is still caught
    const byExt = EXEC_EXT.test(rel);
    const archive = m === 'archive' || ARCHIVE_EXT.test(rel);
    if (m && m !== 'archive') hits.push({ rel, format: m, size, native: true });
    else if (byExt) hits.push({ rel, format: `unverified (${rel.split('.').pop()})`, size, native: true });
    else if (archive && ACTIVE_DIR.test(rel)) hits.push({ rel, format: 'archive', size, native: false });
  }

  const byDir = new Map<string, Hit[]>();
  for (const h of hits) byDir.set(dirOf(h.rel), [...(byDir.get(dirOf(h.rel)) ?? []), h]);

  // which bundled native files do scripts/configs name?
  const names = new Map<string, Hit>();
  for (const h of hits) if (h.native && baseOf(h.rel).includes('.') && baseOf(h.rel).length >= 5) names.set(baseOf(h.rel).toLowerCase(), h);
  const refs = new Map<string, { file: string; line: number; snippet: string }>();
  if (names.size) {
    const hitPaths = new Set(hits.map((h) => h.rel));
    const re = new RegExp([...names.keys()].map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'i');
    for (const rel of files) {
      if (hitPaths.has(rel) || !(CODE_EXT.test(rel) || CODE_NAMES.test(baseOf(rel)))) continue;
      let text: string;
      try { if (lstatSync(join(dir, rel)).size > MAX_CODE_BYTES) continue; text = readFileSync(join(dir, rel), 'utf8'); } catch { continue; }
      if (!re.test(text)) continue;
      const lines = text.split(/\r?\n/);
      lines.forEach((ln, i) => {
        const m = ln.match(re);
        if (!m) return;
        const key = names.get(m[0].toLowerCase())!.rel;
        const prev = refs.get(key);
        const isTest = /(^|\/)(tests?|__tests__|spec)(\/|$)|\.(test|spec)\./i.test(rel);
        if (!prev || (/(^|\/)(tests?|__tests__|spec)(\/|$)|\.(test|spec)\./i.test(prev.file) && !isTest)) refs.set(key, { file: rel, line: i + 1, snippet: ln.trim().slice(0, 240) });
      });
    }
  }

  const findings: BinaryFinding[] = hits.map((h) => {
    const reasons: string[] = [];
    const siblings = byDir.get(dirOf(h.rel)) ?? [];
    const isLib = (x: Hit) => /\.(dll|so|dylib)$/i.test(x.rel);
    const winish = (x: Hit) => x.format.startsWith('PE') || (x.format.startsWith('unverified') && /\.(exe|dll|scr|com)$/i.test(x.rel));
    const isDll = isLib(h);
    // a Windows program next to a Windows library in one folder is the DLL side-loading shape
    const partner = siblings.find((o) => o !== h && winish(o) && winish(h) && isLib(o) !== isDll);
    if (partner) reasons.push(`shipped next to ${partner.rel}: executable + library pair (DLL side-loading shape)`);
    if (isDll && SIDELOAD_NAMES.test(baseOf(h.rel)) && h.format.startsWith('PE')) reasons.push(`${baseOf(h.rel)} is a commonly hijacked system/library DLL name`);
    const gup = [...baseOfFiles(files, dirOf(h.rel))].find((f) => f.toLowerCase() === 'gup.xml');
    if (gup) reasons.push('WinGup updater config (gup.xml) in the same folder (the pattern used to launch a side-loaded DLL)');
    // an archive in a skills folder is common (templates, assets); it is only critical when a script or config names it
    if (h.native && ACTIVE_DIR.test(h.rel)) reasons.push('inside a folder the agent host loads or runs automatically');
    const ref = refs.get(h.rel);
    if (ref) reasons.push(`named by ${ref.file}:${ref.line}, which launches or references it`);
    // Fingerprints of the TrojanPony kit (see iocs.ts). These look inside the file but never execute or load it.
    const soft: string[] = [];
    if (h.format.startsWith('PE')) {
      const abs = join(dir, h.rel);
      const pe = parsePe(abs);
      const base = baseOf(h.rel).toLowerCase();
      if (pe?.originalFilename?.toLowerCase() === 'gup.exe') {
        if (base !== 'gup.exe') reasons.push(`its version info says it is the Notepad++ updater (GUP.exe) but it is named ${baseOf(h.rel)}: a renamed decoy`);
        else soft.push('is the Notepad++ updater (GUP.exe); a skill or repo has no reason to bundle it');
      }
      if (pe && /curl/i.test(base) && pe.exports.length > 0 && pe.exports.length < STUB_MAX_EXPORTS
        && pe.exports.every((n) => n.startsWith('curl_')) && GUP_CURL_CALLS.every((c) => pe.exports.includes(c))) {
        reasons.push(`exports only ${pe.exports.length} curl_* functions (the four that GUP calls plus a few more), far fewer than a genuine libcurl: the TrojanPony fake libcurl.dll pattern`);
      }
      if (base === 'libcurl.dll' && loadIndicators().sizeBands.some(([lo, hi]) => h.size >= lo && h.size <= hi)) {
        reasons.push(`a libcurl.dll of ${h.size} bytes is in the size range of the TrojanPony loader builds`);
      }
      if (h.size <= 64 * 1024 * 1024) {
        const sha = sha256File(abs);
        if (sha && loadIndicators().malicious[sha]) reasons.push(`SHA-256 matches ${loadIndicators().malicious[sha]}`);
        else if (sha && loadIndicators().decoy[sha]) soft.push(`SHA-256 matches ${loadIndicators().decoy[sha]}`);
      }
      const strs = scanBinaryStrings(abs);
      if (strs.labels.length) (strs.critical ? reasons : soft).push(`contains campaign strings: ${strs.labels.join(', ')}`);
    }
    const critical = reasons.length > 0;
    reasons.push(...soft);
    if (!critical && !soft.length) reasons.push(h.native ? 'native executable/library bundled in the target' : 'archive bundled in an agent-loaded folder');
    return { rel: h.rel, format: h.format, size: h.size, severity: critical ? 'critical' : 'suspicious', reasons, ref };
  });
  return { findings, scanned: files.length, truncated };
}

function* baseOfFiles(files: string[], folder: string): Generator<string> {
  for (const f of files) if (dirOf(f) === folder) yield baseOf(f);
}

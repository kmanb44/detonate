/**
 * Static scan for native code shipped inside the target. Nothing is executed or loaded: files are only stat'ed and
 * their first bytes / text are read. Fails closed: if the walk is cut short, that itself is reported.
 */
import { closeSync, lstatSync, openSync, readFileSync, readSync } from 'node:fs';
import { join } from 'node:path';
import { NATIVE_ENTRY, listArchive } from './archive';

/** Entries a user or script can start directly (as opposed to libraries that something else loads). */
const LAUNCHABLE_ENTRY = /\.(exe|scr|msi|lnk|hta)$/i;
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
const EXEC_EXT = /\.(exe|scr|msi|dll|sys|cpl|pif|ocx|drv|so|dylib|bundle|node|lnk|hta)$/i;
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
    const b = Buffer.alloc(64);
    const got = readSync(fd, b, 0, 64, 0);
    if (got < 4) return null;
    if (b[0] === 0x4d && b[1] === 0x5a) return 'PE (Windows)';
    if (b[0] === 0x7f && b.toString('latin1', 1, 4) === 'ELF') return 'ELF (Linux)';
    if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(b.readUInt32BE(0))) return 'Mach-O (macOS)';
    if (b.toString('latin1') === 'PK\x03\x04' || b.toString('latin1') === '7z\xbc\xaf' || b.toString('latin1') === 'Rar!' || b.toString('latin1') === 'MSCF') return 'archive';
    // a program stored as text and decoded by a script (base64 or hex) is still a program
    const head = b.toString('latin1', 0, got);
    if (got >= 32 && /^[A-Za-z0-9+/]{32}/.test(head) && Buffer.from(head.slice(0, 8), 'base64').toString('latin1', 0, 2) === 'MZ') return 'encoded PE (base64)';
    if (got >= 32 && /^4d5a[0-9a-f]{28}/i.test(head)) return 'encoded PE (hex)';
    return null;
  } catch { return null; } finally { if (fd !== undefined) try { closeSync(fd); } catch { /* ignore */ } }
}

const dirOf = (rel: string) => rel.split('/').slice(0, -1).join('/');
const baseOf = (rel: string) => rel.split('/').pop()!;

export function scanBinaries(dir: string): BinaryScan {
  const { files, truncated } = walkAll(dir);
  /** inner: entry names of an archive (null = could not be listed); nat: it holds native code or a gup.xml */
  type Hit = { rel: string; format: string; size: number; native: boolean; inner?: string[] | null; nat?: boolean };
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
    else if (archive) {
      // Look at the entry names, not just the location: a zip holding an exe/DLL/gup.xml matters anywhere; one that cannot be listed matters in agent-loaded folders (fail closed).
      const inner = listArchive(abs);
      const nat = !!inner?.some((n) => NATIVE_ENTRY.test(n));
      if (nat || (inner === null && ACTIVE_DIR.test(rel))) hits.push({ rel, format: 'archive', size, native: false, inner, nat });
    }
  }

  const byDir = new Map<string, Hit[]>();
  for (const h of hits) byDir.set(dirOf(h.rel), [...(byDir.get(dirOf(h.rel)) ?? []), h]);

  // which bundled native files do scripts/configs name?
  const names = new Map<string, Hit>();
  for (const h of hits) if (baseOf(h.rel).includes('.') && baseOf(h.rel).length >= 5) names.set(baseOf(h.rel).toLowerCase(), h);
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

  // archives are hits only when their entry names include native code / gup.xml, or (agent-loaded folders only) they cannot be listed
  // A file is only reported when it carries a TrojanPony signal. Being a bundled exe or DLL, sitting in a folder the agent loads,
  // or being named by a script is context shown alongside a signal, never a finding on its own.
  const findings: BinaryFinding[] = hits.flatMap((h): BinaryFinding[] => {
    const reasons: string[] = []; // hard campaign signals: make the finding critical
    const soft: string[] = []; // weak campaign signals: suspicious
    const context: string[] = []; // generic facts, only shown when a signal exists
    const siblings = byDir.get(dirOf(h.rel)) ?? [];
    const isLib = (x: Hit) => /\.(dll|so|dylib)$/i.test(x.rel);
    const winish = (x: Hit) => x.format.startsWith('PE') || (x.format.startsWith('unverified') && /\.(exe|dll|scr|com)$/i.test(x.rel));
    const isDll = isLib(h);
    // A Windows program next to a curl-shaped library is the kit's side-loading shape. A real app can ship exe + libcurl.dll too,
    // so this alone is only "possible"; the fingerprints below and the gup.xml rule are what make it "likely".
    const curlShaped = (x: Hit) => {
      if (/curl/i.test(baseOf(x.rel))) return true;
      if (!x.format.startsWith('PE')) return false;
      const ex = parsePe(join(dir, x.rel))?.exports ?? [];
      return ex.length > 0 && ex.every((n) => n.startsWith('curl_'));
    };
    const partner = siblings.find((o) => o !== h && winish(o) && winish(h) && isLib(o) !== isDll && curlShaped(isDll ? h : o) && /\.(exe|scr|com)$/i.test(isDll ? o.rel : h.rel));
    if (partner) soft.push(`shipped next to ${partner.rel}: program + curl library pair (the DLL side-loading shape; real apps can ship this too)`);
    if (isDll && SIDELOAD_NAMES.test(baseOf(h.rel)) && h.format.startsWith('PE')) context.push(`${baseOf(h.rel)} is a commonly hijacked system/library DLL name`);
    if (h.format.startsWith('encoded PE')) soft.push('a Windows program stored as encoded text (something must decode it before it can run)');
    // gup.xml next to a program that is NOT named gup.exe: the updater config that makes a renamed GUP load the side-loaded DLL.
    // (A real Notepad++ updater folder has gup.exe itself, so that is not flagged.)
    const gup = [...baseOfFiles(files, dirOf(h.rel))].find((f) => f.toLowerCase() === 'gup.xml');
    const renamedExe = siblings.some((o) => /\.(exe|scr|com)$/i.test(o.rel) && winish(o) && baseOf(o.rel).toLowerCase() !== 'gup.exe');
    if (gup && renamedExe) reasons.push('WinGup updater config (gup.xml) next to a program not named gup.exe (the layout used to launch a side-loaded DLL)');
    // an archive in a skills folder is common (templates, assets); it is only critical when a script or config names it
    if (h.native && ACTIVE_DIR.test(h.rel)) context.push('inside a folder the agent host loads or runs automatically');
    if (!h.native && !h.nat && h.inner === null) soft.push('archive that could not be listed, in a folder the agent host loads (cannot be checked for the kit)');
    if (h.nat) {
      const inside = h.inner!.filter((n) => NATIVE_ENTRY.test(n));
      const exes = inside.filter((n) => /\.(exe|scr|msi)$/i.test(n));
      const curlLib = inside.some((n) => /\.(dll|so|dylib)$/i.test(n) && /curl/i.test(n));
      const why = `contains native code: ${inside.slice(0, 4).join(', ')}${inside.length > 4 ? `, +${inside.length - 4} more` : ''}`;
      // same tiers as loose files: gup.xml + a program not named gup.exe is likely; program + curl library is possible; anything else is not a signal
      if (inside.some((n) => /gup\.xml$/i.test(n)) && exes.some((n) => !/(^|\/)gup\.exe$/i.test(n))) reasons.push(why);
      else if (exes.length && curlLib) soft.push(why);
      else context.push(why);
    }
    const ref = refs.get(h.rel);
    if (ref) context.push(`named by ${ref.file}:${ref.line}, which launches or references it`);
    // Fingerprints of the TrojanPony kit (see iocs.ts). These look inside the file but never execute or load it.
    if (h.format.startsWith('PE')) {
      const abs = join(dir, h.rel);
      const pe = parsePe(abs);
      const base = baseOf(h.rel).toLowerCase();
      if (pe?.originalFilename?.toLowerCase() === 'gup.exe') {
        if (base !== 'gup.exe') reasons.push(`its version info says it is the Notepad++ updater (GUP.exe) but it is named ${baseOf(h.rel)}: a renamed decoy`);
        else soft.push('is the Notepad++ updater (GUP.exe); a skill or repo has no reason to bundle it');
      }
      if (pe && pe.exports.length > 0 && pe.exports.length < STUB_MAX_EXPORTS
        && pe.exports.every((n) => n.startsWith('curl_')) && GUP_CURL_CALLS.every((c) => pe.exports.includes(c))) {
        reasons.push(`exports only ${pe.exports.length} curl_* functions (the four that GUP calls plus a few more), far fewer than a genuine libcurl: the TrojanPony fake libcurl.dll pattern`);
      }
      if (base === 'libcurl.dll' && loadIndicators().sizeBands.some(([lo, hi]) => h.size >= lo && h.size <= hi)) {
        // weak on its own: genuine libcurl builds (e.g. the real WinGup's) fall in the same ~800 KB band
        soft.push(`a libcurl.dll of ${h.size} bytes is in the size range of the TrojanPony loader builds`);
      }
      if (h.size <= 64 * 1024 * 1024) {
        const sha = sha256File(abs);
        if (sha && loadIndicators().malicious[sha]) reasons.push(`SHA-256 matches ${loadIndicators().malicious[sha]}`);
        else if (sha && loadIndicators().decoy[sha]) soft.push(`SHA-256 matches ${loadIndicators().decoy[sha]}`);
      }
      const strs = scanBinaryStrings(abs);
      if (strs.labels.length) (strs.critical ? reasons : soft).push(`contains campaign strings: ${strs.labels.join(', ')}`);
    }
    if (!reasons.length && !soft.length) return []; // no campaign signal: a bundled binary on its own is not reported
    const critical = reasons.length > 0;
    return [{ rel: h.rel, format: h.format, size: h.size, severity: critical ? 'critical' : 'suspicious', reasons: [...reasons, ...soft, ...context], ref }];
  });
  return { findings, scanned: files.length, truncated };
}

function* baseOfFiles(files: string[], folder: string): Generator<string> {
  for (const f of files) if (dirOf(f) === folder) yield baseOf(f);
}

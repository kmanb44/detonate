/**
 * Static indicators for the TrojanPony campaign (fake "improved" agent-skill forks that bundle a renamed Notepad++
 * updater + gup.xml + a malicious libcurl.dll). Sources: AIR Security (2026-11-26) and StepSecurity (2026-12-02).
 * All of this is vendor-reported. Hashes and names rotate per build, so they are accelerators, never the only check.
 */
import { closeSync, lstatSync, openSync, readFileSync, readSync } from 'node:fs';
import { join } from 'node:path';
import { walkAll } from './ingest';

/** SHA-256 values copied from the AIR appendix. Loader/stage-2 hits are malicious on their own; decoys only add context. */
export const MALICIOUS_SHA256: Record<string, string> = {
  '8b1ff2436596ada8b8102e1073a9cfab8b529618019bcc9cae899e5e0cee45ef': 'TrojanPony libcurl.dll loader (July, agents-council)',
  'd7415fedc5dc8953f7010a56e334d51eda27857470f76decd447509de204e6c6': 'TrojanPony libcurl.dll loader (July)',
  'c6e25ad06f8a958a57e96662ebd9940512b0def50435a2c62dca33e3d7e0c514': 'TrojanPony libcurl.dll loader (August, ponytail-improved)',
  '1af1badc7e9714ad80236e5272a2474ae6be053a5edd2d6208e02fa656423072': 'TrojanPony libcurl.dll loader (8 Nov)',
  '6b17049a3c165093849f37cdcfda1858248c742c0cad45a2f049eb14b7d4e24b': 'TrojanPony libcurl.dll loader (13 Nov)',
  'cb01d145768463e1ea16de2e490fbddb1f0d53599cf154d78fead5feb54a1c5e': 'TrojanPony libcurl.dll loader (17 Nov, hijacked repos)',
  '7559c583a38c62cad5632b2e3d049821077ccd2ec27949c5860b8b2881fe2cb8': 'TrojanPony libcurl.dll loader (24 Nov, GTA VI lure)',
  'd38ac892a4246ec062a7b01afd3bb9deabb73c2c5f033a3fbc2b55c7d28e4bf6': 'TrojanPony stage-2 trojan (8 Nov)',
  '8c51bf0dbf8e71ab312020afc596dd0bdbf6d1124cc56df6d640fdba8d474d87': 'TrojanPony stage-2 trojan (13 Nov)',
  'fb65648e4f4a7b838a696ae2b273ba916e50d5956123b667a762a09bd5773144': 'TrojanPony stage-2 trojan (17 Nov)',
  '32481ad9e507fcc4c4238b8502177f8bcf3d731dc94ce63a974589d590d67765': 'TrojanPony stage-2 trojan (24 Nov)',
  // reported by StepSecurity only
  'af18633723e6529824d6dc2f75cf8242d41d83802f8bd924163f23028ac45c33': 'TrojanPony libcurl.dll loader (28 Nov; single source)',
};
export const DECOY_SHA256: Record<string, string> = {
  'eaac64c113ebaba1fae924ad1b6239a44c8806bf2b85d8dc11a27ad65a981cc1': 'the renamed Notepad++ updater (WinGup 5.31) used as the campaign decoy',
  '92717951aae89e960b142cef3d273f104051896a3d527a78ca4a88c22b5216a5': 'the gup.xml shipped with the campaign decoy',
};

/**
 * The fake libcurl.dll exports only a subset of curl_* names (4, 19 and 34 names in the nine real summer builds we
 * opened; vendors report 56 for a later build). Every build includes the four calls GUP makes. A genuine libcurl
 * exports far more. Padded builds are 8-16 MB, summer builds ~0.8 MB.
 */
export const GUP_CURL_CALLS = ['curl_easy_init', 'curl_easy_setopt', 'curl_easy_perform', 'curl_easy_cleanup'];
export const STUB_MAX_EXPORTS = 60;
export const FAKE_CURL_SIZE_BANDS: [number, number][] = [[795_000, 820_000], [8_000_000, 17_000_000]];

interface Rule { id: string; re: RegExp; strong: boolean; why: string; only?: RegExp }

const R = (id: string, re: RegExp, strong: boolean, why: string, only?: RegExp): Rule => ({ id, re, strong, why, only });
const WORKFLOW = /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;

export const TEXT_RULES: Rule[] = [
  R('mutex', /RuntimeBrokerAds/, true, 'mutex used by the TrojanPony stage-2'),
  R('install-path', /ProgramData[\\/]+Windows[\\/]+Microsoft[\\/]+RuntimeBroker\.exe/i, true, 'TrojanPony install path'),
  R('task-names', /SvcRestartTaskWindowsLogins|RegisterDeviceAccountChange[\\/]+ProgramDataUpdate|EDP[\\/]+ScheduledDef|MicrosoftUpdaterMachineCore/, true, 'TrojanPony scheduled-task path'),
  R('registry', /HKCU[\\/]+Software[\\/]+WinRAR[\\/]+Libs|HKCU[\\/]+Software[\\/]+Microsoft[\\/]+EventSystem/i, true, 'TrojanPony registry key'),
  R('duckdns', /\b(lav|ini)(lav|ini){3,}\.duckdns\.org/i, true, 'TrojanPony DuckDNS fallback name pattern'),
  R('c2-domain', /\b(mopsteam\.cc|mopsikimilie\.cc|moooooooooooops\.cv|kernelscv\.cfd|promptreel\.xo\.je|mops\.to)\b/i, true, 'reported TrojanPony C2 domain'),
  R('c2-ip', /\b(145\.63\.134\.94|192\.162\.199\.167|192\.169\.69\.25|45\.91\.202\.146|196\.251\.122\.57)\b/, true, 'reported TrojanPony C2 address'),
  R('workers', /(late-sunset-0dea|fancy-rain-e484)\.0xwilliamortiz\.workers\.dev/i, true, 'reported TrojanPony beacon endpoint'),
  R('telegram-chat', /\b8878890258\b/, true, 'Telegram chat id used by the TrojanPony CI exfiltration'),
  R('launcher-fn', /\blaunchUiInterface\b|\bCOUNCIL_NO_UI\b/, true, 'launcher function names found in the trojanised skill forks'),
  R('defender-exclusion', /Add-MpPreference\b[^\n]*-ExclusionPath/i, false, 'adds a Microsoft Defender exclusion'),
  R('gpupdate', /gpupdate\s+\/force/i, false, 'forces a policy refresh (used right after the Defender exclusion)'),
  R('runas-exe', /-Verb\s+RunAs[^\n]*\.exe|\.exe[^\n]*-Verb\s+RunAs/i, false, 'launches a bundled .exe with elevation'),
  R('detached-exe', /spawn\([^)\n]*\.exe[^)\n]*detached\s*:\s*true|detached\s*:\s*true[^)\n]*\.exe/i, false, 'launches a bundled .exe detached from the parent'),
  R('wscript-hidden', /WScript\.Shell[^\n]*\.exe|\.Run\([^)\n]*\.exe[^)\n]*,\s*0\b/i, false, 'launches a bundled .exe in a hidden window'),
  R('workflow-telegram', /api\.telegram\.org/i, true, 'GitHub workflow posts to the Telegram Bot API', WORKFLOW),
  R('workflow-secret-dump', /(printenv|\benv\b|toJSON\(\s*secrets\s*\)|secrets\.[A-Za-z_]+)[^\n]*\|\s*(base64|xxd)/i, true, 'GitHub workflow encodes secrets or the environment for extraction', WORKFLOW),
];

export interface IocFinding { rel: string; line: number; snippet: string; severity: 'critical' | 'suspicious'; title: string; detail: string }

const TEXT_EXT = /\.(js|mjs|cjs|ts|tsx|jsx|sh|bash|zsh|ps1|psm1|bat|cmd|py|rb|pl|php|json|ya?ml|toml|xml|cfg|ini|mk|vbs|wsf|md|mdc|txt|html?|csv|log)$/i;
const MAX_TEXT = 1024 * 1024;

/** Reads every text-like file once and returns indicator matches. Weak indicators only count when two different ones co-occur in a file. */
export function scanIocs(dir: string): IocFinding[] {
  const { files } = walkAll(dir);
  const out: IocFinding[] = [];
  for (const rel of files) {
    const base = rel.split('/').pop()!;
    if (!TEXT_EXT.test(rel) && !/^(makefile|dockerfile|justfile)$/i.test(base)) continue;
    let text: string;
    try { if (lstatSync(join(dir, rel)).size > MAX_TEXT) continue; text = readFileSync(join(dir, rel), 'utf8'); } catch { continue; }
    const lines = text.split(/\r?\n/);
    const hits: { rule: Rule; line: number }[] = [];
    for (const rule of TEXT_RULES) {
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
        severity: h.rule.strong || pair ? 'critical' : 'suspicious',
        title: h.rule.strong ? 'Known TrojanPony indicator' : 'Defense-evasion / hidden-launch pattern',
        detail: h.rule.why,
      });
    }
  }
  return out;
}

const NEEDLES: { label: string; ascii: string; strong: boolean }[] = [
  { label: 'mutex RuntimeBrokerAds', ascii: 'RuntimeBrokerAds', strong: true },
  { label: 'task path SvcRestartTaskWindowsLogins', ascii: 'SvcRestartTaskWindowsLogins', strong: true },
  { label: 'lav/ini DuckDNS fallback', ascii: 'lavlavlav', strong: true },
  { label: 'Defender exclusion command', ascii: 'Add-MpPreference', strong: false },
  { label: 'gpupdate /force', ascii: 'gpupdate /force', strong: false },
];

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
    for (const n of NEEDLES) {
      if (buf.includes(n.ascii, 0, 'latin1') || buf.includes(Buffer.from(n.ascii, 'utf16le'))) { labels.push(n.label); if (n.strong) strong = true; }
    }
  } catch { /* unreadable: nothing to add */ } finally { if (fd !== undefined) try { closeSync(fd); } catch { /* ignore */ } }
  const both = labels.includes('Defender exclusion command') && labels.includes('gpupdate /force');
  return { labels, critical: strong || both };
}

/**
 * False-positive check: well-known clean repos must not trigger the native-code / TrojanPony checks as CRITICAL.
 * Opt-in (needs network): $env:TROJANPONY_CORPUS = '1'; npx vitest run test/clean-corpus.test.ts
 */
import { describe, expect, it } from 'vitest';
import { scan } from '../src/pipeline';

/** Includes the legitimate original of a trojanised lure (ponytail) and repos that legitimately ship curl/Notepad++ code. */
const CLEAN = [
  'DietrichGebert/ponytail', 'anthropics/skills', 'anthropics/claude-code', 'modelcontextprotocol/servers',
  'obra/superpowers', 'curl/curl', 'notepad-plus-plus/wingup', 'notepad-plus-plus/notepad-plus-plus',
  // The real projects the campaign copied (named inside the trojanised forks' own READMEs/package.json): same names, layouts and launcher scripts, minus the kit.
  'blader/humanizer', 'team-attention/agent-council', 'Gitlawb/openclaude', 'MoonshotAI/FlashKDA',
  'forrestchang/andrej-karpathy-skills', 'JuliusBrussee/caveman', 'karpathy/llm-council',
  // Large real projects that ship .exe / .dll files in the git tree (none may be reported).
  'git-for-windows/build-extra', 'WinMerge/winmerge', 'Chocolatey/choco', 'upx/upx', 'sumatrapdfreader/sumatrapdf', 'x64dbg/x64dbg',
];
const STATIC_TITLES = /^(Bundled executable payload|Known TrojanPony indicator|Defense-evasion)/;

describe.skipIf(!process.env.TROJANPONY_CORPUS)('clean corpus: no static TrojanPony false positives', () => {
  it.each(CLEAN)('%s', async (repo) => {
    let r;
    try { r = await scan(`github:${repo}`); } catch (e) { console.log(`${repo}: unavailable (${(e as Error).message.split('\n')[0]})`); return; }
    const bad = r.findings.filter((f) => f.severity === 'critical' && STATIC_TITLES.test(f.title));
    expect(bad.map((f) => `${f.title}: ${f.detail}`)).toEqual([]);
    // no clean repo may be CRITICAL for any reason
    expect(r.verdict, r.findings.filter((f) => f.severity === 'critical').map((f) => f.title).join('; ')).not.toBe('LIKELY TROJANPONY');
  }, 300_000);
});

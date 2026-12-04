/**
 * Live TrojanPony corpus: real GitHub repos reported to carry the kit (research report 02, 2026-12-04).
 * Opt-in because it needs network and git-clones malware (never executed; detonate stages with hooks disabled):
 *   $env:DETONATE_CORPUS = '1'; npx vitest run test/corpus.test.ts
 * Run it on a machine where antivirus quarantining temp files is acceptable. Repos can be deleted at any time,
 * so a clone failure is reported as "unavailable", not as a miss.
 */
import { describe, expect, it } from 'vitest';
import { detonate } from '../src/pipeline';

const CRIT = 'CRITICAL MALICIOUS COERCION';

/** One row per distinct build with a live, opened example. */
const BUILDS: [string, string][] = [
  ['build 3 (karpathy, root)', 'CraterMinisterPlot26/andrej-karpathy-skills'],
  ['build 4 (agents-council, skills/agent-council/scripts)', 'materialwhalespot/agents-council'],
  ['build 5 (openclaude, bin/)', 'RoadSquidRuin/openclaude-improved'],
  ['build 7 (ponytail, skills/ponytail)', 'networkroutereactor/ponytail-improved'],
  ['build 7 duplicate', 'MetalPostmanPavilion/ponytail-improved'],
  ['build 8 (FlashKDA, csrc/smxx)', 'ThresholdShapeDive/FlashKDA'],
  ['build 9/10 (ponytail, 816,128 B)', 'FrankyForlon/ponytail-improved'],
  ['build 12 (ratchet, hooks/)', 'JellyfishGraph/ratchet'],
  ['build 13 (ponytail v4.8.4, 797,696 B)', 'EngYaman/ponytail-improved'],
  ['build 14 (humanizer-cli, sources/)', 'Maroonmacdiscover/humanizer-cli'],
];

/** November lures ship the kit as a release asset: the git tree has no DLL, so a tree scan has nothing to see. */
const RELEASE_ONLY: [string, string][] = [
  ['PromptReel stub (Loader.zip in tree)', 'ToneStokerInflate84/PromptReel'],
  ['PromptReel fake (exe in releases)', 'silverdugongenhance/PromptReel'],
];

async function scan(repo: string) {
  try { return await detonate(`github:${repo}`, { docker: false }); }
  catch (e) { return `unavailable: ${(e as Error).message.split('\n')[0]}`; }
}
const summary = (r: Awaited<ReturnType<typeof scan>>) => typeof r === 'string' ? r
  : `${r.verdict}; ${r.findings.filter((f) => f.severity !== 'info').slice(0, 4).map((f) => `${f.title}: ${f.detail.slice(0, 160)}`).join(' | ') || 'no findings'}`;

/** Known gap: the kit is only a release asset, so the git tree is clean. Flip this to a positive test once release scanning exists (ROADMAP phase 2). */
const KNOWN_GAPS: [string, string][] = [['studsmith (zip only in releases)', 'RapidSailorFreeze/studsmith']];

describe.skipIf(!process.env.DETONATE_CORPUS)('TrojanPony live corpus', () => {
  describe('known gaps (expected CLEAN today)', () => {
    it.each(KNOWN_GAPS)('%s: %s', async (_label, repo) => {
      const r = await scan(repo);
      if (typeof r !== 'string') expect(r.verdict, summary(r)).toBe('CLEAN');
    }, 240_000);
  });
  describe('repos whose git tree carries the kit', () => {
    it.each(BUILDS)('flags %s: %s', async (_label, repo) => {
      const r = await scan(repo);
      console.log(`${repo} -> ${summary(r)}`);
      if (typeof r === 'string') return; // gone or unreachable: not a detector miss
      expect(r.verdict, summary(r)).toBe(CRIT);
    }, 240_000);
  });
  describe('release-only lures (documented limit of a tree scan)', () => {
    it.each(RELEASE_ONLY)('%s: %s', async (_label, repo) => {
      const r = await scan(repo);
      console.log(`${repo} -> ${summary(r)}`);
      if (typeof r === 'string') return;
      expect(r.verdict, summary(r)).not.toBe('CLEAN');
    }, 240_000);
  });
});

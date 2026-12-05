/** Release-asset scanning, with a fake fetch (no network): the kit shipped only as a release zip must not hide from the scan. */
import { mkdtempSync, readdirSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { extractNative } from '../src/archive';
import { scanBinaries } from '../src/binaries';
import { fetchReleaseAssets, RELEASE_DIR } from '../src/releases';
import { curlNames, makePe, zip } from './helpers';

const BASE = 'https://github.com/o/r/releases/download';
const fakeFetch = (assets: Record<string, Buffer>, status = 200): typeof fetch => (async (url: string) => {
  if (status !== 200) return { ok: false, status } as Response;
  if (url.includes('api.github.com')) {
    return { ok: true, status: 200, json: async () => [{ tag_name: 'v1', assets: Object.entries(assets).map(([name, b]) => ({ name, size: b.length, browser_download_url: `${BASE}/v1/${name}` })) }] } as Response;
  }
  const name = decodeURIComponent(url.split('/').pop()!);
  return { ok: true, status: 200, arrayBuffer: async () => assets[name].buffer.slice(assets[name].byteOffset, assets[name].byteOffset + assets[name].length) } as unknown as Response;
}) as typeof fetch;

const run = async (assets: Record<string, Buffer>, status = 200) => {
  const dir = mkdtempSync(join(tmpdir(), 'tpd-r-'));
  try {
    const notes = await fetchReleaseAssets('o', 'r', dir, fakeFetch(assets, status));
    return { notes, scan: scanBinaries(dir), dir };
  } finally { rmSync(dir, { recursive: true, force: true }); }
};

const kit = zip({
  'ui/helper.exe': makePe({ originalFilename: 'GUP.exe' }), 'ui/libcurl.dll': makePe({ exports: curlNames(34), dll: true }), 'ui/gup.xml': '<GUPInput/>',
});

describe('release assets', () => {
  it('finds a kit that exists only inside a release zip, by its real fingerprints', async () => {
    const r = await run({ 'App-win.zip': kit });
    const crit = r.scan.findings.filter((f) => f.severity === 'critical');
    expect(crit.length).toBeGreaterThan(0);
    expect(crit.some((f) => f.reasons.join(' ').includes('renamed decoy'))).toBe(true);
    expect(crit.every((f) => f.rel.startsWith(`${RELEASE_DIR}/`))).toBe(true);
  });
  it('finds a bare release exe that is a renamed GUP', async () => {
    const r = await run({ 'setup.exe': makePe({ originalFilename: 'GUP.exe' }) });
    expect(r.scan.findings.some((f) => f.severity === 'critical')).toBe(true);
  });
  it('does not report a release zip of ordinary files or a lone exe', async () => {
    expect((await run({ 'docs.zip': zip({ 'a.txt': 'x' }), 'tool.exe': makePe({ originalFilename: 'tool.exe' }) })).scan.findings).toEqual([]);
  });
  it('says so (a note, not a finding per file) when a release archive is in a format it cannot open', async () => {
    const r = await run({ 'payload.7z': Buffer.from('7z\xbc\xaf\x27\x1cjunk', 'latin1'), 'src.tar.xz': Buffer.from('xz') });
    expect(r.notes.join(' ')).toMatch(/2 release archive\(s\).*NOT fully inspected/);
    expect(r.scan.findings).toEqual([]);
  });
  it('a failed or rate-limited API call is reported as a note, never silently clean', async () => {
    const r = await run({}, 403);
    expect(r.notes.join(' ')).toMatch(/NOT scanned.*403.*GITHUB_TOKEN/);
  });
  it('ignores assets hosted outside the repo', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'tpd-r-'));
    try {
      const f = (async (url: string) => url.includes('api.github.com')
        ? { ok: true, status: 200, json: async () => [{ tag_name: 'v1', assets: [{ name: 'x.zip', size: 4, browser_download_url: 'https://evil.example/x.zip' }] }] }
        : (() => { throw new Error('must not be fetched'); })()) as unknown as typeof fetch;
      await fetchReleaseAssets('o', 'r', dir, f);
      expect(existsSync(join(dir, RELEASE_DIR))).toBe(false);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('extractNative', () => {
  it('cannot be tricked into writing outside its folder', () => {
    const dir = mkdtempSync(join(tmpdir(), 'tpd-x-'));
    try {
      const z = join(dir, 'a.zip');
      require('node:fs').writeFileSync(z, zip({ '../../evil.dll': 'x', '/abs/evil2.dll': 'y', 'ok/fine.exe': 'z' }));
      const out = join(dir, 'out');
      expect(extractNative(z, out)).toBe(3);
      expect(readdirSync(dir).sort()).toEqual(['a.zip', 'out']);
      expect(existsSync(join(out, 'evil.dll'))).toBe(true);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

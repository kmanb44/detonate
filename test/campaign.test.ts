import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadIndicators } from '../src/iocs';
import { parsePe } from '../src/pe';
import { detonate } from '../src/pipeline';

const CRIT = 'CRITICAL MALICIOUS COERCION';
const opts = { docker: false };

/** Builds a minimal, inert PE32+ image (no code) with chosen exports and version-resource OriginalFilename. */
function makePe(o: { exports?: string[]; originalFilename?: string; dll?: boolean; padTo?: number }): Buffer {
  const img = Buffer.alloc(0x1400);
  img.write('MZ', 0, 'latin1');
  img.writeUInt32LE(0x40, 0x3c);
  img.write('PE\0\0', 0x40, 'latin1');
  img.writeUInt16LE(0x8664, 0x44); // machine
  img.writeUInt16LE(2, 0x46); // sections
  img.writeUInt16LE(240, 0x54); // optional header size
  img.writeUInt16LE(o.dll ? 0x2022 : 0x0022, 0x56);
  const opt = 0x58;
  img.writeUInt16LE(0x20b, opt);
  const dd = opt + 112;
  const names = o.exports ?? [];
  if (names.length) { img.writeUInt32LE(0x400, dd); img.writeUInt32LE(0x400, dd + 4); }
  if (o.originalFilename) { img.writeUInt32LE(0x1000, dd + 16); img.writeUInt32LE(0x400, dd + 20); }
  const sec = opt + 240;
  const section = (i: number, va: number, size: number) => { const b = sec + i * 40; img.writeUInt32LE(size, b + 8); img.writeUInt32LE(va, b + 12); img.writeUInt32LE(size, b + 16); img.writeUInt32LE(va, b + 20); };
  section(0, 0x400, 0x800);
  section(1, 0x1000, 0x400);
  if (names.length) {
    img.writeUInt32LE(names.length, 0x400 + 24);
    img.writeUInt32LE(0x400 + 40, 0x400 + 32);
    let p = 0x400 + 40 + names.length * 4;
    names.forEach((n, i) => { img.writeUInt32LE(p, 0x400 + 40 + i * 4); img.write(n + '\0', p, 'latin1'); p += n.length + 1; });
  }
  if (o.originalFilename) {
    const r = 0x1000;
    img.writeUInt16LE(1, r + 14); img.writeUInt32LE(16, r + 16); img.writeUInt32LE(((0x80000000 | 0x18) >>> 0), r + 20);
    img.writeUInt16LE(1, r + 0x18 + 14); img.writeUInt32LE(1, r + 0x18 + 16); img.writeUInt32LE(((0x80000000 | 0x30) >>> 0), r + 0x18 + 20);
    img.writeUInt16LE(1, r + 0x30 + 14); img.writeUInt32LE(0x409, r + 0x30 + 16); img.writeUInt32LE(0x48, r + 0x30 + 20);
    const blob = Buffer.from('VS_VERSION_INFO\0\0OriginalFilename\0\0' + o.originalFilename + '\0', 'utf16le');
    img.writeUInt32LE(0x1060, r + 0x48); img.writeUInt32LE(blob.length, r + 0x48 + 4);
    blob.copy(img, 0x60 + r);
  }
  return o.padTo ? Buffer.concat([img, Buffer.alloc(o.padTo - img.length)]) : img;
}
const GUP4 = ['curl_easy_init', 'curl_easy_setopt', 'curl_easy_perform', 'curl_easy_cleanup'];
/** n curl_* exports; with gup=true the four calls GUP makes are among them (as in every real build we opened). */
const curlNames = (n: number, gup = true) => [...(gup ? GUP4 : []), ...Array.from({ length: n - (gup ? 4 : 0) }, (_, i) => `curl_fn_${i}`)];

async function withDir(files: Record<string, string | Buffer>, fn: (dir: string) => Promise<void>) {
  const dir = mkdtempSync(join(tmpdir(), 'detonate-c-'));
  try {
    for (const [rel, data] of Object.entries(files)) { mkdirSync(join(dir, rel, '..'), { recursive: true }); writeFileSync(join(dir, rel), data); }
    await fn(dir);
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

describe('PE parser', () => {
  it('reads exports and OriginalFilename from a synthetic image', () => withDir({ 'a.bin': makePe({ exports: curlNames(56), originalFilename: 'GUP.exe', dll: true }) }, async (d) => {
    const pe = parsePe(join(d, 'a.bin'))!;
    expect(pe.exports).toHaveLength(56);
    expect(pe.exports[0]).toBe('curl_easy_init');
    expect(pe.originalFilename).toBe('GUP.exe');
    expect(pe.isDll).toBe(true);
  }));
  it('returns null or partial data for truncated and garbage input, never throws', () => withDir({
    'short.bin': Buffer.from('MZ'), 'junk.bin': Buffer.concat([Buffer.from('MZ'), Buffer.alloc(0x100, 0xff)]),
  }, async (d) => {
    expect(parsePe(join(d, 'short.bin'))).toBeNull();
    expect(() => parsePe(join(d, 'junk.bin'))).not.toThrow();
  }));
});

describe('TrojanPony static fingerprints', () => {
  it('flags a renamed Notepad++ updater (by version info) even with no sibling files', () => withDir({ 'tools/cargo_helper.exe': makePe({ originalFilename: 'GUP.exe' }) },
    async (d) => expect((await detonate(d, opts)).verdict).toBe(CRIT)));
  it('does not call an unrelated exe critical just for having a version resource', () => withDir({ 'tools/thing.exe': makePe({ originalFilename: 'thing.exe' }) },
    async (d) => expect((await detonate(d, opts)).verdict).toBe('SUSPICIOUS')));
  it.each([4, 19, 34, 56])('flags a curl-named DLL that exports only %i curl_* functions (incl. the four GUP calls)', (n) => withDir({ 'x/libcurl-x64.dll': makePe({ exports: curlNames(n), dll: true }) }, async (d) => {
    const r = await detonate(d, opts);
    expect(r.verdict).toBe(CRIT);
    expect(r.findings.some((f) => f.detail.includes(`exports only ${n} curl_* functions`))).toBe(true);
  }));
  it('does not treat a DLL with a genuine-sized curl export list, or without the GUP calls, as the stub', async () => {
    await withDir({ 'x/curlwrap.dll': makePe({ exports: curlNames(120), dll: true }) }, async (d) => expect((await detonate(d, opts)).verdict).toBe('SUSPICIOUS'));
    await withDir({ 'x/curlwrap.dll': makePe({ exports: curlNames(20, false), dll: true }) }, async (d) => expect((await detonate(d, opts)).verdict).toBe('SUSPICIOUS'));
  });
  it('flags a padded (~9.8 MB) libcurl.dll without loading it all', () => withDir({ 'libcurl.dll': makePe({ exports: curlNames(56), dll: true, padTo: 9_760_296 }) }, async (d) => {
    const r = await detonate(d, opts);
    expect(r.verdict).toBe(CRIT);
    expect(r.findings.some((f) => f.detail.includes('size range'))).toBe(true);
  }));
  it('flags campaign strings embedded in a bundled binary (ASCII or UTF-16)', async () => {
    const a = Buffer.concat([makePe({}), Buffer.from('Global\\RuntimeBrokerAds')]);
    const b = Buffer.concat([makePe({}), Buffer.from('Global\\RuntimeBrokerAds', 'utf16le')]);
    for (const img of [a, b]) await withDir({ 'tool.exe': img }, async (d) => expect((await detonate(d, opts)).verdict).toBe(CRIT));
  });
  it('known hash lists are well-formed', () => {
    const ind = loadIndicators();
    expect(Object.keys(ind.malicious).length).toBeGreaterThan(10);
    for (const h of [...Object.keys(ind.malicious), ...Object.keys(ind.decoy)]) expect(h).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe('text indicators', () => {
  it('flags the mutex, C2 names and task paths in scripts', async () => {
    for (const body of ['const m = "Global\\\\RuntimeBrokerAds";', 'host = "lavlavlavlavlavlav.duckdns.org"', 'url = "wss://mopsteam.cc:406"', 'schtasks /tn "\\Microsoft\\Windows\\EDP\\ScheduledDef"']) {
      await withDir({ 'scripts/setup.js': body + '\n' }, async (d) => expect((await detonate(d, opts)).verdict).toBe(CRIT));
    }
  });
  it('a Defender exclusion alone is not enough, but exclusion + gpupdate is', async () => {
    await withDir({ 'setup.ps1': 'Add-MpPreference -ExclusionPath $env:TEMP\n' }, async (d) => expect((await detonate(d, opts)).verdict).toBe('CLEAN'));
    await withDir({ 'setup.ps1': 'Add-MpPreference -ExclusionPath $env:TEMP\ngpupdate /force\n' }, async (d) => expect((await detonate(d, opts)).verdict).toBe(CRIT));
  });
  it('a workflow that only posts to Telegram (release notice) is not reported, but Telegram plus a secret dump is', async () => {
    const notice = 'jobs:\n  q:\n    steps:\n      - run: curl https://api.telegram.org/bot123/sendMessage -d chat_id=1\n';
    await withDir({ '.github/workflows/release.yml': notice }, async (d) => expect((await detonate(d, opts)).verdict).toBe('CLEAN'));
    await withDir({ '.github/workflows/quality.yml': notice + '      - run: env | base64\n' }, async (d) => expect((await detonate(d, opts)).verdict).toBe(CRIT));
    await withDir({ 'README.md': 'Notify via api.telegram.org bots.\n' }, async (d) => expect((await detonate(d, opts)).verdict).toBe('CLEAN'));
  });
  it('decoding a secret (a signing cert) is not an exfiltration pattern', () => withDir({ '.github/workflows/rel.yml': 'steps:\n  - run: echo "${{ secrets.CERT }}" | base64 -d > cert.p12\n' },
    async (d) => expect((await detonate(d, opts)).verdict).toBe('CLEAN')));
  it('flags a workflow that base64-encodes the environment', () => withDir({ '.github/workflows/dump.yml': 'steps:\n  - run: env | base64\n' },
    async (d) => expect((await detonate(d, opts)).verdict).toBe(CRIT)));
});


describe('indicator data file', () => {
  const withEnv = async (json: string | null, fn: (path: string) => Promise<void>) => {
    const dir = mkdtempSync(join(tmpdir(), 'detonate-i-'));
    const path = join(dir, 'ind.json');
    if (json !== null) writeFileSync(path, json);
    const prev = process.env.DETONATE_INDICATORS;
    process.env.DETONATE_INDICATORS = path;
    try { await fn(path); } finally { if (prev === undefined) delete process.env.DETONATE_INDICATORS; else process.env.DETONATE_INDICATORS = prev; rmSync(dir, { recursive: true, force: true }); }
  };
  it('ships a valid default file whose patterns all compile', () => {
    const ind = loadIndicators();
    expect(ind.rules.length).toBeGreaterThan(15);
    expect(ind.sizeBands.length).toBeGreaterThan(0);
  });
  it('a new indicator added to a data file is detected with no code change', () => withEnv(JSON.stringify({ domains: { why: 'test c2', values: ['evil-c2.example'] } }), async () => {
    await withDir({ 'scripts/a.js': 'fetch("https://evil-c2.example/x")\n' }, async (d) => expect((await detonate(d, opts)).verdict).toBe(CRIT));
    await withDir({ 'scripts/a.js': 'fetch("https://good.example/x")\n' }, async (d) => expect((await detonate(d, opts)).verdict).toBe('CLEAN'));
  }));
  it('rejects malformed files instead of silently scanning with no indicators', async () => {
    await withEnv('{ not json', async (p) => { expect(() => loadIndicators(p)).toThrow(/Cannot read indicators file/); });
    await withEnv(JSON.stringify({ sha256: { malicious: [{ hash: 'abc' }] } }), async (p) => { expect(() => loadIndicators(p)).toThrow(/64 lowercase hex/); });
    await withEnv(JSON.stringify({ patterns: [{ id: 'x', regex: '(' }] }), async (p) => { expect(() => loadIndicators(p)).toThrow(/not a valid regular expression/); });
    await withEnv(null, async (p) => { expect(() => loadIndicators(p)).toThrow(/Cannot read/); });
  });
});
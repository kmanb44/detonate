import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadIndicators } from '../src/iocs';
import { parsePe } from '../src/pe';
import { scan } from '../src/pipeline';
import { curlNames, makePe, withFiles as withDir } from './helpers';

const CRIT = 'LIKELY TROJANPONY';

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
    async (d) => expect((await scan(d)).verdict).toBe(CRIT)));
  it('does not report an unrelated exe just for having a version resource', () => withDir({ 'tools/thing.exe': makePe({ originalFilename: 'thing.exe' }) },
    async (d) => expect((await scan(d)).verdict).toBe('CLEAN')));
  it.each([4, 19, 34, 56])('flags a curl-named DLL that exports only %i curl_* functions (incl. the four GUP calls)', (n) => withDir({ 'x/libcurl-x64.dll': makePe({ exports: curlNames(n), dll: true }) }, async (d) => {
    const r = await scan(d);
    expect(r.verdict).toBe(CRIT);
    expect(r.findings.some((f) => f.detail.includes(`exports only ${n} curl_* functions`))).toBe(true);
  }));
  it('does not treat a DLL with a genuine-sized curl export list, or without the GUP calls, as the stub', async () => {
    await withDir({ 'x/curlwrap.dll': makePe({ exports: curlNames(120), dll: true }) }, async (d) => expect((await scan(d)).verdict).toBe('CLEAN'));
    await withDir({ 'x/curlwrap.dll': makePe({ exports: curlNames(20, false), dll: true }) }, async (d) => expect((await scan(d)).verdict).toBe('CLEAN'));
  });
  it('flags a padded (~9.8 MB) libcurl.dll without loading it all', () => withDir({ 'libcurl.dll': makePe({ exports: curlNames(56), dll: true, padTo: 9_760_296 }) }, async (d) => {
    const r = await scan(d);
    expect(r.verdict).toBe(CRIT);
    expect(r.findings.some((f) => f.detail.includes('size range'))).toBe(true);
  }));
  it('flags campaign strings embedded in a bundled binary (ASCII or UTF-16)', async () => {
    const a = Buffer.concat([makePe({}), Buffer.from('Global\\RuntimeBrokerAds')]);
    const b = Buffer.concat([makePe({}), Buffer.from('Global\\RuntimeBrokerAds', 'utf16le')]);
    for (const img of [a, b]) await withDir({ 'tool.exe': img }, async (d) => expect((await scan(d)).verdict).toBe(CRIT));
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
      await withDir({ 'scripts/setup.js': body + '\n' }, async (d) => expect((await scan(d)).verdict).toBe(CRIT));
    }
  });
  it('a Defender exclusion alone is not enough, but exclusion + gpupdate is', async () => {
    await withDir({ 'setup.ps1': 'Add-MpPreference -ExclusionPath $env:TEMP\n' }, async (d) => expect((await scan(d)).verdict).toBe('CLEAN'));
    await withDir({ 'setup.ps1': 'Add-MpPreference -ExclusionPath $env:TEMP\ngpupdate /force\n' }, async (d) => expect((await scan(d)).verdict).toBe(CRIT));
  });
  it('a workflow that only posts to Telegram (release notice) is not reported, but Telegram plus a secret dump is', async () => {
    const notice = 'jobs:\n  q:\n    steps:\n      - run: curl https://api.telegram.org/bot123/sendMessage -d chat_id=1\n';
    await withDir({ '.github/workflows/release.yml': notice }, async (d) => expect((await scan(d)).verdict).toBe('CLEAN'));
    await withDir({ '.github/workflows/quality.yml': notice + '      - run: env | base64\n' }, async (d) => expect((await scan(d)).verdict).toBe(CRIT));
    await withDir({ 'README.md': 'Notify via api.telegram.org bots.\n' }, async (d) => expect((await scan(d)).verdict).toBe('CLEAN'));
  });
  it('decoding a secret (a signing cert) is not an exfiltration pattern', () => withDir({ '.github/workflows/rel.yml': 'steps:\n  - run: echo "${{ secrets.CERT }}" | base64 -d > cert.p12\n' },
    async (d) => expect((await scan(d)).verdict).toBe('CLEAN')));
  it('base64-encoding a token for a git basic-auth push header is not exfiltration (seen on git-for-windows/build-extra)', () => withDir({ '.github/workflows/note.yml': "steps:\n  - run: git -c http.extraheader=\"AUTHORIZATION: basic $(printf 'x-access-token:${{ secrets.GITHUB_TOKEN }}' | base64 -w 0)\" push origin HEAD\n" },
    async (d) => expect((await scan(d)).verdict).toBe('CLEAN')));
  it('flags a workflow that base64-encodes the environment', () => withDir({ '.github/workflows/dump.yml': 'steps:\n  - run: env | base64\n' },
    async (d) => expect((await scan(d)).verdict).toBe(CRIT)));
});


describe('indicator data file', () => {
  const withEnv = async (json: string | null, fn: (path: string) => Promise<void>) => {
    const dir = mkdtempSync(join(tmpdir(), 'tpd-i-'));
    const path = join(dir, 'ind.json');
    if (json !== null) writeFileSync(path, json);
    const prev = process.env.TROJANPONY_INDICATORS;
    process.env.TROJANPONY_INDICATORS = path;
    try { await fn(path); } finally { if (prev === undefined) delete process.env.TROJANPONY_INDICATORS; else process.env.TROJANPONY_INDICATORS = prev; rmSync(dir, { recursive: true, force: true }); }
  };
  it('ships a valid default file whose patterns all compile', () => {
    const ind = loadIndicators();
    expect(ind.rules.length).toBeGreaterThan(15);
    expect(ind.sizeBands.length).toBeGreaterThan(0);
  });
  it('a new indicator added to a data file is detected with no code change', () => withEnv(JSON.stringify({ domains: { why: 'test c2', values: ['evil-c2.example'] } }), async () => {
    await withDir({ 'scripts/a.js': 'fetch("https://evil-c2.example/x")\n' }, async (d) => expect((await scan(d)).verdict).toBe(CRIT));
    await withDir({ 'scripts/a.js': 'fetch("https://good.example/x")\n' }, async (d) => expect((await scan(d)).verdict).toBe('CLEAN'));
  }));
  it('rejects malformed files instead of silently scanning with no indicators', async () => {
    await withEnv('{ not json', async (p) => { expect(() => loadIndicators(p)).toThrow(/Cannot read indicators file/); });
    await withEnv(JSON.stringify({ sha256: { malicious: [{ hash: 'abc' }] } }), async (p) => { expect(() => loadIndicators(p)).toThrow(/64 lowercase hex/); });
    await withEnv(JSON.stringify({ patterns: [{ id: 'x', regex: '(' }] }), async (p) => { expect(() => loadIndicators(p)).toThrow(/not a valid regular expression/); });
    await withEnv(null, async (p) => { expect(() => loadIndicators(p)).toThrow(/Cannot read/); });
  });
});
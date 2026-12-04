/** Inert synthetic fixtures shared by the evasion suite. No real malware: these are structurally valid but contain no code. */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { gzipSync } from 'node:zlib';

/** Minimal PE32+ image with chosen exports and version-resource OriginalFilename. */
export function makePe(o: { exports?: string[]; originalFilename?: string; dll?: boolean; padTo?: number }): Buffer {
  const img = Buffer.alloc(0x1400);
  Buffer.from('4d5a90000300000004000000ffff0000b8000000000000004000000000000000', 'hex').copy(img, 0); // the standard DOS header every real PE starts with
  img.writeUInt32LE(0x40, 0x3c);
  img.write('PE\0\0', 0x40, 'latin1');
  img.writeUInt16LE(0x8664, 0x44);
  img.writeUInt16LE(2, 0x46);
  img.writeUInt16LE(240, 0x54);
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
    img.writeUInt16LE(1, r + 14); img.writeUInt32LE(16, r + 16); img.writeUInt32LE((0x80000000 | 0x18) >>> 0, r + 20);
    img.writeUInt16LE(1, r + 0x18 + 14); img.writeUInt32LE(1, r + 0x18 + 16); img.writeUInt32LE((0x80000000 | 0x30) >>> 0, r + 0x18 + 20);
    img.writeUInt16LE(1, r + 0x30 + 14); img.writeUInt32LE(0x409, r + 0x30 + 16); img.writeUInt32LE(0x48, r + 0x30 + 20);
    const blob = Buffer.from('VS_VERSION_INFO\0\0OriginalFilename\0\0' + o.originalFilename + '\0', 'utf16le');
    img.writeUInt32LE(0x1060, r + 0x48); img.writeUInt32LE(blob.length, r + 0x48 + 4);
    blob.copy(img, 0x60 + r);
  }
  return o.padTo ? Buffer.concat([img, Buffer.alloc(o.padTo - img.length)]) : img;
}

export const GUP4 = ['curl_easy_init', 'curl_easy_setopt', 'curl_easy_perform', 'curl_easy_cleanup'];
/** n curl_* exports; with gup=true the four calls GUP makes are among them (as in every real build we opened). */
export const curlNames = (n: number, gup = true) => [...(gup ? GUP4 : []), ...Array.from({ length: n - (gup ? 4 : 0) }, (_, i) => `curl_fn_${i}`)];

/** Minimal valid zip (stored entries; only the central directory matters for listing). */
export const zip = (entries: Record<string, string | Buffer>): Buffer => {
  const locals: Buffer[] = [], cds: Buffer[] = []; let off = 0;
  for (const [name, data] of Object.entries(entries)) {
    const n = Buffer.from(name), d = Buffer.from(data);
    const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt32LE(d.length, 18); lh.writeUInt32LE(d.length, 22); lh.writeUInt16LE(n.length, 26);
    const cd = Buffer.alloc(46); cd.writeUInt32LE(0x02014b50, 0); cd.writeUInt32LE(d.length, 20); cd.writeUInt32LE(d.length, 24); cd.writeUInt16LE(n.length, 28); cd.writeUInt32LE(off, 42);
    locals.push(lh, n, d); cds.push(cd, n); off += 30 + n.length + d.length;
  }
  const cdBuf = Buffer.concat(cds), eocd = Buffer.alloc(22), count = Object.keys(entries).length;
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(count, 8); eocd.writeUInt16LE(count, 10); eocd.writeUInt32LE(cdBuf.length, 12); eocd.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cdBuf, eocd]);
};

export const tgz = (entries: Record<string, string>): Buffer => {
  const blocks: Buffer[] = [];
  for (const [name, data] of Object.entries(entries)) {
    const h = Buffer.alloc(512); h.write(name, 0); h.write(data.length.toString(8).padStart(11, '0'), 124); h.write('ustar', 257);
    blocks.push(h, Buffer.concat([Buffer.from(data), Buffer.alloc((512 - (data.length % 512)) % 512)]));
  }
  return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
};

export async function withFiles<T>(files: Record<string, string | Buffer>, fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), 'detonate-e-'));
  try {
    for (const [rel, data] of Object.entries(files)) { mkdirSync(dirname(join(dir, rel)), { recursive: true }); writeFileSync(join(dir, rel), data); }
    return await fn(dir);
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

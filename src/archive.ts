/**
 * Lists the entry NAMES inside a zip or (gzipped) tar without extracting anything to disk or running anything. Archives nested
 * inside archives are opened in memory (two levels deep) so a kit zipped twice is still seen. Returns null when anything cannot
 * be listed (other formats, too large, too deep, malformed): callers must treat that as unknown, never as "empty".
 * Decompression is capped so a decompression bomb cannot exhaust memory.
 */
import { lstatSync, readFileSync } from 'node:fs';
import { gunzipSync, inflateRawSync } from 'node:zlib';

const MAX_ARCHIVE = 64 * 1024 * 1024;
const MAX_UNPACKED = 256 * 1024 * 1024;
const MAX_ENTRIES = 200_000;
const MAX_DEPTH = 2;

/** Entries that are native code, or the WinGup config used to launch a side-loaded DLL. */
export const NATIVE_ENTRY = /(^|\/)gup\.xml$|\.(exe|dll|scr|msi|sys|cpl|pif|ocx|so|dylib|node|pyd|lnk|hta)$/i;
const NESTED_ENTRY = /\.(zip|tar|tgz|gz|jar|whl|skill)$/i;
const UNREADABLE_ENTRY = /\.(7z|rar|cab|iso|xz|bz2)$/i; // formats we cannot open: unknown contents

interface Entry { name: string; data: () => Buffer | null }

function zipEntries(b: Buffer): Entry[] | null {
  const min = Math.max(0, b.length - 65_557);
  let eocd = -1;
  for (let i = b.length - 22; i >= min; i--) if (b.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) return null;
  const count = b.readUInt16LE(eocd + 10);
  let p = b.readUInt32LE(eocd + 16);
  const out: Entry[] = [];
  for (let i = 0; i < count && i < MAX_ENTRIES; i++) {
    if (p + 46 > b.length || b.readUInt32LE(p) !== 0x02014b50) return null;
    const method = b.readUInt16LE(p + 10), csize = b.readUInt32LE(p + 20), n = b.readUInt16LE(p + 28), x = b.readUInt16LE(p + 30), c = b.readUInt16LE(p + 32), lho = b.readUInt32LE(p + 42);
    if (p + 46 + n > b.length) return null;
    const name = b.toString('utf8', p + 46, p + 46 + n);
    out.push({
      name,
      data: () => {
        if (lho + 30 > b.length) return null;
        const start = lho + 30 + b.readUInt16LE(lho + 26) + b.readUInt16LE(lho + 28);
        if (start + csize > b.length) return null;
        const raw = b.subarray(start, start + csize);
        if (method === 0) return raw;
        if (method === 8) { try { return inflateRawSync(raw, { maxOutputLength: MAX_UNPACKED }); } catch { return null; } }
        return null; // encrypted or an unusual method: unknown
      },
    });
    p += 46 + n + x + c;
  }
  return out;
}

function tarEntries(b: Buffer): Entry[] | null {
  if (b.length < 512 || b.toString('latin1', 257, 262) !== 'ustar') return null;
  const out: Entry[] = [];
  let p = 0;
  while (p + 512 <= b.length && out.length < MAX_ENTRIES) {
    if (b.subarray(p, p + 512).every((x) => x === 0)) break;
    const name = b.toString('utf8', p, p + 100).replace(/\0.*$/s, '');
    const prefix = b.toString('utf8', p + 345, p + 500).replace(/\0.*$/s, '');
    const size = parseInt(b.toString('latin1', p + 124, p + 136).replace(/\0.*$/s, '').trim() || '0', 8);
    if (!Number.isFinite(size)) return null;
    const start = p + 512;
    out.push({ name: prefix ? `${prefix}/${name}` : name, data: () => (start + size <= b.length ? b.subarray(start, start + size) : null) });
    p = start + Math.ceil(size / 512) * 512;
  }
  return out;
}

function entriesOf(b: Buffer): Entry[] | null {
  if (b.length >= 4 && b.readUInt32LE(0) === 0x04034b50) return zipEntries(b); // zip, .whl, .jar, .skill
  if (b.length >= 2 && b[0] === 0x1f && b[1] === 0x8b) { try { return tarEntries(gunzipSync(b, { maxOutputLength: MAX_UNPACKED })); } catch { return null; } }
  if (b.length >= 262 && b.toString('latin1', 257, 262) === 'ustar') return tarEntries(b);
  return null;
}

function walk(b: Buffer, prefix: string, depth: number, out: string[]): boolean {
  const entries = entriesOf(b);
  if (!entries) return false;
  for (const e of entries) {
    out.push(prefix + e.name);
    if (UNREADABLE_ENTRY.test(e.name)) return false;
    if (NESTED_ENTRY.test(e.name)) {
      if (depth >= MAX_DEPTH) return false;
      const inner = e.data();
      if (!inner || !walk(inner, `${prefix}${e.name}/`, depth + 1, out)) return false;
    }
  }
  return true;
}

export function listArchive(abs: string): string[] | null {
  try {
    if (lstatSync(abs).size > MAX_ARCHIVE) return null;
    const names: string[] = [];
    return walk(readFileSync(abs), '', 0, names) ? names : null;
  } catch { return null; }
}

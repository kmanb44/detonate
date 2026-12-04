/**
 * Lists the entry NAMES inside a zip or (gzipped) tar without extracting anything to disk or running anything.
 * Returns null when the archive cannot be listed (other formats, too large, malformed): callers must treat that as unknown,
 * never as "empty". gzip output is capped so a decompression bomb cannot exhaust memory.
 */
import { lstatSync, readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';

const MAX_ARCHIVE = 64 * 1024 * 1024;
const MAX_UNPACKED = 256 * 1024 * 1024;
const MAX_ENTRIES = 200_000;

/** Entries that are native code, or the WinGup config used to launch a side-loaded DLL. */
export const NATIVE_ENTRY = /(^|\/)gup\.xml$|\.(exe|dll|scr|msi|sys|cpl|pif|ocx|so|dylib|node|lnk|hta)$/i;

function zipNames(b: Buffer): string[] | null {
  const min = Math.max(0, b.length - 65_557);
  let eocd = -1;
  for (let i = b.length - 22; i >= min; i--) if (b.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) return null;
  const count = b.readUInt16LE(eocd + 10);
  let p = b.readUInt32LE(eocd + 16);
  const names: string[] = [];
  for (let i = 0; i < count && i < MAX_ENTRIES; i++) {
    if (p + 46 > b.length || b.readUInt32LE(p) !== 0x02014b50) return null;
    const n = b.readUInt16LE(p + 28), x = b.readUInt16LE(p + 30), c = b.readUInt16LE(p + 32);
    if (p + 46 + n > b.length) return null;
    names.push(b.toString('utf8', p + 46, p + 46 + n));
    p += 46 + n + x + c;
  }
  return names;
}

function tarNames(b: Buffer): string[] | null {
  if (b.length < 512 || b.toString('latin1', 257, 262) !== 'ustar') return null; // not a tar we can read: unknown
  const names: string[] = [];
  let p = 0;
  while (p + 512 <= b.length && names.length < MAX_ENTRIES) {
    if (b.subarray(p, p + 512).every((x) => x === 0)) break;
    const name = b.toString('utf8', p, p + 100).replace(/\0.*$/s, '');
    const prefix = b.toString('utf8', p + 345, p + 500).replace(/\0.*$/s, '');
    const size = parseInt(b.toString('latin1', p + 124, p + 136).replace(/\0.*$/s, '').trim() || '0', 8);
    if (!Number.isFinite(size)) return null;
    names.push(prefix ? `${prefix}/${name}` : name);
    p += 512 + Math.ceil(size / 512) * 512;
  }
  return names;
}

export function listArchive(abs: string): string[] | null {
  try {
    if (lstatSync(abs).size > MAX_ARCHIVE) return null;
    const b = readFileSync(abs);
    if (b.length >= 4 && b.readUInt32LE(0) === 0x04034b50) return zipNames(b); // zip, .whl, .jar, .skill
    if (b.length >= 2 && b[0] === 0x1f && b[1] === 0x8b) return tarNames(gunzipSync(b, { maxOutputLength: MAX_UNPACKED }));
    if (b.length >= 262 && b.toString('latin1', 257, 262) === 'ustar') return tarNames(b);
    return null;
  } catch { return null; }
}

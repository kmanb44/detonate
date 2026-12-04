/**
 * Minimal, read-only PE parser: headers, export names and the version resource. Nothing is loaded or executed;
 * only small ranges of the file are read, so a padded 16 MB DLL costs the same as a small one.
 * Every offset is bounds-checked; malformed input yields null / partial data, never an exception.
 */
import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import { createHash } from 'node:crypto';

export interface PeInfo {
  size: number;
  machine: number;
  timestamp: number;
  isDll: boolean;
  exports: string[];
  originalFilename?: string;
  fileVersion?: string;
  productName?: string;
}

const MAX_EXPORTS = 5000;

export function parsePe(abs: string): PeInfo | null {
  let fd: number | undefined;
  try {
    fd = openSync(abs, 'r');
    const size = fstatSync(fd).size;
    const at = (pos: number, len: number): Buffer | null => {
      if (pos < 0 || len < 0 || pos + len > size) return null;
      const b = Buffer.alloc(len);
      return readSync(fd!, b, 0, len, pos) === len ? b : null;
    };
    const dos = at(0, 0x40);
    if (!dos || dos.readUInt16LE(0) !== 0x5a4d) return null;
    const nt = dos.readUInt32LE(0x3c);
    const head = at(nt, 24);
    if (!head || head.toString('latin1', 0, 4) !== 'PE\0\0') return null;
    const machine = head.readUInt16LE(4);
    const nsec = head.readUInt16LE(6);
    const timestamp = head.readUInt32LE(8);
    const optSize = head.readUInt16LE(20);
    const characteristics = head.readUInt16LE(22);
    const opt = at(nt + 24, Math.min(optSize, 240));
    if (!opt || opt.length < 96) return null;
    const magic = opt.readUInt16LE(0);
    const ddOff = magic === 0x20b ? 112 : magic === 0x10b ? 96 : -1;
    if (ddOff < 0 || opt.length < ddOff + 24) return null;
    const dir = (i: number) => ({ rva: opt.readUInt32LE(ddOff + i * 8), size: opt.readUInt32LE(ddOff + i * 8 + 4) });
    const secBuf = at(nt + 24 + optSize, Math.min(nsec, 96) * 40);
    const secs: { va: number; vsize: number; raw: number; rawSize: number }[] = [];
    for (let i = 0; secBuf && i * 40 + 40 <= secBuf.length; i++) {
      secs.push({ vsize: secBuf.readUInt32LE(i * 40 + 8), va: secBuf.readUInt32LE(i * 40 + 12), rawSize: secBuf.readUInt32LE(i * 40 + 16), raw: secBuf.readUInt32LE(i * 40 + 20) });
    }
    const off = (rva: number): number => {
      const s = secs.find((x) => rva >= x.va && rva < x.va + Math.max(x.vsize, x.rawSize));
      return s ? rva - s.va + s.raw : -1;
    };
    const cstr = (pos: number): string => {
      const b = at(pos, Math.min(128, size - pos));
      if (!b) return '';
      const z = b.indexOf(0);
      return b.toString('latin1', 0, z < 0 ? b.length : z);
    };

    const info: PeInfo = { size, machine, timestamp, isDll: (characteristics & 0x2000) !== 0, exports: [] };

    const ex = dir(0);
    const exOff = ex.rva ? off(ex.rva) : -1;
    const exDir = exOff >= 0 ? at(exOff, 40) : null;
    if (exDir) {
      const n = Math.min(exDir.readUInt32LE(24), MAX_EXPORTS);
      const namesOff = off(exDir.readUInt32LE(32));
      const ptrs = namesOff >= 0 ? at(namesOff, n * 4) : null;
      for (let i = 0; ptrs && i < n; i++) {
        const p = off(ptrs.readUInt32LE(i * 4));
        if (p >= 0) info.exports.push(cstr(p));
      }
    }

    // Resource tree: type RT_VERSION (16) -> first name -> first language -> VS_VERSION_INFO blob.
    const rs = dir(2);
    const rsOff = rs.rva ? off(rs.rva) : -1;
    if (rsOff >= 0) {
      const entry = (base: number, wantId?: number): number | null => {
        const h = at(base, 16);
        if (!h) return null;
        const count = h.readUInt16LE(12) + h.readUInt16LE(14);
        const es = at(base + 16, Math.min(count, 64) * 8);
        for (let i = 0; es && i * 8 + 8 <= es.length; i++) {
          if (wantId === undefined || es.readUInt32LE(i * 8) === wantId) return es.readUInt32LE(i * 8 + 4);
        }
        return null;
      };
      const l1 = entry(rsOff, 16);
      const l2 = l1 !== null && l1 & 0x80000000 ? entry(rsOff + (l1 & 0x7fffffff)) : null;
      const l3 = l2 !== null && l2 & 0x80000000 ? entry(rsOff + (l2 & 0x7fffffff)) : null;
      const data = l3 !== null && !(l3 & 0x80000000) ? at(rsOff + l3, 16) : null;
      const dOff = data ? off(data.readUInt32LE(0)) : -1;
      const blob = data && dOff >= 0 ? at(dOff, Math.min(data.readUInt32LE(4), 16384)) : null;
      if (blob) {
        const text = blob.toString('utf16le');
        const field = (key: string) => text.match(new RegExp(`${key}\\0+([^\\0]+)`))?.[1];
        info.originalFilename = field('OriginalFilename');
        info.fileVersion = field('FileVersion');
        info.productName = field('ProductName');
      }
    }
    return info;
  } catch { return null; } finally { if (fd !== undefined) try { closeSync(fd); } catch { /* ignore */ } }
}

/** Reads in 1 MB chunks, so a padded multi-megabyte DLL is never held in memory. */
export function sha256File(abs: string): string | null {
  let fd: number | undefined;
  try {
    fd = openSync(abs, 'r');
    const h = createHash('sha256');
    const buf = Buffer.alloc(1 << 20);
    for (let n; (n = readSync(fd, buf, 0, buf.length, null)) > 0;) h.update(buf.subarray(0, n));
    return h.digest('hex');
  } catch { return null; } finally { if (fd !== undefined) try { closeSync(fd); } catch { /* ignore */ } }
}

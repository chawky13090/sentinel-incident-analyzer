import { inflateRawSync } from 'node:zlib';
import { expect } from 'vitest';
import { crc32 } from '../../src/reporting/formats/zip';

/** Lecteur ZIP indépendant (zlib Node) : vérifie signatures, tailles et CRC de chaque entrée. */
export function zipEntries(u: Uint8Array): Map<string, string> {
  const v = new DataView(u.buffer, u.byteOffset, u.byteLength);
  const eocd = u.length - 22;
  expect(v.getUint32(eocd, true)).toBe(0x06054b50);
  const n = v.getUint16(eocd + 10, true);
  let off = v.getUint32(eocd + 16, true);
  const out = new Map<string, string>();
  for (let i = 0; i < n; i++) {
    expect(v.getUint32(off, true)).toBe(0x02014b50);
    const method = v.getUint16(off + 10, true);
    const crc = v.getUint32(off + 16, true);
    const csize = v.getUint32(off + 20, true);
    const usize = v.getUint32(off + 24, true);
    const nameLen = v.getUint16(off + 28, true);
    const local = v.getUint32(off + 42, true);
    const name = new TextDecoder().decode(u.subarray(off + 46, off + 46 + nameLen));
    const lnl = v.getUint16(local + 26, true);
    const raw = u.subarray(local + 30 + lnl, local + 30 + lnl + csize);
    const data = method === 8 ? new Uint8Array(inflateRawSync(raw)) : raw;
    expect(data.length).toBe(usize);
    expect(crc32(data)).toBe(crc);
    out.set(name, new TextDecoder().decode(data));
    off += 46 + nameLen;
  }
  return out;
}

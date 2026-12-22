/**
 * Normalisation des horodatages en ISO 8601 UTC. L'horodatage source est toujours conservé.
 * Un horodatage sans fuseau est interprété selon `assumedOffsetMinutes` et signalé comme déduit.
 */
export interface NormalizedTime {
  readonly iso: string | null;
  readonly raw: string;
  readonly assumedZone: boolean;
}

const ISO_RE =
  /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,9}))?)?\s*(Z|[+-]\d{2}:?\d{2})?$/i;
const FR_RE = /^(\d{1,2})[/.](\d{1,2})[/.](\d{4})(?:[ T,]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/;
const US_RE = /^(\w{3}) (\d{1,2}), (\d{4}),? (\d{1,2}):(\d{2})(?::(\d{2}))?\s*(AM|PM)?$/i;
const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];

function build(
  y: number,
  mo: number,
  d: number,
  h: number,
  mi: number,
  s: number,
  ms: number,
  offsetMin: number
): string | null {
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60) return null;
  const t = Date.UTC(y, mo - 1, d, h, mi, s, ms) - offsetMin * 60_000;
  const date = new Date(t);
  if (Number.isNaN(t) || date.getUTCFullYear() < 1990 || date.getUTCFullYear() > 2100) return null;
  return date.toISOString();
}

export function normalizeTime(rawIn: string, assumedOffsetMinutes = 0, dayFirst = true): NormalizedTime {
  const raw = rawIn.trim();
  if (raw.length > 64 || raw === '') return { iso: null, raw, assumedZone: false };
  if (/^\d{10}(\d{3})?$/.test(raw)) {
    const n = Number(raw);
    const ms = raw.length === 10 ? n * 1000 : n;
    const d = new Date(ms);
    const y = d.getUTCFullYear();
    return { iso: y >= 1990 && y <= 2100 ? d.toISOString() : null, raw, assumedZone: false };
  }
  let m = ISO_RE.exec(raw);
  if (m) {
    const zone = m[8];
    let offset = assumedOffsetMinutes;
    if (zone && zone.toUpperCase() !== 'Z') {
      const sign = zone[0] === '-' ? -1 : 1;
      const digits = zone.slice(1).replace(':', '');
      offset = sign * (Number(digits.slice(0, 2)) * 60 + Number(digits.slice(2, 4)));
    } else if (zone) offset = 0;
    const ms = m[7] ? Number(m[7].slice(0, 3).padEnd(3, '0')) : 0;
    const iso = build(+m[1]!, +m[2]!, +m[3]!, +m[4]!, +m[5]!, +(m[6] ?? 0), ms, offset);
    return { iso, raw, assumedZone: !zone && iso !== null };
  }
  m = FR_RE.exec(raw);
  if (m) {
    const a = +m[1]!;
    const b = +m[2]!;
    const [d, mo] = dayFirst ? [a, b] : [b, a];
    const iso = build(+m[3]!, mo, d, +(m[4] ?? 0), +(m[5] ?? 0), +(m[6] ?? 0), 0, assumedOffsetMinutes);
    return { iso, raw, assumedZone: iso !== null };
  }
  m = US_RE.exec(raw);
  if (m) {
    const mo = MONTHS.indexOf(m[1]!.toLowerCase()) + 1;
    let h = +m[4]!;
    const ampm = m[7]?.toUpperCase();
    if (ampm === 'PM' && h < 12) h += 12;
    if (ampm === 'AM' && h === 12) h = 0;
    const iso = mo > 0 ? build(+m[3]!, mo, +m[2]!, h, +m[5]!, +(m[6] ?? 0), 0, assumedOffsetMinutes) : null;
    return { iso, raw, assumedZone: iso !== null };
  }
  return { iso: null, raw, assumedZone: false };
}

/** Validateurs de valeurs techniques (sans expression régulière à retour arrière exponentiel). */
export const isHex = (s: string, len: number): boolean => s.length === len && /^[0-9a-fA-F]+$/.test(s);

export function hashType(s: string): 'md5' | 'sha1' | 'sha256' | null {
  const v = s.trim();
  if (isHex(v, 32)) return 'md5';
  if (isHex(v, 40)) return 'sha1';
  if (isHex(v, 64)) return 'sha256';
  return null;
}

export function isIPv4(s: string): boolean {
  const parts = s.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255 && !(p.length > 1 && p[0] === '0'));
}

export function isIPv6(s: string): boolean {
  if (s.length < 2 || s.length > 45 || !s.includes(':')) return false;
  let v = s;
  const pct = v.indexOf('%');
  if (pct >= 0) v = v.slice(0, pct);
  const dbl = v.split('::');
  if (dbl.length > 2) return false;
  const groups = (part: string): string[] | null => {
    if (part === '') return [];
    const g = part.split(':');
    const last = g[g.length - 1]!;
    if (last.includes('.')) {
      if (!isIPv4(last)) return null;
      g.splice(g.length - 1, 1, '0', '0');
    }
    return g.every((x) => /^[0-9a-fA-F]{1,4}$/.test(x)) ? g : null;
  };
  const left = groups(dbl[0]!);
  const right = dbl.length === 2 ? groups(dbl[1]!) : [];
  if (!left || !right) return false;
  const total = left.length + right.length;
  return dbl.length === 2 ? total < 8 : total === 8;
}

export const isPid = (s: string): boolean => /^\d{1,10}$/.test(s.trim());

/** Domaine syntaxiquement valide (RFC 1035 simplifiée), TLD alphabétique. */
export function isDomain(s: string): boolean {
  if (s.length > 253 || !s.includes('.')) return false;
  const labels = s.split('.');
  const tld = labels[labels.length - 1]!;
  if (!/^[a-zA-Z]{2,24}$/.test(tld)) return false;
  return labels.every(
    (l) =>
      l.length >= 1 && l.length <= 63 && /^[a-zA-Z0-9-]+$/.test(l) && !l.startsWith('-') && !l.endsWith('-')
  );
}

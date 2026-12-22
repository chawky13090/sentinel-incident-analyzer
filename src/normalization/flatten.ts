import type { Limits } from '../security/limits';

/** Aplatit un objet imbriqué en chemins "a.b[0].c" -> valeur texte. Itératif, borné. */
export function flatten(obj: unknown, limits: Limits): { path: string; value: string }[] {
  const out: { path: string; value: string }[] = [];
  const stack: { path: string; v: unknown; depth: number }[] = [{ path: '', v: obj, depth: 0 }];
  while (stack.length > 0 && out.length < limits.maxFlattenedFields) {
    const { path, v, depth } = stack.pop()!;
    if (v === null || v === undefined) continue;
    if (typeof v !== 'object') {
      if (path) out.push({ path, value: String(v) });
      continue;
    }
    if (depth >= limits.maxJsonDepth) continue;
    if (Array.isArray(v)) {
      for (let i = v.length - 1; i >= 0; i--)
        stack.push({ path: `${path}[${i}]`, v: v[i], depth: depth + 1 });
    } else {
      const keys = Object.keys(v);
      for (let i = keys.length - 1; i >= 0; i--) {
        const k = keys[i]!;
        stack.push({
          path: path ? `${path}.${k}` : k,
          v: (v as Record<string, unknown>)[k],
          depth: depth + 1
        });
      }
    }
  }
  return out;
}

/** Normalise un nom de champ pour la comparaison (minuscules, sans séparateurs ni indices). */
export function normKey(path: string): string {
  return path
    .replace(/\[\d+\]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9.]/g, '');
}

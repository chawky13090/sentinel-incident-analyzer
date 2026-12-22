import { LimitError, type Limits } from '../security/limits';
import { dict, isForbiddenKey } from '../security/safe-object';

/**
 * Vérifie la profondeur d'imbrication avant JSON.parse (balayage linéaire hors chaînes),
 * afin d'éviter un dépassement de pile ou un coût excessif.
 */
export function checkJsonDepth(text: string, maxDepth: number): void {
  let depth = 0;
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inString) {
      if (c === 92) i++;
      else if (c === 34) inString = false;
    } else if (c === 34) inString = true;
    else if (c === 123 || c === 91) {
      if (++depth > maxDepth) throw new LimitError(`Profondeur JSON supérieure à ${maxDepth}.`);
    } else if (c === 125 || c === 93) depth--;
  }
}

/** Recopie une valeur JSON dans des objets sans prototype, en écartant les clés dangereuses. */
export function sanitizeJson(value: unknown, limits: Limits, stats = { dropped: 0, truncated: 0 }): unknown {
  if (typeof value === 'string') {
    if (value.length > limits.maxFieldChars) {
      stats.truncated++;
      return value.slice(0, limits.maxFieldChars);
    }
    return value;
  }
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((v) => sanitizeJson(v, limits, stats));
  const out = dict();
  for (const k of Object.keys(value)) {
    if (isForbiddenKey(k)) {
      stats.dropped++;
      continue;
    }
    out[k] = sanitizeJson((value as Record<string, unknown>)[k], limits, stats);
  }
  return out;
}

export interface JsonParseResult {
  readonly records: readonly Record<string, unknown>[];
  readonly issues: readonly string[];
  readonly shape: 'array' | 'data-envelope' | 'object' | 'ndjson';
}

function asRecord(v: unknown): Record<string, unknown> {
  if (v !== null && typeof v === 'object' && !Array.isArray(v)) return v as Record<string, unknown>;
  const o = dict();
  o['value'] = v;
  return o;
}

/** Analyse un document JSON (tableau, enveloppe {data:[...]}, objet unique) ou NDJSON. */
export function parseJsonDocument(text: string, limits: Limits): JsonParseResult {
  const issues: string[] = [];
  const stats = { dropped: 0, truncated: 0 };
  const trimmed = text.trim();
  let shape: JsonParseResult['shape'];
  let items: unknown[];
  try {
    checkJsonDepth(trimmed, limits.maxJsonDepth);
    const parsed = sanitizeJson(JSON.parse(trimmed) as unknown, limits, stats);
    if (Array.isArray(parsed)) {
      shape = 'array';
      items = parsed;
    } else if (
      parsed !== null &&
      typeof parsed === 'object' &&
      Array.isArray((parsed as Record<string, unknown>)['data'])
    ) {
      shape = 'data-envelope';
      items = (parsed as Record<string, unknown>)['data'] as unknown[];
    } else {
      shape = 'object';
      items = [parsed];
    }
  } catch (e) {
    if (e instanceof LimitError) throw e;
    const lines = trimmed.split(/\r?\n/).filter((l) => l.trim() !== '');
    if (lines.length < 2) throw new Error(`JSON invalide : ${(e as Error).message}`, { cause: e });
    shape = 'ndjson';
    items = [];
    lines.forEach((l, i) => {
      try {
        checkJsonDepth(l, limits.maxJsonDepth);
        items.push(sanitizeJson(JSON.parse(l) as unknown, limits, stats));
      } catch (err) {
        if (err instanceof LimitError) throw err;
        issues.push(`Ligne ${i + 1} : JSON invalide, ignorée.`);
      }
    });
    if (items.length === 0) throw new Error('Aucune ligne NDJSON valide.', { cause: e });
  }
  if (items.length > limits.maxRecords) throw new LimitError(`Plus de ${limits.maxRecords} enregistrements.`);
  if (stats.dropped)
    issues.push(`${stats.dropped} clé(s) dangereuse(s) (__proto__, constructor, prototype) ignorée(s).`);
  if (stats.truncated)
    issues.push(`${stats.truncated} valeur(s) tronquée(s) à ${limits.maxFieldChars} caractères.`);
  return { records: items.map(asRecord), issues, shape };
}

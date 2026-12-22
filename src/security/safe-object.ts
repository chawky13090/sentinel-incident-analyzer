/** Clés interdites pour prévenir la pollution de prototype. */
const FORBIDDEN_KEYS = new Set(['__proto__', 'prototype', 'constructor']);

export function isForbiddenKey(key: string): boolean {
  return FORBIDDEN_KEYS.has(key);
}

/** Crée un dictionnaire sans prototype. */
export function dict<T = unknown>(): Record<string, T> {
  return Object.create(null) as Record<string, T>;
}

/**
 * Supprime les caractères de contrôle (hors \t \n \r) et les caractères de contrôle bidirectionnel
 * (liste « Trojan Source », CVE-2021-42574 : U+061C, U+200E-200F, U+202A-202E, U+2066-2069).
 */
export function stripControlChars(s: string): string {
  return s.replace(
    // eslint-disable-next-line no-control-regex
    /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g,
    '\uFFFD'
  );
}

/** Tronque une chaîne en signalant la troncature. */
export function truncate(s: string, max: number): { value: string; truncated: boolean } {
  if (s.length <= max) return { value: s, truncated: false };
  return { value: s.slice(0, max), truncated: true };
}

export function hasOwn(o: object, k: string): boolean {
  return Object.prototype.hasOwnProperty.call(o, k);
}

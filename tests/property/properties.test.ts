/**
 * Tests par propriétés (fast-check) : invariants vérifiés sur des milliers d'entrées
 * générées aléatoirement, dont des entrées adverses (caractères de contrôle, bidi, clés
 * dangereuses, imbrications profondes). Graine fixée pour la reproductibilité.
 */
import { describe, it, expect, vi } from 'vitest';
import fc from 'fast-check';
import { createHash } from 'node:crypto';
import { parseCsv } from '../../src/parsers/csv';
import { parseJsonDocument, checkJsonDepth } from '../../src/parsers/json';
import { DEFAULT_LIMITS, LimitError } from '../../src/security/limits';
import { csvSafe, toCsv } from '../../src/reporting/formats/text';
import { xmlEscape } from '../../src/reporting/formats/xml';
import { sha256Sync } from '../../src/infrastructure/sha256';
import { zip, crc32 } from '../../src/reporting/formats/zip';
import { stripControlChars } from '../../src/security/safe-object';
import { normalizeTime } from '../../src/normalization/time';
import { extractUrls, extractIps, defang } from '../../src/indicators/extract';
import { isIPv4 } from '../../src/validators/values';
import { zipEntries } from '../helpers/zip';
import { crc32 as zlibCrc } from 'node:zlib';

vi.setConfig({ testTimeout: 60_000 });

const RUNS = { numRuns: 400, seed: 20261222 };
const cell = fc.string({ unit: 'binary', maxLength: 40 });
const DANGEROUS_START = /^[=+\-@\t\r|%]/;

/** Sérialiseur CSV RFC 4180 de référence (indépendant du code testé). */
const quote = (v: string): string => (/[",\r\n;]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);

describe('propriétés — CSV', () => {
  it('aller-retour : toute grille sérialisée en RFC 4180 est relue à l’identique', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 6 }).chain((w) =>
          fc.tuple(
            fc.uniqueArray(fc.stringMatching(/^[a-z][a-z0-9]{0,8}$/), { minLength: w, maxLength: w }),
            fc.array(
              fc.array(
                cell.map((s) => s.replace(/\r/g, '')),
                { minLength: w, maxLength: w }
              ),
              { maxLength: 15 }
            )
          )
        ),
        ([header, rows]) => {
          const text = [header, ...rows].map((r) => r.map(quote).join(';')).join('\r\n');
          const res = parseCsv(text, DEFAULT_LIMITS, ';');
          expect(res.header).toEqual(header);
          // une ligne entièrement vide de 1 colonne est une ligne vide : ignorée par le parseur
          const expected = rows.filter((r) => !(r.length === 1 && r[0] === ''));
          expect(res.rows).toEqual(expected);
        }
      ),
      RUNS
    );
  });

  it('ne lève jamais d’exception non contrôlée sur une entrée arbitraire', () => {
    fc.assert(
      fc.property(fc.string({ unit: 'binary', maxLength: 300 }), (t) => {
        try {
          parseCsv(t, DEFAULT_LIMITS);
        } catch (e) {
          expect(e).toBeInstanceOf(LimitError);
        }
      }),
      RUNS
    );
  });

  it('neutralisation : aucune cellule exportée ne commence par un caractère de formule', () => {
    fc.assert(
      fc.property(cell, (v) => {
        const out = csvSafe(v);
        expect(DANGEROUS_START.test(out)).toBe(false);
        expect(out.endsWith(v)).toBe(true); // la valeur d'origine est conservée après le préfixe
      }),
      RUNS
    );
  });

  it('export CSV relu : chaque cellule relue est sûre et correspond à la valeur neutralisée', () => {
    fc.assert(
      fc.property(
        fc.array(fc.array(cell, { minLength: 3, maxLength: 3 }), { minLength: 1, maxLength: 10 }),
        (rows) => {
          const text = toCsv(['a', 'b', 'c'], rows).replace(/^\uFEFF/, '');
          const back = parseCsv(text, DEFAULT_LIMITS, ';');
          const norm = (s: string): string => s.replace(/\r\n?/g, '\n');
          back.rows.forEach((r, i) =>
            r.forEach((c, j) => {
              expect(DANGEROUS_START.test(c)).toBe(false);
              expect(norm(c)).toBe(norm(csvSafe(rows[i]![j]!)));
            })
          );
        }
      ),
      { ...RUNS, numRuns: 200 }
    );
  });
});

describe('propriétés — JSON', () => {
  it('aucune pollution de prototype, quelle que soit la structure', () => {
    const key = fc.oneof(
      fc.constantFrom('__proto__', 'constructor', 'prototype', 'polluted'),
      fc.string({ maxLength: 6 })
    );
    const tree = fc.letrec((tie) => ({
      node: fc.oneof(
        { depthSize: 'small' },
        fc.string({ maxLength: 8 }),
        fc.integer(),
        fc.boolean(),
        fc.constant(null),
        fc.array(tie('node'), { maxLength: 3 }),
        fc.dictionary(key, tie('node'), { maxKeys: 4 })
      )
    })).node;
    fc.assert(
      fc.property(fc.array(tree, { maxLength: 4 }), (arr) => {
        const text = JSON.stringify(arr).replace(/"polluted"/g, '"__proto__"');
        const res = parseJsonDocument(text, DEFAULT_LIMITS);
        const walk = (v: unknown): void => {
          if (v && typeof v === 'object') {
            if (!Array.isArray(v)) expect(Object.prototype.hasOwnProperty.call(v, '__proto__')).toBe(false);
            Object.values(v).forEach(walk);
          }
        };
        res.records.forEach(walk);
        expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
        expect(Object.prototype).not.toHaveProperty('polluted');
      }),
      RUNS
    );
  });

  it('le pré-contrôle de profondeur est exact (accepte ≤ max, refuse > max)', () => {
    fc.assert(
      fc.property(fc.integer({ min: 1, max: 120 }), fc.boolean(), (d, obj) => {
        const open = obj ? '{"a":' : '[';
        const close = obj ? '}' : ']';
        const text = open.repeat(d) + '1' + close.repeat(d);
        if (d <= DEFAULT_LIMITS.maxJsonDepth)
          expect(() => checkJsonDepth(text, DEFAULT_LIMITS.maxJsonDepth)).not.toThrow();
        else expect(() => checkJsonDepth(text, DEFAULT_LIMITS.maxJsonDepth)).toThrow();
      }),
      RUNS
    );
  });

  it('les crochets dans les chaînes ne faussent pas le calcul de profondeur', () => {
    fc.assert(
      fc.property(
        fc.string({ unit: fc.constantFrom('[', ']', '{', '}', '"', '\\', 'a'), maxLength: 200 }),
        (s) => {
          expect(() => checkJsonDepth(JSON.stringify([s]), 4)).not.toThrow();
        }
      ),
      RUNS
    );
  });
});

describe('propriétés — encodage et intégrité', () => {
  it('SHA-256 JS identique à l’implémentation de référence (node:crypto)', () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 600 }), (b) => {
        expect(sha256Sync(b)).toBe(createHash('sha256').update(b).digest('hex'));
      }),
      RUNS
    );
  });

  it('CRC-32 identique à zlib', () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 600 }), (b) => {
        expect(crc32(b) >>> 0).toBe(zlibCrc(b) >>> 0);
      }),
      RUNS
    );
  });

  it('ZIP : toute archive relue restitue exactement les entrées (CRC contrôlé)', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.uniqueArray(
          fc.tuple(fc.stringMatching(/^[a-z]{1,8}\.(xml|txt)$/), fc.string({ maxLength: 500 })),
          {
            selector: (e) => e[0],
            minLength: 1,
            maxLength: 5
          }
        ),
        async (entries) => {
          const u = await zip(entries.map(([name, s]) => ({ name, data: new TextEncoder().encode(s) })));
          const back = zipEntries(u);
          for (const [name, s] of entries) expect(back.get(name)).toBe(s);
        }
      ),
      { ...RUNS, numRuns: 100 }
    );
  });

  it('XML : l’échappement ne laisse passer aucun métacaractère ni caractère interdit en XML 1.0', () => {
    fc.assert(
      fc.property(fc.string({ unit: 'binary', maxLength: 80 }), (s) => {
        const out = xmlEscape(s);
        expect(out).not.toMatch(/[<>"]/);
        expect(out).not.toMatch(/&(?!(amp|lt|gt|quot|apos|#\d+|#x[0-9a-f]+);)/i);
        // eslint-disable-next-line no-control-regex
        expect(out).not.toMatch(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/);
      }),
      RUNS
    );
  });

  it('caractères de contrôle (hors \\t \\n \\r) et bidi « Trojan Source » supprimés', () => {
    fc.assert(
      fc.property(
        fc.string({
          unit: fc.oneof(fc.constantFrom('\u061C', '\u200E', '\u200F', '\u202E', '\u2067'), fc.char16bits()),
          maxLength: 60
        }),
        (s) => {
          expect(stripControlChars(s)).not.toMatch(
            // eslint-disable-next-line no-control-regex
            /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/
          );
        }
      ),
      RUNS
    );
  });
});

describe('propriétés — horodatages et IOC', () => {
  it('normalizeTime : ISO avec fuseau → instant identique à Date.parse', () => {
    fc.assert(
      fc.property(
        fc.date({ min: new Date('1991-01-01Z'), max: new Date('2099-01-01Z'), noInvalidDate: true }),
        (d) => {
          const r = normalizeTime(d.toISOString());
          expect(r.iso).toBe(d.toISOString());
          expect(r.assumedZone).toBe(false);
        }
      ),
      RUNS
    );
  });

  it('normalizeTime ne lève jamais d’exception et ne produit qu’un ISO valide ou null', () => {
    fc.assert(
      fc.property(fc.string({ unit: 'binary', maxLength: 70 }), (s) => {
        const r = normalizeTime(s);
        if (r.iso !== null) expect(Number.isNaN(Date.parse(r.iso))).toBe(false);
      }),
      RUNS
    );
  });

  it('toute IPv4 insérée dans du texte est extraite et valide', () => {
    fc.assert(
      fc.property(fc.ipV4(), fc.string({ maxLength: 20 }), (ip, noise) => {
        const clean = noise.replace(/[0-9.]/g, 'x');
        const got = extractIps(`${clean} ${ip} ${clean}`);
        expect(got).toContain(ip);
        got.forEach((g) => expect(isIPv4(g)).toBe(true));
      }),
      RUNS
    );
  });

  it('URL extraites puis neutralisées : plus aucun schéma http(s) actif ni point', () => {
    fc.assert(
      fc.property(fc.webUrl({ validSchemes: ['http', 'https'] }), (u) => {
        for (const x of extractUrls(`voir ${u} fin`)) {
          const d = defang(x);
          expect(d).not.toMatch(/^https?:/i);
          expect(d).not.toMatch(/[^\]]\.(?!\])/);
        }
      }),
      RUNS
    );
  });
});

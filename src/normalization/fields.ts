import type { Fact, Provenance } from '../domain/types';
import { CANONICAL_FIELDS, FIELD_ALIASES, type CanonicalField, type ManualMapping } from './field-map';
import { normKey } from './flatten';

export interface FlatField {
  readonly path: string;
  readonly value: string;
}

/** Index des champs scalaires (hors tableaux) d'un enregistrement pour la résolution des alias. */
export class FieldIndex {
  private readonly byFull = new Map<string, FlatField>();
  private readonly byLeaf = new Map<string, FlatField>();
  private readonly manual = new Map<CanonicalField, FlatField>();

  constructor(
    readonly fields: readonly FlatField[],
    private readonly prov: Omit<Provenance, 'fieldPath'>,
    mapping: ManualMapping
  ) {
    for (const f of fields) {
      if (f.value.trim() === '') continue;
      const full = normKey(f.path);
      const mapped = mapping[full];
      if (mapped && !this.manual.has(mapped)) this.manual.set(mapped, f);
      if (f.path.includes('[')) continue;
      if (!this.byFull.has(full)) this.byFull.set(full, f);
      const leaf = full.slice(full.lastIndexOf('.') + 1);
      if (!this.byLeaf.has(leaf)) this.byLeaf.set(leaf, f);
    }
  }

  /** Recherche un champ canonique ; une association manuelle prime sur les alias heuristiques. */
  find(field: CanonicalField): FlatField | undefined {
    const m = this.manual.get(field);
    if (m) return m;
    for (const alias of FIELD_ALIASES[field]) {
      const hit = alias.includes('.') ? this.byFull.get(alias) : this.byLeaf.get(alias);
      if (hit) return hit;
    }
    return undefined;
  }

  fact(field: CanonicalField, certainty: Fact['certainty'] = 'observed'): Fact | undefined {
    const f = this.find(field);
    if (!f) return undefined;
    const viaManual = this.manual.get(field) === f;
    return {
      value: f.value.trim(),
      certainty: viaManual ? 'manual' : certainty,
      sources: [this.source(f.path)],
      ...(viaManual ? { note: 'Champ associé manuellement par l’analyste.' } : {})
    };
  }

  source(fieldPath: string): Provenance {
    // Littéral de forme fixe (plus rapide qu'une décomposition « ... » sur de gros volumes).
    const p = this.prov;
    return { fileId: p.fileId, fileName: p.fileName, recordIndex: p.recordIndex, fieldPath };
  }

  /** Liste les champs canoniques reconnus (pour l'écran d'association). */
  recognized(): { field: CanonicalField; path: string }[] {
    const out: { field: CanonicalField; path: string }[] = [];
    for (const c of CANONICAL_FIELDS) {
      const f = this.find(c);
      if (f) out.push({ field: c, path: f.path });
    }
    return out;
  }
}

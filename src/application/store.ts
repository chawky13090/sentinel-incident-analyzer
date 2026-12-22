import type { RawRecord, SourceFile, Triage } from '../domain/types';
import type { CanonicalField } from '../normalization/field-map';
import { importFile, type InputFile } from '../parsers/importer';
import { clampLimits, DEFAULT_LIMITS, type Limits } from '../security/limits';
import { dict } from '../security/safe-object';
import type { CaseFile } from '../session/case-file';
import { addComment, applyTriage, emptyTriage, type TriagePatch } from '../session/triage';
import { analyze, type Analysis } from './analyze';
import { demoFiles } from './demo-data';

/** Thème d'affichage : « cyber » (par défaut), clair, sombre ou selon le système. */
export type Theme = 'cyber' | 'auto' | 'light' | 'dark';

export interface Settings {
  readonly analyst: string;
  readonly assumedOffsetMinutes: number;
  readonly dayFirst: boolean;
  readonly limits: Limits;
  readonly theme: Theme;
}

export interface State {
  readonly sessionId: string;
  readonly mode: 'empty' | 'investigation' | 'demo';
  readonly files: readonly SourceFile[];
  readonly records: readonly RawRecord[];
  readonly triage: ReadonlyMap<string, Triage>;
  readonly mapping: Readonly<Record<string, CanonicalField>>;
  readonly indicatorLinks: Readonly<Record<string, string>>;
  readonly validatedMitre: ReadonlySet<string>;
  readonly settings: Settings;
  readonly analysis: Analysis | null;
  readonly busy: { label: string; done: number; total: number } | null;
}

const newId = (): string => {
  const b = crypto.getRandomValues(new Uint8Array(8));
  return `S-${Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')}`;
};

const isFile = (f: InputFile | File): f is File => typeof (f as File).arrayBuffer === 'function';

const initial = (settings?: Settings): State => ({
  sessionId: newId(),
  mode: 'empty',
  files: [],
  records: [],
  triage: new Map(),
  mapping: dict<CanonicalField>(),
  indicatorLinks: dict<string>(),
  validatedMitre: new Set(),
  settings: settings ?? {
    analyst: '',
    assumedOffsetMinutes: 0,
    dayFirst: true,
    limits: DEFAULT_LIMITS,
    theme: 'cyber'
  },
  analysis: null,
  busy: null
});

/**
 * Magasin d'état en mémoire uniquement (aucun stockage persistant).
 * Toute mutation reconstruit l'analyse de façon déterministe.
 */
export class Store {
  private state: State = initial();
  private readonly listeners = new Set<(s: State) => void>();
  private abort: AbortController | null = null;

  get(): State {
    return this.state;
  }

  subscribe(fn: (s: State) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  private set(patch: Partial<State>, reanalyze = false): void {
    let next = { ...this.state, ...patch };
    if (reanalyze) {
      next = {
        ...next,
        analysis:
          next.files.length === 0
            ? null
            : analyze(next.files, next.records, next.triage, next.validatedMitre, {
                limits: next.settings.limits,
                mapping: next.mapping,
                assumedOffsetMinutes: next.settings.assumedOffsetMinutes,
                dayFirst: next.settings.dayFirst,
                indicatorLinks: next.indicatorLinks
              })
      };
    }
    this.state = next;
    this.listeners.forEach((l) => l(next));
  }

  cancel(): void {
    this.abort?.abort();
  }

  /** Importe des fichiers par lots, avec progression et annulation. Un échec n'interrompt pas les autres. */
  async importFiles(
    inputs: readonly (InputFile | File)[],
    mode: 'investigation' | 'demo' = 'investigation'
  ): Promise<void> {
    if (this.state.mode !== 'empty' && this.state.mode !== mode)
      throw new Error(
        'Mode différent : réinitialisez la session avant de mélanger données réelles et démonstration.'
      );
    const limits = this.state.settings.limits;
    const room = limits.maxFiles - this.state.files.length;
    const list = inputs.slice(0, Math.max(0, room));
    this.abort = new AbortController();
    const signal = this.abort.signal;
    const files: SourceFile[] = [...this.state.files];
    const records: RawRecord[] = [...this.state.records];
    for (let i = 0; i < list.length; i++) {
      if (signal.aborted) break;
      const f = list[i]!;
      this.set({ busy: { label: `Import de ${f.name}`, done: i, total: list.length } });
      await new Promise((r) => setTimeout(r, 0));
      const id = `F${String(files.length + 1).padStart(3, '0')}`;
      let input: InputFile;
      const tooBig = isFile(f) && f.size > limits.maxFileBytes;
      if (!isFile(f)) input = f;
      else if (f.size > limits.maxFileBytes) input = { name: f.name, bytes: new Uint8Array(0) };
      else input = { name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) };
      const res = await importFile(input, id, limits, () => new Date().toISOString());
      const file =
        tooBig && isFile(f)
          ? {
              ...res.file,
              size: f.size,
              issues: [
                {
                  level: 'error' as const,
                  message: `Fichier trop volumineux (limite ${limits.maxFileBytes} octets).`
                }
              ]
            }
          : res.file;
      files.push(file);
      if (records.length + res.records.length > limits.maxRecords) {
        files[files.length - 1] = {
          ...file,
          issues: [
            ...file.issues,
            { level: 'error', message: 'Limite globale d’enregistrements atteinte : contenu ignoré.' }
          ]
        };
      } else records.push(...res.records);
    }
    if (inputs.length > list.length) {
      files.push({
        id: 'LIMIT',
        name: '(limite de fichiers)',
        size: 0,
        importedAt: new Date().toISOString(),
        sha256: '',
        kind: 'text',
        encoding: '',
        parserVersion: '',
        recordCount: 0,
        columns: [],
        issues: [
          {
            level: 'error',
            message: `${inputs.length - list.length} fichier(s) ignoré(s) : limite de ${limits.maxFiles} fichiers.`
          }
        ]
      });
    }
    this.abort = null;
    this.set({ files, records, mode, busy: null }, true);
  }

  async loadDemo(): Promise<void> {
    this.reset();
    await this.importFiles(demoFiles(), 'demo');
  }

  reset(): void {
    this.abort?.abort();
    this.set(initial(this.state.settings));
  }

  updateTriage(uid: string, patch: TriagePatch): void {
    const cur = this.state.triage.get(uid) ?? emptyTriage();
    const next = new Map(this.state.triage);
    next.set(uid, applyTriage(cur, patch, this.state.settings.analyst, new Date().toISOString()));
    this.set({ triage: next }, true);
  }

  comment(uid: string, text: string): void {
    const cur = this.state.triage.get(uid) ?? emptyTriage();
    const next = new Map(this.state.triage);
    next.set(uid, addComment(cur, text, this.state.settings.analyst, new Date().toISOString()));
    this.set({ triage: next }, true);
  }

  setMapping(sourceKey: string, field: CanonicalField | ''): void {
    const m = dict<CanonicalField>();
    Object.assign(m, this.state.mapping);
    if (field) m[sourceKey] = field;
    else delete m[sourceKey];
    this.set({ mapping: m }, true);
  }

  linkIndicators(fileId: string, threatId: string): void {
    const m = dict<string>();
    Object.assign(m, this.state.indicatorLinks);
    if (threatId.trim()) m[fileId] = threatId.trim();
    else delete m[fileId];
    this.set({ indicatorLinks: m }, true);
  }

  toggleMitre(key: string): void {
    const s = new Set(this.state.validatedMitre);
    if (s.has(key)) s.delete(key);
    else s.add(key);
    this.set({ validatedMitre: s }, true);
  }

  updateSettings(p: Partial<Settings>): void {
    const settings = {
      ...this.state.settings,
      ...p,
      limits: clampLimits({ ...this.state.settings.limits, ...(p.limits ?? {}) })
    };
    const recompute = p.assumedOffsetMinutes !== undefined || p.dayFirst !== undefined;
    this.set({ settings }, recompute && this.state.files.length > 0);
  }

  toCase(): Omit<CaseFile, 'schema' | 'appVersion' | 'engineVersion'> {
    const s = this.state;
    const triage = dict<Triage>();
    for (const [k, v] of s.triage) triage[k] = v;
    return {
      sessionId: s.sessionId,
      exportedAt: new Date().toISOString(),
      files: s.files,
      records: s.records,
      triage,
      mapping: s.mapping,
      indicatorLinks: s.indicatorLinks,
      validatedMitre: [...s.validatedMitre]
    };
  }

  loadCase(c: CaseFile): void {
    this.reset();
    this.set(
      {
        sessionId: c.sessionId || newId(),
        mode: 'investigation',
        files: c.files,
        records: c.records,
        triage: new Map(Object.entries(c.triage)),
        mapping: c.mapping,
        indicatorLinks: c.indicatorLinks,
        validatedMitre: new Set(c.validatedMitre)
      },
      true
    );
  }
}

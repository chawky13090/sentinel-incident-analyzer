import type { RawRecord, SourceFile, Triage } from '../domain/types';
import { APP_VERSION, CASE_SCHEMA, ENGINE_VERSION } from '../domain/version';
import type { CanonicalField } from '../normalization/field-map';
import { CANONICAL_FIELDS } from '../normalization/field-map';
import { parseJsonDocument } from '../parsers/json';
import { HARD_LIMITS } from '../security/limits';
import { dict, isForbiddenKey } from '../security/safe-object';
import { emptyTriage } from './triage';
import { TRIAGE_STATUSES } from '../domain/types';

/** Dossier d'investigation exportable (données brutes + annotations, jamais mélangées). */
export interface CaseFile {
  readonly schema: typeof CASE_SCHEMA;
  readonly appVersion: string;
  readonly engineVersion: string;
  readonly sessionId: string;
  readonly exportedAt: string;
  readonly files: readonly SourceFile[];
  readonly records: readonly RawRecord[];
  readonly triage: Readonly<Record<string, Triage>>;
  readonly mapping: Readonly<Record<string, CanonicalField>>;
  readonly indicatorLinks: Readonly<Record<string, string>>;
  readonly validatedMitre: readonly string[];
}

export function makeCaseFile(p: Omit<CaseFile, 'schema' | 'appVersion' | 'engineVersion'>): CaseFile {
  return { schema: CASE_SCHEMA, appVersion: APP_VERSION, engineVersion: ENGINE_VERSION, ...p };
}

const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown, max = 100_000): string => (typeof v === 'string' ? v.slice(0, max) : '');

function strDict(v: unknown, allowed?: readonly string[]): Record<string, string> {
  const out = dict<string>();
  if (!isObj(v)) return out;
  for (const [k, val] of Object.entries(v)) {
    if (isForbiddenKey(k) || typeof val !== 'string') continue;
    if (allowed && !allowed.includes(val)) continue;
    out[k] = val.slice(0, 1000);
  }
  return out;
}

function parseTriage(v: unknown): Triage {
  const base = emptyTriage();
  if (!isObj(v)) return base;
  const status = TRIAGE_STATUSES.includes(v['status'] as Triage['status'])
    ? (v['status'] as Triage['status'])
    : 'new';
  const ai = isObj(v['aiContext']) ? v['aiContext'] : {};
  const hist = Array.isArray(v['history']) ? v['history'] : [];
  return {
    status,
    notes: str(v['notes']),
    businessImpact: str(v['businessImpact']),
    conclusion: str(v['conclusion']),
    actionsTaken: str(v['actionsTaken']),
    recommendations: str(v['recommendations']),
    jiraRef: str(v['jiraRef'], 200),
    processedAt: str(v['processedAt'], 40),
    aiContext: {
      application: str(ai['application']),
      userResponse: str(ai['userResponse']),
      teamActions: str(ai['teamActions']),
      businessImpact: str(ai['businessImpact'])
    },
    history: hist
      .filter(isObj)
      .slice(0, 10_000)
      .map((h) => ({
        at: str(h['at'], 40),
        author: str(h['author'], 200),
        kind: h['kind'] === 'status' || h['kind'] === 'field' ? h['kind'] : 'comment',
        text: str(h['text'], 10_000)
      }))
  };
}

function parseSourceFile(v: unknown): SourceFile | null {
  if (!isObj(v) || typeof v['id'] !== 'string' || typeof v['name'] !== 'string') return null;
  const kinds = [
    'threats-json',
    'indicators-json',
    'generic-json',
    'threats-csv',
    'kill-report-csv',
    'quarantine-report-csv',
    'generic-csv',
    'text'
  ];
  return {
    id: str(v['id'], 100),
    name: str(v['name'], 255),
    size: typeof v['size'] === 'number' ? v['size'] : 0,
    importedAt: str(v['importedAt'], 40),
    sha256: /^[0-9a-f]{64}$/.test(str(v['sha256'])) ? str(v['sha256']) : '',
    kind: (kinds.includes(str(v['kind'])) ? str(v['kind']) : 'text') as SourceFile['kind'],
    encoding: str(v['encoding'], 40),
    ...(typeof v['delimiter'] === 'string' ? { delimiter: v['delimiter'].slice(0, 1) } : {}),
    parserVersion: str(v['parserVersion'], 40),
    recordCount: typeof v['recordCount'] === 'number' ? v['recordCount'] : 0,
    columns: Array.isArray(v['columns'])
      ? v['columns'].filter((c): c is string => typeof c === 'string').slice(0, 2048)
      : [],
    issues: Array.isArray(v['issues'])
      ? v['issues'].filter(isObj).map((i) => ({
          level: i['level'] === 'error' || i['level'] === 'warning' ? i['level'] : 'info',
          message: str(i['message'], 2000)
        }))
      : []
  };
}

/** Valide un dossier réimporté (fichier non fiable) et reconstruit des structures saines. */
export function parseCaseFile(text: string): CaseFile {
  const res = parseJsonDocument(text, { ...HARD_LIMITS, maxRecords: 1 });
  const v = res.records[0];
  if (!isObj(v) || v['schema'] !== CASE_SCHEMA)
    throw new Error(`Schéma de dossier non reconnu (attendu ${CASE_SCHEMA}).`);
  const files = (Array.isArray(v['files']) ? v['files'] : [])
    .map(parseSourceFile)
    .filter((f): f is SourceFile => f !== null);
  const fileIds = new Set(files.map((f) => f.id));
  const records: RawRecord[] = (Array.isArray(v['records']) ? v['records'] : [])
    .filter(isObj)
    .filter((r) => fileIds.has(str(r['fileId'])) && typeof r['index'] === 'number' && isObj(r['data']))
    .map((r) => ({
      fileId: str(r['fileId']),
      index: r['index'] as number,
      data: r['data'] as Record<string, unknown>
    }));
  const triage = dict<Triage>();
  if (isObj(v['triage']))
    for (const [k, t] of Object.entries(v['triage'])) if (!isForbiddenKey(k)) triage[k] = parseTriage(t);
  return {
    schema: CASE_SCHEMA,
    appVersion: str(v['appVersion'], 40),
    engineVersion: str(v['engineVersion'], 40),
    sessionId: str(v['sessionId'], 100),
    exportedAt: str(v['exportedAt'], 40),
    files,
    records,
    triage,
    mapping: strDict(v['mapping'], CANONICAL_FIELDS) as Record<string, CanonicalField>,
    indicatorLinks: strDict(v['indicatorLinks']),
    validatedMitre: Array.isArray(v['validatedMitre'])
      ? v['validatedMitre'].filter((x): x is string => typeof x === 'string').slice(0, 100_000)
      : []
  };
}

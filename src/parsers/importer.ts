import type { ImportIssue, RawRecord, SourceFile, SourceKind } from '../domain/types';
import { PARSER_VERSION } from '../domain/version';
import { sha256Hex } from '../infrastructure/sha256';
import { LimitError, type Limits } from '../security/limits';
import { dict, isForbiddenKey, stripControlChars } from '../security/safe-object';
import { parseCsv, detectDelimiter } from './csv';
import { decodeBytes } from './encoding';
import { parseJsonDocument } from './json';

export interface ImportResult {
  readonly file: SourceFile;
  readonly records: readonly RawRecord[];
  readonly ok: boolean;
}

export interface InputFile {
  readonly name: string;
  readonly bytes: Uint8Array;
}

function lowerKeys(rec: Record<string, unknown>): string {
  return Object.keys(rec).join(' ').toLowerCase();
}

/** Classe un JSON à partir de ses clés (heuristique, documentée dans docs/FORMATS.md). */
export function classifyJson(records: readonly Record<string, unknown>[], name: string): SourceKind {
  const first = records[0];
  if (!first) return 'generic-json';
  const keys = lowerKeys(first);
  if (
    /indicator/i.test(name) ||
    (keys.includes('description') && (keys.includes('category') || keys.includes('tactics')))
  ) {
    return 'indicators-json';
  }
  if (keys.includes('threatinfo') || keys.includes('threatid') || keys.includes('threatname'))
    return 'threats-json';
  return 'generic-json';
}

export function classifyCsv(header: readonly string[], name: string): SourceKind {
  const n = name.toLowerCase();
  const h = header.join(' ').toLowerCase();
  if (n.includes('kill')) return 'kill-report-csv';
  if (n.includes('quarantin')) return 'quarantine-report-csv';
  if (/threat|menace|classification|confidence|detection/.test(h)) return 'threats-csv';
  return 'generic-csv';
}

const MONTHS = 'Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec';
const REPORT_NAME = new RegExp(
  `^(?:kill|quarantine)_report_for_(.+?)_\\d{1,2}_\\d{2}_(?:${MONTHS})_\\d{1,2}_\\d{4}(?:\\s*\\(\\d+\\))?\\.csv$`,
  'i'
);

/**
 * Les rapports Kill/Quarantine SentinelOne n'ont pas de colonne de classification : la console
 * l'écrit dans le nom du fichier (« kill_report_for_<menace>_<classification>_<HH_MM>_<date>.csv »).
 * On retire le nom de la menace (connu par le préambule) pour isoler la classification.
 */
export function classificationFromReportName(
  name: string,
  threatName: string | undefined
): string | undefined {
  const m = REPORT_NAME.exec(name);
  if (!m) return undefined;
  let rest = m[1]!;
  const prefix = (threatName ?? '').replace(/[^A-Za-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
  if (prefix && rest.toLowerCase().startsWith(`${prefix.toLowerCase()}_`))
    rest = rest.slice(prefix.length + 1);
  else if (prefix) return undefined;
  const label = rest.replace(/_+/g, ' ').trim();
  return label.length >= 4 ? label.slice(0, 200) : undefined;
}

function sanitizeName(name: string): string {
  return stripControlChars(name).slice(0, 255);
}

/**
 * Importe un fichier non fiable. N'interrompt jamais l'import des autres fichiers :
 * toute erreur est capturée et restituée dans `issues`.
 */
export async function importFile(
  input: InputFile,
  fileId: string,
  limits: Limits,
  now: () => string
): Promise<ImportResult> {
  const issues: ImportIssue[] = [];
  const name = sanitizeName(input.name);
  const sha256 = await sha256Hex(input.bytes);
  const base = {
    id: fileId,
    name,
    size: input.bytes.length,
    importedAt: now(),
    sha256,
    parserVersion: PARSER_VERSION
  };
  const fail = (msg: string, kind: SourceKind = 'text', encoding = 'inconnu'): ImportResult => ({
    file: {
      ...base,
      kind,
      encoding,
      recordCount: 0,
      columns: [],
      issues: [...issues, { level: 'error', message: msg }]
    },
    records: [],
    ok: false
  });
  if (input.bytes.length > limits.maxFileBytes)
    return fail(`Fichier trop volumineux (limite ${limits.maxFileBytes} octets).`);
  if (input.bytes.length === 0) return fail('Fichier vide.');
  const decoded = decodeBytes(input.bytes);
  if (decoded.warning) issues.push({ level: 'warning', message: decoded.warning });
  const text = decoded.text;
  if (text.includes('\u0000'))
    return fail('Contenu binaire détecté : format non pris en charge.', 'text', decoded.encoding);
  const ext = name.toLowerCase().slice(name.lastIndexOf('.') + 1);
  const trimmedStart = text.trimStart()[0];
  try {
    if (
      ext === 'json' ||
      ext === 'ndjson' ||
      ((ext === 'txt' || ext === 'log') && (trimmedStart === '{' || trimmedStart === '['))
    ) {
      const res = parseJsonDocument(text, limits);
      res.issues.forEach((m) => issues.push({ level: 'warning', message: m }));
      const kind = classifyJson(res.records, name);
      const records = res.records.map((data, index) => ({ fileId, index, data }));
      const cols = new Set<string>();
      res.records.slice(0, 50).forEach((r) => Object.keys(r).forEach((k) => cols.add(k)));
      issues.push({
        level: 'info',
        message: `Structure JSON : ${res.shape}, ${records.length} enregistrement(s).`
      });
      return {
        file: {
          ...base,
          kind,
          encoding: decoded.encoding,
          recordCount: records.length,
          columns: [...cols],
          issues
        },
        records,
        ok: true
      };
    }
    const delimiter = detectDelimiter(text);
    const looksCsv = ext === 'csv' || ext === 'tsv' || (text.split('\n', 2)[0] ?? '').includes(delimiter);
    if (looksCsv) {
      const res = parseCsv(text, limits, delimiter);
      if (res.header.length < 2 && ext !== 'csv') throw new Error('not-csv');
      res.issues.forEach((m) => issues.push({ level: 'warning', message: m }));
      const kind = classifyCsv(res.header, name);
      const fromName =
        kind === 'kill-report-csv' || kind === 'quarantine-report-csv'
          ? classificationFromReportName(name, res.preamble?.['Threat name'])
          : undefined;
      if (fromName)
        issues.push({
          level: 'info',
          message: `Classification lue dans le nom du fichier : « ${fromName} ».`
        });
      const records = res.rows.map((row, index) => {
        const data = dict();
        // Le préambule s'applique à toutes les lignes ; une colonne du tableau l'emporte.
        if (res.preamble)
          for (const [k, v] of Object.entries(res.preamble)) if (!isForbiddenKey(k)) data[k] = v;
        if (fromName) data['Classification (nom du fichier)'] = fromName;
        res.header.forEach((h, i) => {
          if (!isForbiddenKey(h)) data[h] = row[i] ?? '';
        });
        return { fileId, index, data };
      });
      if (res.preamble)
        issues.push({
          level: 'info',
          message: `Préambule SentinelOne reconnu (${Object.keys(res.preamble).join(', ')}) : appliqué à chaque ligne.`
        });
      if (res.header.some(isForbiddenKey))
        issues.push({ level: 'warning', message: 'Colonne au nom réservé ignorée.' });
      return {
        file: {
          ...base,
          kind,
          encoding: decoded.encoding,
          delimiter,
          recordCount: records.length,
          columns: res.header,
          issues
        },
        records,
        ok: true
      };
    }
    throw new Error('not-csv');
  } catch (e) {
    if (e instanceof LimitError)
      return fail(`Limite de sécurité atteinte : ${e.message}`, 'text', decoded.encoding);
    if (e instanceof Error && e.message !== 'not-csv' && ext !== 'txt' && ext !== 'log') {
      return fail(`Analyse impossible : ${e.message}`, 'text', decoded.encoding);
    }
  }
  const lines = text.split(/\r?\n/).filter((l) => l.trim() !== '');
  if (lines.length > limits.maxRecords)
    return fail(`Plus de ${limits.maxRecords} lignes.`, 'text', decoded.encoding);
  const records = lines.map((l, index) => {
    const data = dict();
    data['line'] = l.slice(0, limits.maxFieldChars);
    return { fileId, index, data };
  });
  issues.push({
    level: 'info',
    message: 'Texte libre : conservé brut, utilisé pour l’extraction d’IOC uniquement.'
  });
  return {
    file: {
      ...base,
      kind: 'text',
      encoding: decoded.encoding,
      recordCount: records.length,
      columns: ['line'],
      issues
    },
    records,
    ok: true
  };
}

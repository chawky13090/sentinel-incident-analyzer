import { LimitError, type Limits } from '../security/limits';

export interface CsvResult {
  readonly delimiter: string;
  readonly header: readonly string[];
  readonly rows: readonly (readonly string[])[];
  readonly issues: readonly string[];
  /** Préambule « Clé: valeur » placé avant l'en-tête (rapports Kill/Quarantine SentinelOne). */
  readonly preamble?: Readonly<Record<string, string>>;
}

const PREAMBLE_LINE = /^\s*([A-Za-z][A-Za-z0-9 _()-]{0,63}):\s?(.*)$/;

/**
 * Reconnaît un préambule SentinelOne : une première ligne d'une seule cellule faite de lignes
 * « Clé: valeur », suivie d'une ligne à plusieurs colonnes (le véritable en-tête).
 */
function parsePreamble(first: readonly string[] | undefined, next: readonly string[] | undefined) {
  if (!first || first.length !== 1 || !next || next.length < 2) return undefined;
  const lines = first[0]!.split(/\r?\n/).filter((l) => l.trim() !== '');
  if (lines.length === 0 || lines.length > 50) return undefined;
  const out: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const l of lines) {
    const m = PREAMBLE_LINE.exec(l);
    if (!m) return undefined;
    out[m[1]!.trim()] = m[2]!.trim();
  }
  return out;
}

const CANDIDATES = [',', ';', '\t', '|'];

/** Détecte le séparateur en comptant les occurrences hors guillemets sur les premières lignes. */
export function detectDelimiter(text: string): string {
  const sample = text.slice(0, 64 * 1024);
  const counts = new Map<string, number[]>();
  for (const c of CANDIDATES) counts.set(c, []);
  let inQuotes = false;
  let line = 0;
  const cur = new Map<string, number>(CANDIDATES.map((c) => [c, 0]));
  for (let i = 0; i < sample.length && line < 20; i++) {
    const ch = sample[i]!;
    if (ch === '"') inQuotes = !inQuotes;
    else if (!inQuotes && ch === '\n') {
      for (const c of CANDIDATES) counts.get(c)!.push(cur.get(c)!);
      for (const c of CANDIDATES) cur.set(c, 0);
      line++;
    } else if (!inQuotes && cur.has(ch)) cur.set(ch, cur.get(ch)! + 1);
  }
  if (line === 0) for (const c of CANDIDATES) counts.get(c)!.push(cur.get(c)!);
  let best = ',';
  let bestScore = -1;
  for (const c of CANDIDATES) {
    const arr = counts.get(c)!;
    const first = arr[0] ?? 0;
    if (first === 0) continue;
    const consistent = arr.filter((n) => n === first).length / arr.length;
    const score = first * consistent;
    if (score > bestScore) {
      bestScore = score;
      best = c;
    }
  }
  return best;
}

/**
 * Analyseur CSV RFC 4180 (machine à états, linéaire) : guillemets, guillemets doublés,
 * champs multilignes, CRLF/LF. Les lignes vides sont ignorées.
 */
export function parseCsv(text: string, limits: Limits, delimiter = detectDelimiter(text)): CsvResult {
  const issues: string[] = [];
  const rows: string[][] = [];
  let field = '';
  let row: string[] = [];
  let inQuotes = false;
  let truncatedFields = 0;
  const pushField = (): void => {
    if (field.length > limits.maxFieldChars) {
      field = field.slice(0, limits.maxFieldChars);
      truncatedFields++;
    }
    row.push(field);
    field = '';
    if (row.length > limits.maxColumns) throw new LimitError(`Plus de ${limits.maxColumns} colonnes.`);
  };
  const pushRow = (): void => {
    pushField();
    if (!(row.length === 1 && row[0] === '')) {
      rows.push(row);
      if (rows.length > limits.maxRecords + 1) throw new LimitError(`Plus de ${limits.maxRecords} lignes.`);
    }
    row = [];
  };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else inQuotes = false;
      } else if (field.length <= limits.maxFieldChars) field += ch;
    } else if (ch === '"' && field === '') inQuotes = true;
    else if (ch === delimiter) pushField();
    else if (ch === '\n') pushRow();
    else if (ch === '\r') {
      if (text[i + 1] !== '\n') pushRow();
    } else if (field.length <= limits.maxFieldChars) field += ch;
  }
  if (inQuotes)
    issues.push('Guillemet non fermé en fin de fichier : dernier champ potentiellement incomplet.');
  if (field !== '' || row.length > 0) pushRow();
  if (truncatedFields > 0)
    issues.push(`${truncatedFields} champ(s) tronqué(s) à ${limits.maxFieldChars} caractères.`);
  const preamble = parsePreamble(rows[0], rows[1]);
  if (preamble) rows.shift();
  const header = (rows.shift() ?? []).map((h, i) => h.trim() || `colonne_${i + 1}`);
  const seen = new Map<string, number>();
  const uniqueHeader = header.map((h) => {
    const n = (seen.get(h) ?? 0) + 1;
    seen.set(h, n);
    return n > 1 ? `${h}_${n}` : h;
  });
  let ragged = 0;
  for (const r of rows) if (r.length !== uniqueHeader.length) ragged++;
  if (ragged > 0) issues.push(`${ragged} ligne(s) avec un nombre de colonnes différent de l'en-tête.`);
  return preamble
    ? { delimiter, header: uniqueHeader, rows, issues, preamble }
    : { delimiter, header: uniqueHeader, rows, issues };
}

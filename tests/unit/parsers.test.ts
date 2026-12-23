import { describe, expect, it } from 'vitest';
import { detectDelimiter, parseCsv } from '../../src/parsers/csv';
import { decodeBytes } from '../../src/parsers/encoding';
import { checkJsonDepth, parseJsonDocument } from '../../src/parsers/json';
import { classifyCsv, classifyJson, importFile } from '../../src/parsers/importer';
import { DEFAULT_LIMITS, clampLimits, HARD_LIMITS } from '../../src/security/limits';
import { NOW, OPTS, file, load } from '../helpers/pipeline';
import { analyze } from '../../src/application/analyze';

const L = DEFAULT_LIMITS;

const S1_KILL =
  '"Threat name: demo.exe \r\nThreat ID: 1900000000000000099\r\nMitigation name: Kill\r\nMitigation Status: Success"\r\n' +
  'Timestamp (UTC),PID,UID,Path,Status\r\n' +
  '2026-12-22 08:34:01,4242,S-1-5-21-1,C:\\Lab\\demo.exe,Success\r\n' +
  '2026-12-22 08:34:02,4243,S-1-5-21-1,C:\\Lab\\child.exe,Success\r\n';

describe('CSV — préambule SentinelOne (Kill/Quarantine Report réels)', () => {
  it('sépare le préambule de l’en-tête, sans lignes irrégulières', () => {
    const r = parseCsv(S1_KILL, L);
    expect(r.header).toEqual(['Timestamp (UTC)', 'PID', 'UID', 'Path', 'Status']);
    expect(r.rows).toHaveLength(2);
    expect(r.issues).toEqual([]);
    expect(r.preamble?.['Threat ID']).toBe('1900000000000000099');
    expect(r.preamble?.['Mitigation name']).toBe('Kill');
  });
  it('applique le préambule à chaque enregistrement importé', async () => {
    const r = await importFile(file('kill_report_for_demo.csv', S1_KILL), 'F1', L, NOW);
    expect(r.file.kind).toBe('kill-report-csv');
    expect(r.records).toHaveLength(2);
    expect(r.records[1]!.data['Threat ID']).toBe('1900000000000000099');
    expect(r.records[1]!.data['PID']).toBe('4243');
    expect(r.file.issues.some((i) => i.level === 'warning')).toBe(false);
  });
  it('regroupe les lignes d’une même menace en un seul incident', async () => {
    const { files, records } = await load([file('kill_report_for_demo.csv', S1_KILL)]);
    const a = analyze(files, records, new Map(), new Set(), OPTS);
    expect(a.incidents).toHaveLength(1);
  });
  it('ne prend pas une cellule unique ordinaire pour un préambule', () => {
    const r = parseCsv('"titre seul"\r\na,b\r\n1,2\r\n', L);
    expect(r.preamble).toBeUndefined();
    expect(r.header).toEqual(['titre seul']);
  });
});

describe('CSV', () => {
  it('détecte le séparateur', () => {
    expect(detectDelimiter('a;b;c\n1;2;3')).toBe(';');
    expect(detectDelimiter('a\tb\n1\t2')).toBe('\t');
    expect(detectDelimiter('a,b\n"x;y",2')).toBe(',');
    expect(detectDelimiter('a|b|c\n1|2|3')).toBe('|');
  });
  it('gère guillemets, guillemets doublés, multilignes et CRLF', () => {
    const r = parseCsv('id,txt\r\n1,"a ""b"" c"\r\n2,"ligne1\nligne2, suite"\r\n', L);
    expect(r.header).toEqual(['id', 'txt']);
    expect(r.rows).toEqual([
      ['1', 'a "b" c'],
      ['2', 'ligne1\nligne2, suite']
    ]);
  });
  it('signale guillemet non fermé et lignes irrégulières', () => {
    expect(parseCsv('a,b\n1,"x', L).issues.join()).toMatch(/non fermé/);
    expect(parseCsv('a,b,c\n1,2\n', L).issues.join()).toMatch(/nombre de colonnes/);
  });
  it('dédoublonne les en-têtes et nomme les colonnes vides', () => {
    expect(parseCsv('a,a,\n1,2,3', L).header).toEqual(['a', 'a_2', 'colonne_3']);
  });
  it('tronque les champs trop longs', () => {
    const r = parseCsv(`a\n${'x'.repeat(100)}`, { ...L, maxFieldChars: 10 });
    expect(r.rows[0]![0]!.length).toBe(10);
    expect(r.issues.join()).toMatch(/tronqué/);
  });
  it('applique la limite de lignes et de colonnes', () => {
    expect(() => parseCsv('a\n1\n2\n3\n', { ...L, maxRecords: 2 })).toThrow(/lignes/);
    expect(() => parseCsv('a,b,c,d\n', { ...L, maxColumns: 2 })).toThrow(/colonnes/);
  });
});

describe('JSON', () => {
  it('accepte tableau, enveloppe data, objet et NDJSON', () => {
    expect(parseJsonDocument('[{"a":1},{"a":2}]', L).shape).toBe('array');
    expect(parseJsonDocument('{"data":[{"a":1}]}', L).records).toHaveLength(1);
    expect(parseJsonDocument('{"a":1}', L).shape).toBe('object');
    const nd = parseJsonDocument('{"a":1}\n{"a":2}\nnope', L);
    expect(nd.shape).toBe('ndjson');
    expect(nd.records).toHaveLength(2);
    expect(nd.issues.join()).toMatch(/Ligne 3/);
  });
  it('refuse une profondeur excessive avant JSON.parse', () => {
    expect(() => checkJsonDepth('['.repeat(70) + ']'.repeat(70), 64)).toThrow(/Profondeur/);
    expect(() => checkJsonDepth('{"a":"[[[[[[[[[[[[[["}', 3)).not.toThrow();
  });
  it('rejette un JSON invalide', () => {
    expect(() => parseJsonDocument('{"a":', L)).toThrow(/JSON invalide/);
  });
});

describe('encodages', () => {
  it('UTF-8 avec BOM, UTF-16 LE/BE, repli Windows-1252 signalé', () => {
    expect(decodeBytes(new Uint8Array([0xef, 0xbb, 0xbf, 0x41])).text).toBe('A');
    expect(decodeBytes(new Uint8Array([0xff, 0xfe, 0xe9, 0x00])).text).toBe('é');
    expect(decodeBytes(new Uint8Array([0xfe, 0xff, 0x00, 0xe9])).text).toBe('é');
    const d = decodeBytes(new Uint8Array([0x44, 0xe9, 0x74]));
    expect(d.encoding).toBe('windows-1252');
    expect(d.text).toBe('Dét');
    expect(d.warning).toBeTruthy();
  });
});

describe('importer', () => {
  const imp = (name: string, text: string | Uint8Array) =>
    importFile(
      { name, bytes: typeof text === 'string' ? new TextEncoder().encode(text) : text },
      'F1',
      L,
      NOW
    );
  it('classe les formats', () => {
    expect(classifyCsv(['a'], 'Kill_Report.csv')).toBe('kill-report-csv');
    expect(classifyCsv(['a'], 'quarantine.csv')).toBe('quarantine-report-csv');
    expect(classifyCsv(['Threat Details'], 'x.csv')).toBe('threats-csv');
    expect(classifyJson([{ threatInfo: {} }], 'x.json')).toBe('threats-json');
    expect(classifyJson([{ category: 'x', description: 'y' }], 'x.json')).toBe('indicators-json');
  });
  it('calcule le SHA-256 du fichier source', async () => {
    const r = await imp('a.txt', 'abc');
    expect(r.file.sha256).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });
  it('n’échoue pas globalement et rapporte les erreurs', async () => {
    expect((await imp('e.csv', '')).file.issues[0]!.message).toMatch(/vide/);
    expect((await imp('b.json', new Uint8Array([1, 0, 2]))).ok).toBe(false);
    expect((await imp('t.json', '{"data":[')).file.issues.at(-1)!.message).toMatch(/Analyse impossible/);
    expect((await imp('bad.json', 'x'.repeat(20))).ok).toBe(false);
  });
  it('refuse un fichier au-delà de la limite de taille', async () => {
    const r = await importFile(
      { name: 'x.json', bytes: new Uint8Array(11) },
      'F',
      { ...L, maxFileBytes: 10 },
      NOW
    );
    expect(r.ok).toBe(false);
  });
  it('TXT libre conservé ligne par ligne', async () => {
    const r = await imp('notes.txt', 'une ligne\n\nune autre');
    expect(r.file.kind).toBe('text');
    expect(r.records).toHaveLength(2);
  });
  it('TXT contenant du JSON est analysé comme JSON', async () => {
    expect((await imp('x.txt', '[{"threatInfo":{"threatId":"1"}}]')).file.kind).toBe('threats-json');
  });
});

describe('limites', () => {
  it('bornent les valeurs utilisateur', () => {
    const l = clampLimits({ maxRecords: 1e12, maxJsonDepth: -5 });
    expect(l.maxRecords).toBe(HARD_LIMITS.maxRecords);
    expect(l.maxJsonDepth).toBe(DEFAULT_LIMITS.maxJsonDepth);
  });
});

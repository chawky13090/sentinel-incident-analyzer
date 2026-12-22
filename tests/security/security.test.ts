import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { analyze } from '../../src/application/analyze';
import { RULES } from '../../src/detection-rules/rules';
import { extractIps, extractUrls } from '../../src/indicators/extract';
import { importFile } from '../../src/parsers/importer';
import { parseJsonDocument } from '../../src/parsers/json';
import { renderHtml, csvSafe, toCsv } from '../../src/reporting/formats/text';
import { renderXlsx } from '../../src/reporting/formats/xlsx';
import { xmlEscape } from '../../src/reporting/formats/xml';
import { decryptText, encryptText } from '../../src/security/crypto';
import { DEFAULT_LIMITS } from '../../src/security/limits';
import { Pseudonymizer } from '../../src/security/privacy';
import { parseCaseFile } from '../../src/session/case-file';
import { load, NOW, OPTS } from '../helpers/pipeline';
import { zipEntries } from '../helpers/zip';

const fx = (n: string) => ({ name: n, bytes: new Uint8Array(readFileSync(`fixtures/malformed/${n}`)) });

describe('pollution de prototype', () => {
  it('ignore __proto__ / constructor / prototype et produit des objets sans prototype', () => {
    const r = parseJsonDocument(
      '{"__proto__":{"polluted":"yes"},"a":{"constructor":{"prototype":{"x":1}}}}',
      DEFAULT_LIMITS
    );
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
    expect(Object.getPrototypeOf(r.records[0])).toBeNull();
    expect(Object.keys(r.records[0]!['a'] as object)).toEqual([]);
    expect(r.issues.join()).toMatch(/dangereuse/);
  });
  it('fixture proto_pollution : aucun effet global', async () => {
    const r = await importFile(fx('proto_pollution.json'), 'F', DEFAULT_LIMITS, NOW);
    expect(r.ok).toBe(true);
    expect(({} as Record<string, unknown>)['isAdmin']).toBeUndefined();
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
  });
  it('colonnes CSV réservées ignorées', async () => {
    const r = await importFile(
      { name: 'x.csv', bytes: new TextEncoder().encode('__proto__,a\n1,2') },
      'F',
      DEFAULT_LIMITS,
      NOW
    );
    expect(Object.getPrototypeOf(r.records[0]!.data)).toBeNull();
    expect(Object.keys(r.records[0]!.data)).toEqual(['a']);
  });
});

describe('fichiers malformés', () => {
  for (const n of ['deep.json', 'truncated.json', 'binary.json', 'empty.csv']) {
    it(`${n} : erreur contrôlée`, async () => {
      const r = await importFile(fx(n), 'F', DEFAULT_LIMITS, NOW);
      expect(r.ok).toBe(false);
      expect(r.file.issues.some((i) => i.level === 'error')).toBe(true);
    });
  }
  for (const n of [
    'unclosed_quote.csv',
    'ragged.csv',
    'latin1.csv',
    'utf16le.csv',
    'remote_resources.json',
    'xss_payloads.json'
  ]) {
    it(`${n} : importé avec avertissements éventuels`, async () => {
      const r = await importFile(fx(n), 'F', DEFAULT_LIMITS, NOW);
      expect(r.ok).toBe(true);
    });
  }
  it('latin1 : accents restitués', async () => {
    const r = await importFile(fx('latin1.csv'), 'F', DEFAULT_LIMITS, NOW);
    expect(r.records[0]!.data['Threat Details']).toBe('Détection é à ç');
  });
});

describe('injections dans les exports', () => {
  it('CSV : neutralise = + - @ tabulation, CR, | et %', () => {
    for (const v of ['=1+1', '+cmd', '-2+3', '@SUM(A1)', '\t=1', '\r=1', '|x', '%x'])
      expect(csvSafe(v).startsWith("'")).toBe(true);
    expect(csvSafe('normal')).toBe('normal');
    const csv = toCsv(['a'], [['=HYPERLINK("http://x")']]);
    expect(csv).toContain(`"'=HYPERLINK(""http://x"")"`);
  });
  it('XLSX : chaînes en inlineStr, aucune formule, XML échappé', async () => {
    const x = zipEntries(
      await renderXlsx([{ name: 'S', head: ['a'], rows: [['=1+1'], ['<script>&']] }], 't')
    ).get('xl/worksheets/sheet1.xml')!;
    expect(x).not.toContain('<f>');
    expect(x).toContain('=1+1');
    expect(x).toContain('&lt;script&gt;&amp;');
  });
  it('HTML exporté : données échappées, aucun script, CSP restrictive', () => {
    const h = renderHtml({
      meta: {
        title: '<script>alert(1)</script>',
        author: '',
        date: '',
        reference: '',
        classification: '',
        appVersion: '',
        generatedAt: '',
        period: ''
      },
      blocks: [
        { t: 'p', text: '<img src=x onerror=alert(1)>' },
        { t: 'chart', title: 'c', data: [['<svg onload=1>', 1]] }
      ]
    });
    expect(h).not.toMatch(/<script>alert/);
    expect(h).not.toMatch(/<img src=x/);
    expect(h).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(h).toContain("script-src 'none'");
  });
  it('XML : caractères interdits supprimés', () => {
    expect(xmlEscape('a\u0001b\uFFFEc')).toBe('abc');
  });
});

describe('expressions régulières : coût borné (anti-ReDoS)', () => {
  const nasty = [
    'a'.repeat(50_000),
    `reg add ${'x '.repeat(20_000)}`,
    `schtasks ${' '.repeat(40_000)}`,
    `${'A'.repeat(199)}!`.repeat(200),
    `-e ${'a'.repeat(39)} `.repeat(1000),
    ':'.repeat(30_000),
    `http://${'a'.repeat(30_000)}`
  ];
  it('règles comportementales', async () => {
    const recs = nasty.map((cmd, i) => ({
      threatInfo: { threatId: String(i) },
      processes: [{ name: 'powershell.exe', pid: 1, commandLine: cmd }]
    }));
    const { files, records } = await load([
      { name: 'x.json', bytes: new TextEncoder().encode(JSON.stringify(recs)) }
    ]);
    const t0 = performance.now();
    const a = analyze(files, records, new Map(), new Set(), OPTS);
    expect(a.incidents).toHaveLength(nasty.length);
    // Un ReDoS est exponentiel (secondes à minutes) : marge large pour éviter les faux échecs sous charge.
    expect(performance.now() - t0).toBeLessThan(5000);
  });
  it('extraction IOC', () => {
    const t0 = performance.now();
    for (const s of nasty) {
      extractUrls(s);
      extractIps(s);
    }
    expect(performance.now() - t0).toBeLessThan(3000);
  });
  it('chaque règle documente ses métadonnées obligatoires', () => {
    const ids = new Set<string>();
    for (const r of RULES) {
      expect(r.id).toMatch(/^SIA-R\d{3}$/);
      expect(ids.has(r.id)).toBe(false);
      ids.add(r.id);
      for (const k of ['version', 'title', 'description', 'conditions', 'rationale', 'limitations'] as const)
        expect(r[k].length).toBeGreaterThan(0);
      expect(r.requiredData.length).toBeGreaterThan(0);
    }
  });
});

describe('confidentialité', () => {
  it('pseudonymise utilisateurs, postes, IP et chemins de profils', () => {
    const p = new Pseudonymizer({
      anonymizeUsers: true,
      pseudonymizeHosts: true,
      maskIps: true,
      maskPaths: true
    });
    expect(p.user('LAB\\alice')).toBe('UTILISATEUR-001');
    expect(p.user('lab\\ALICE')).toBe('UTILISATEUR-001');
    expect(p.host('PC-42')).toBe('POSTE-001');
    expect(p.text('C:\\Users\\alice\\x.exe sur PC-42 depuis 192.0.2.4 et 2001:db8::1')).toBe(
      'C:\\Users\\<utilisateur>\\x.exe sur POSTE-001 depuis [IP] et [IPv6]'
    );
  });
});

describe('chiffrement et dossiers', () => {
  it('AES-GCM : aller-retour, mauvaise phrase et altération détectées', async () => {
    const env = await encryptText('secret dossier', 'phrase-de-passe-longue', 100_000);
    expect(env.data).not.toContain('secret');
    expect(await decryptText(env, 'phrase-de-passe-longue')).toBe('secret dossier');
    await expect(decryptText(env, 'mauvaise-phrase-xx')).rejects.toThrow(/incorrecte/);
    const tampered = { ...env, data: env.data.slice(0, -4) + (env.data.endsWith('AAAA') ? 'BBBB' : 'AAAA') };
    await expect(decryptText(tampered, 'phrase-de-passe-longue')).rejects.toThrow();
    await expect(encryptText('x', 'court')).rejects.toThrow(/12 caractères/);
    await expect(decryptText({ ...env, iterations: 1 }, 'x')).rejects.toThrow(/invalides/);
  });
  it('dossier réimporté : validation stricte du schéma', () => {
    expect(() => parseCaseFile('{"schema":"autre"}')).toThrow(/Schéma/);
    const c = parseCaseFile(
      JSON.stringify({
        schema: 'sia-case/1',
        files: [{ id: 'F1', name: 'a', sha256: 'zz', kind: 'evil' }],
        records: [
          { fileId: 'F1', index: 0, data: { a: 1 } },
          { fileId: 'NOPE', index: 0, data: {} }
        ],
        triage: { 'INC-1': { status: 'pwned', notes: 5 }, __proto__: {} },
        mapping: { x: 'endpoint', y: 'evil' }
      })
    );
    expect(c.files[0]!.kind).toBe('text');
    expect(c.files[0]!.sha256).toBe('');
    expect(c.records).toHaveLength(1);
    expect(c.triage['INC-1']!.status).toBe('new');
    expect(c.triage['INC-1']!.notes).toBe('');
    expect(c.mapping).toEqual({ x: 'endpoint' });
  });
});

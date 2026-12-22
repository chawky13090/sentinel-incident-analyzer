import { describe, expect, it } from 'vitest';
import { normalizeTime } from '../../src/normalization/time';
import { flatten } from '../../src/normalization/flatten';
import { parseSeverity } from '../../src/normalization/build-incidents';
import { hashType, isDomain, isIPv4, isIPv6 } from '../../src/validators/values';
import { DEFAULT_LIMITS } from '../../src/security/limits';
import { analyze } from '../../src/application/analyze';
import { file, load, OPTS } from '../helpers/pipeline';

describe('horodatages', () => {
  it('ISO avec fuseau', () => {
    expect(normalizeTime('2026-11-03T10:00:00+02:00')).toMatchObject({
      iso: '2026-11-03T08:00:00.000Z',
      assumedZone: false
    });
    expect(normalizeTime('2026-11-03T10:00:00.123456Z').iso).toBe('2026-11-03T10:00:00.123Z');
  });
  it('sans fuseau : décalage configuré, signalé', () => {
    expect(normalizeTime('2026-11-03 10:00:00', 60)).toMatchObject({
      iso: '2026-11-03T09:00:00.000Z',
      assumedZone: true
    });
  });
  it('formats français, américain et epoch', () => {
    expect(normalizeTime('03/11/2026 10:00').iso).toBe('2026-11-03T10:00:00.000Z');
    expect(normalizeTime('11/03/2026 10:00', 0, false).iso).toBe('2026-11-03T10:00:00.000Z');
    expect(normalizeTime('Nov 3, 2026, 10:05:00 PM').iso).toBe('2026-11-03T22:05:00.000Z');
    expect(normalizeTime('1793707200').iso).toBe('2026-11-03T12:00:00.000Z');
  });
  it('rejette les valeurs invalides sans exception', () => {
    expect(normalizeTime('31/31/2026').iso).toBeNull();
    expect(normalizeTime('hier').iso).toBeNull();
    expect(normalizeTime('x'.repeat(100)).iso).toBeNull();
  });
});

describe('validateurs', () => {
  it('IP, domaines, hashes', () => {
    expect(isIPv4('192.0.2.1')).toBe(true);
    expect(isIPv4('256.1.1.1')).toBe(false);
    expect(isIPv4('01.1.1.1')).toBe(false);
    expect(isIPv6('2001:db8::1')).toBe(true);
    expect(isIPv6('::ffff:192.0.2.1')).toBe(true);
    expect(isIPv6('12:30:45')).toBe(false);
    expect(isIPv6('1::2::3')).toBe(false);
    expect(isDomain('c2.example.test')).toBe(true);
    expect(isDomain('powershell.exe1')).toBe(false);
    expect(hashType('a'.repeat(32))).toBe('md5');
    expect(hashType('a'.repeat(40))).toBe('sha1');
    expect(hashType('a'.repeat(64))).toBe('sha256');
    expect(hashType('g'.repeat(64))).toBeNull();
  });
  it('sévérité', () => {
    expect(parseSeverity('Élevée')).toBe('high');
    expect(parseSeverity('CRITICAL')).toBe('critical');
    expect(parseSeverity('42')).toBe('unknown');
  });
});

describe('aplatissement', () => {
  it('borne le nombre de champs et la profondeur', () => {
    const big = Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`k${i}`, i]));
    expect(flatten(big, { ...DEFAULT_LIMITS, maxFlattenedFields: 10 })).toHaveLength(10);
    expect(flatten({ a: [{ b: 'x' }] }, DEFAULT_LIMITS)).toEqual([{ path: 'a[0].b', value: 'x' }]);
  });
});

describe('construction des incidents', () => {
  it('association manuelle prioritaire et signalée', async () => {
    const { files, records } = await load([file('x.csv', 'Machine,Alerte\nPC1,Test')]);
    const a = analyze(files, records, new Map(), new Set(), {
      ...OPTS,
      mapping: { machine: 'endpoint', alerte: 'detectionName' }
    });
    expect(a.incidents[0]!.endpoint).toMatchObject({ value: 'PC1', certainty: 'manual' });
    expect(a.incidents[0]!.detectionName?.value).toBe('Test');
  });
  it('signale les doublons sans les fusionner', async () => {
    const csv =
      'Threat Details,Endpoint,Reported Time\nX,PC,2026-01-01T00:00:00Z\nX,PC,2026-01-01T00:00:00Z\n';
    const { files, records } = await load([file('a.csv', csv)]);
    const a = analyze(files, records, new Map(), new Set(), OPTS);
    expect(a.incidents).toHaveLength(2);
    expect(a.incidents[1]!.duplicateOf).toBe(a.incidents[0]!.uid);
  });
  it('regroupe un même Threat ID présent dans deux fichiers et signale les divergences', async () => {
    const { files, records } = await load([
      file('a.json', '[{"threatInfo":{"threatId":"7","threatName":"A"}}]'),
      file('b.csv', 'Threat ID,Threat Details\n7,B\n')
    ]);
    const a = analyze(files, records, new Map(), new Set(), OPTS);
    expect(a.incidents).toHaveLength(1);
    expect(a.incidents[0]!.detectionName?.note).toMatch(/divergente/);
    expect(a.incidents[0]!.records).toHaveLength(2);
  });
  it('ne relie pas des PID ambigus', async () => {
    const j = JSON.stringify([
      {
        threatInfo: { threatId: '1' },
        processes: [
          { name: 'a', pid: 10 },
          { name: 'b', pid: 10 },
          { name: 'c', pid: 11, ppid: 10 }
        ]
      }
    ]);
    const { files, records } = await load([file('x.json', j)]);
    const a = analyze(files, records, new Map(), new Set(), OPTS);
    const { buildProcessForest } = await import('../../src/investigation/process-tree');
    const f = buildProcessForest(a.incidents[0]!);
    expect(f.roots).toHaveLength(3);
    expect(f.ambiguous[0]).toMatch(/lien non établi/);
  });
  it('rompt les cycles PID/PPID', async () => {
    const j = JSON.stringify([
      {
        threatInfo: { threatId: '1' },
        processes: [
          { name: 'a', pid: 1, ppid: 2 },
          { name: 'b', pid: 2, ppid: 1 }
        ]
      }
    ]);
    const { files, records } = await load([file('x.json', j)]);
    const a = analyze(files, records, new Map(), new Set(), OPTS);
    const { buildProcessForest } = await import('../../src/investigation/process-tree');
    expect(buildProcessForest(a.incidents[0]!).roots.length).toBeGreaterThan(0);
  });
  it('sévérité absente : « inconnue » et non inventée', async () => {
    const { files, records } = await load([file('x.json', '[{"threatInfo":{"threatId":"1"}}]')]);
    const a = analyze(files, records, new Map(), new Set(), OPTS);
    expect(a.incidents[0]!.severity).toMatchObject({ value: 'unknown', certainty: 'unavailable' });
    expect(a.incidents[0]!.incomplete).toEqual(
      expect.arrayContaining(['Nom de détection', 'Horodatage', 'Poste'])
    );
  });
});

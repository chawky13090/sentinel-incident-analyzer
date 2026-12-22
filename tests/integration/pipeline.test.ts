import { describe, expect, it } from 'vitest';
import { demo } from '../helpers/pipeline';

describe('pipeline sur le jeu synthétique', () => {
  it('importe tous les fichiers et construit les incidents', async () => {
    const { files, analysis } = await demo();
    expect(files.every((f) => f.issues.every((i) => i.level !== 'error'))).toBe(true);
    expect(files.map((f) => f.kind)).toEqual([
      'threats-json',
      'indicators-json',
      'kill-report-csv',
      'quarantine-report-csv',
      'threats-csv',
      'text'
    ]);
    expect(analysis.incidents.length).toBe(51);
    expect(files.every((f) => /^[0-9a-f]{64}$/.test(f.sha256))).toBe(true);
  });

  it('rattache indicateurs et mitigations sans créer d’incident fantôme', async () => {
    const { analysis } = await demo();
    const inc = analysis.incidents.find((i) => i.threatId?.value === '1900000000000000001')!;
    expect(inc.indicators.length).toBe(2);
    expect(inc.mitigations.map((m) => m.action).sort()).toEqual(['kill', 'kill', 'quarantine', 'quarantine']);
    expect(analysis.unattachedIndicators).toEqual([]);
  });

  it('déclenche les règles attendues', async () => {
    const { analysis } = await demo();
    const rules = (tid: string) => {
      const uid = analysis.incidents.find((i) => i.threatId?.value === tid)!.uid;
      return analysis.findings.filter((f) => f.incidentUid === uid).map((f) => f.ruleId);
    };
    expect(rules('1900000000000000001')).toEqual(
      expect.arrayContaining(['SIA-R001', 'SIA-R002', 'SIA-R004', 'SIA-R006', 'SIA-R008'])
    );
    expect(rules('1900000000000000002')).toEqual(expect.arrayContaining(['SIA-R009', 'SIA-R010']));
    expect(rules('1900000000000000003')).toEqual(
      expect.arrayContaining(['SIA-R007', 'SIA-R009', 'SIA-R010'])
    );
    expect(rules('1900000000000000006')).toContain('SIA-R012');
    expect(rules('1900000000000000009')).toContain('SIA-R013');
  });

  it('détecte les récurrences et corrélations justifiées', async () => {
    const { analysis } = await demo();
    expect(analysis.recurrences.some((r) => r.basis === 'hash' && r.days.length >= 2)).toBe(true);
    const sl = analysis.correlations.find((c) => c.kind === 'storyline' && c.key === 'sl-demo-bbb2');
    expect(sl?.incidentUids.length).toBe(2);
    expect(analysis.correlations.some((c) => c.kind === 'time-proximity')).toBe(true);
  });

  it('distingue MITRE source et moteur local', async () => {
    const { analysis } = await demo();
    expect(analysis.mitre.some((m) => m.origin === 'sentinelone' && m.techniqueId === 'T1003.001')).toBe(
      true
    );
    expect(analysis.mitre.some((m) => m.origin === 'local-engine')).toBe(true);
    expect(analysis.mitre.every((m) => !m.validated)).toBe(true);
  });

  it('extrait des IOC depuis le texte libre sans rattachement', async () => {
    const { analysis } = await demo();
    const d = analysis.iocs.find((i) => i.value === 'c2.example.test');
    expect(d?.incidentUids).toEqual([]);
    expect(analysis.iocs.some((i) => i.type === 'ipv6' && i.value === '2001:db8::25')).toBe(true);
  });

  it('construit un arbre de processus à partir des PID/PPID réels', async () => {
    const { analysis } = await demo();
    const { buildProcessForest } = await import('../../src/investigation/process-tree');
    const inc = analysis.incidents.find((i) => i.threatId?.value === '1900000000000000001')!;
    const forest = buildProcessForest(inc);
    const winword = forest.roots.find(
      (r) => r.process.name?.value === 'WINWORD.EXE' && r.children.length > 0
    )!;
    expect(winword.children[0]!.process.name?.value).toBe('powershell.exe');
    expect(winword.children[0]!.children[0]!.children[0]!.process.name?.value).toBe('upd.exe');
  });

  it('calcule les statistiques à partir des données', async () => {
    const { analysis } = await demo();
    expect(analysis.stats.incidents).toBe(51);
    expect(analysis.stats.bySeverity.critical).toBe(2);
    expect(analysis.stats.killed).toBeGreaterThan(0);
  });
});

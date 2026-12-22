import { describe, expect, it } from 'vitest';
import { Store } from '../../src/application/store';
import { filterTimeline } from '../../src/investigation/timeline';
import { makeCaseFile, parseCaseFile } from '../../src/session/case-file';
import { jiraUpdate } from '../../src/reporting/builders';
import { file } from '../helpers/pipeline';

describe('magasin de session', () => {
  it('import multiple, qualification, association, sauvegarde, réimport et réinitialisation', async () => {
    const s = new Store();
    await s.importFiles([
      file('a.csv', 'Machine,Threat Details,Reported Time\nPC1,X,2026-11-02T10:00:00Z\n'),
      file('b.json', '{"data":[')
    ]);
    let st = s.get();
    expect(st.mode).toBe('investigation');
    expect(st.files).toHaveLength(2);
    expect(st.files[1]!.issues.some((i) => i.level === 'error')).toBe(true);
    expect(st.analysis!.incidents).toHaveLength(1);
    expect(st.analysis!.incidents[0]!.endpoint).toBeUndefined();

    s.setMapping('machine', 'endpoint');
    expect(s.get().analysis!.incidents[0]!.endpoint?.certainty).toBe('manual');

    const uid = s.get().analysis!.incidents[0]!.uid;
    s.updateSettings({ analyst: 'Analyste A' });
    s.updateTriage(uid, { status: 'confirmed', businessImpact: 'Poste indisponible 2 h' });
    s.comment(uid, 'Appel utilisateur effectué');
    st = s.get();
    const tr = st.triage.get(uid)!;
    expect(tr.status).toBe('confirmed');
    expect(tr.history.map((h) => h.kind)).toEqual(['status', 'field', 'comment']);
    expect(tr.history[0]!.author).toBe('Analyste A');
    expect(st.analysis!.stats.byStatus.confirmed).toBe(1);
    expect(st.analysis!.timeline.some((e) => e.kind === 'analyst')).toBe(true);
    expect(
      jiraUpdate(
        { analysis: st.analysis!, files: st.files, triage: st.triage },
        st.analysis!.incidents[0]!,
        ''
      )
    ).toMatch(/Appel utilisateur/);

    const json = JSON.stringify(makeCaseFile(s.toCase()));
    s.reset();
    expect(s.get().analysis).toBeNull();
    expect(s.get().files).toHaveLength(0);
    s.loadCase(parseCaseFile(json));
    st = s.get();
    expect(st.triage.get(uid)!.status).toBe('confirmed');
    expect(st.analysis!.incidents[0]!.endpoint?.value).toBe('PC1');
  });

  it('refuse de mélanger démonstration et investigation', async () => {
    const s = new Store();
    await s.loadDemo();
    expect(s.get().mode).toBe('demo');
    await expect(s.importFiles([file('a.csv', 'a,b\n1,2')])).rejects.toThrow(/Mode différent/);
  });

  it('respecte la limite du nombre de fichiers', async () => {
    const s = new Store();
    s.updateSettings({ limits: { ...s.get().settings.limits, maxFiles: 1 } });
    await s.importFiles([file('a.csv', 'a,b\n1,2'), file('b.csv', 'a,b\n1,2')]);
    expect(s.get().files.at(-1)!.issues[0]!.message).toMatch(/limite de 1 fichiers/);
  });

  it('filtre la chronologie', async () => {
    const s = new Store();
    await s.loadDemo();
    const ev = s.get().analysis!.timeline;
    const f = filterTimeline(ev, {
      from: '2026-11-09T00:00:00Z',
      to: '2026-11-09T23:59:59Z',
      endpoint: 'srv',
      severity: 'critical'
    });
    expect(f.length).toBeGreaterThan(0);
    expect(f.every((e) => e.at!.startsWith('2026-11-09') && e.severity === 'critical')).toBe(true);
  });
});

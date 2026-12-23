import { describe, expect, it } from 'vitest';
import { analyze } from '../../src/application/analyze';
import { classificationFromReportName } from '../../src/parsers/importer';
import { OPTS, file, load } from '../helpers/pipeline';
import { buildVerdict, techniquesOf, verdictReport } from '../../src/verdict/verdict';

const KILL =
  '"Threat name: demo.exe \r\nThreat ID: 1900000000000000077\r\nMitigation name: Kill\r\nMitigation Status: Success"\r\n' +
  'Timestamp (UTC),PID,UID,Path,Status\r\n' +
  '2026-12-22 08:34:01.120+00:00,4242,1,\\Device\\HarddiskVolume3\\Users\\demo.user01\\AppData\\Local\\Temp\\demo.exe,Success\r\n' +
  '2026-12-22 08:34:02.000+00:00,4243,1,\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe,Success\r\n';
const KILL_NAME =
  'kill_report_for_demo_exe_Malicious_NET_Assembly_Embedded_in_PowerShell_Script_08_34_Dec_22_2026.csv';

const ind = (type: string, sev: string, at: string, proc: string, tech?: [string, string, string]) => ({
  uid: 'u-' + type.length,
  type,
  message: '',
  severity: sev,
  eventTime: at,
  title: null,
  description: null,
  primary: false,
  attacks: tech
    ? [
        {
          version: '15',
          tactic: { uid: 'TA0005', name: tech[0] },
          technique: { uid: tech[1], name: tech[2] }
        }
      ]
    : [],
  observables: [{ name: 'process.name', type: 'PROCESS', value: proc, typeName: null }],
  eventSearchParams: { filter: 'agent.uuid = "0123456789abcdef0123456789abcdef"', view: { filter: '' } }
});
const INDICATORS = JSON.stringify([
  ind('Process tampered with the Event Viewer logs', 'HIGH', '2026-12-22T08:30:00.000Z', 'demo.exe', [
    'Defense Evasion',
    'T1070.001',
    'Clear Windows Event Logs'
  ]),
  ind('An encoded PowerShell command was detected', 'MEDIUM', '2026-12-22T08:29:00.000Z', 'powershell.exe')
]);

describe('Exports SentinelOne réels (synthétisés)', () => {
  it('lit la classification dans le nom du fichier de rapport', () => {
    expect(classificationFromReportName(KILL_NAME, 'demo.exe ')).toBe(
      'Malicious NET Assembly Embedded in PowerShell Script'
    );
    expect(
      classificationFromReportName(
        'kill_report_for_cmd_exe_CLI_8d28_Some_Threat_08_34_Dec_22_2026(1).csv',
        'cmd.exe (CLI 8d28)'
      )
    ).toBe('Some Threat');
    expect(classificationFromReportName('kill_report_for_x_Threat_08_34_Dec_22_2026.csv', 'autre.exe')).toBe(
      undefined
    );
    expect(classificationFromReportName('rapport.csv', 'x')).toBe(undefined);
  });

  it('rattache les indicateurs, déduit sévérité, date, utilisateur, agent et famille', async () => {
    const { files, records } = await load([file(KILL_NAME, KILL), file('indicators(1).json', INDICATORS)]);
    const a = analyze(files, records, new Map(), new Set(), OPTS);
    expect(a.incidents).toHaveLength(1);
    expect(a.unattachedIndicators).toEqual([]);
    const inc = a.incidents[0]!;
    expect(inc.indicators).toHaveLength(2);
    expect(inc.classification?.value).toBe('Malicious NET Assembly Embedded in PowerShell Script');
    expect(inc.severity).toMatchObject({ value: 'high', certainty: 'deduced' });
    expect(inc.detectedAt).toMatchObject({ value: '2026-12-22T08:29:00.000Z', certainty: 'deduced' });
    expect(inc.user).toMatchObject({ value: 'demo.user01', certainty: 'deduced' });
    expect(inc.endpoint?.value).toContain('0123456789abcdef0123456789abcdef');
    expect(inc.endpoint?.certainty).toBe('deduced');
    expect(a.mitre.some((m) => m.techniqueId.startsWith('T1070') && m.origin === 'sentinelone')).toBe(true);
    const t = a.threats.get(inc.uid)!;
    expect(t.primary).toBe('fileless');
    expect(t.scores.find((s) => s.family === 'defense-evasion')?.reasons[0]).toMatch(
      /Indicateur SentinelOne/
    );
    expect(a.warnings.some((w) => w.includes('rattachés automatiquement'))).toBe(true);
  });

  it('ne rattache rien en cas d’ambiguïté entre plusieurs incidents', async () => {
    const other = KILL.replace('1900000000000000077', '1900000000000000078');
    const { files, records } = await load([
      file('kill_report_a.csv', KILL),
      file('kill_report_b.csv', other),
      file('indicators.json', INDICATORS)
    ]);
    const a = analyze(files, records, new Map(), new Set(), OPTS);
    expect(a.incidents).toHaveLength(2);
    expect(a.unattachedIndicators.length).toBe(1);
  });

  it('propose un verdict argumenté et un rapport prêt à coller', async () => {
    const { files, records } = await load([file(KILL_NAME, KILL), file('indicators(1).json', INDICATORS)]);
    const a = analyze(files, records, new Map(), new Set(), OPTS);
    const inc = a.incidents[0]!;
    const v = buildVerdict(inc, a.threats.get(inc.uid)!, [], a.incidents);
    expect(v.level).not.toBe('benign');
    expect(v.forMalicious.some((x) => /journaux/.test(x.text))).toBe(true);
    expect(v.forMalicious.some((x) => /classé la menace comme malveillante/.test(x.text))).toBe(true);
    expect(v.timeline.some((x) => /arrête 2 processus/.test(x.text))).toBe(true);
    expect(v.actions.some((x) => x.when === 'Investigation' && /Storyline/.test(x.text))).toBe(true);
    expect(v.huntQueries.some((q) => q.includes('agent.uuid'))).toBe(true);
    const jira = verdictReport(inc, v, techniquesOf(inc, a.mitre), 'jira');
    expect(jira).toMatch(/^h2\. \[SOC\]/);
    expect(jira).toContain('h3. Actions recommandées');
    expect(jira).toContain('T1070');
    const mail = verdictReport(inc, v, [], 'mail');
    expect(mail).not.toContain('h3.');
    expect(mail).toContain('ACTIONS RECOMMANDÉES');
  });

  it('ne conclut jamais au faux positif par manque de données', async () => {
    const { files, records } = await load([file(KILL_NAME, KILL)]);
    const a = analyze(files, records, new Map(), new Set(), OPTS);
    const inc = a.incidents[0]!;
    const v = buildVerdict(inc, a.threats.get(inc.uid)!, []);
    expect(v.level).toBe('suspicious');
  });

  it('pèse un outil de développement comme argument contraire', async () => {
    const devKill = KILL.replace('Threat name: demo.exe ', 'Threat name: claude.exe ');
    const { files, records } = await load([file('kill_report_x.csv', devKill)]);
    const a = analyze(files, records, new Map(), new Set(), OPTS);
    const inc = a.incidents[0]!;
    const v = buildVerdict(inc, a.threats.get(inc.uid)!, []);
    expect(v.againstMalicious[0]?.text).toMatch(/agent IA \(claude\.exe\)/);
  });
});

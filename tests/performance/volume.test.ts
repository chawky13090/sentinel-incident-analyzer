import { writeFileSync, mkdirSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { analyze } from '../../src/application/analyze';
import { renderXlsx } from '../../src/reporting/formats/xlsx';
import { workbook } from '../../src/reporting/tabular';
import { NO_PRIVACY } from '../../src/security/privacy';
import { load, OPTS } from '../helpers/pipeline';

/** Jeu synthétique volumineux (structure proche du jeu de démonstration). */
function synth(n: number): string {
  const recs = Array.from({ length: n }, (_, i) => ({
    threatInfo: {
      threatId: `P${i}`,
      threatName: `Detection-${i % 300}`,
      identifiedAt: new Date(Date.UTC(2026, 10, 1 + (i % 28), i % 24)).toISOString(),
      sha1: (i % 500).toString(16).padStart(40, 'a'),
      filePath: `C:\\Users\\Public\\t${i % 900}.exe`,
      processUser: `LAB\\u${i % 400}`
    },
    severity: ['High', 'Medium', 'Low'][i % 3],
    agentRealtimeInfo: { agentComputerName: `LAB-WS-${i % 700}` },
    agentDetectionInfo: { agentIpV4: `198.51.100.${i % 250}` },
    processes: [
      { name: 'explorer.exe', pid: 100, startTime: '2026-11-01T00:00:00Z' },
      {
        name: 'powershell.exe',
        pid: 200 + (i % 50),
        ppid: 100,
        commandLine: `powershell -c "Invoke-WebRequest https://h${i % 50}.example.test/a"`
      }
    ]
  }));
  return JSON.stringify({ data: recs });
}

const results: string[] = [];

describe('performances (jeux synthétiques)', () => {
  for (const n of [1_000, 10_000, 25_000]) {
    it(`${n} incidents`, async () => {
      const text = synth(n);
      const t0 = performance.now();
      const { files, records } = await load([{ name: 'big.json', bytes: new TextEncoder().encode(text) }]);
      const t1 = performance.now();
      const a = analyze(files, records, new Map(), new Set(), OPTS);
      const t2 = performance.now();
      const x = await renderXlsx(workbook(a, files, new Map(), NO_PRIVACY), 'p');
      const t3 = performance.now();
      expect(a.incidents).toHaveLength(n);
      results.push(
        `| ${n.toLocaleString('fr-FR')} | ${(text.length / 1048576).toFixed(1)} Mo | ${(t1 - t0).toFixed(0)} ms | ${(t2 - t1).toFixed(0)} ms | ${(t3 - t2).toFixed(0)} ms (${(x.length / 1048576).toFixed(1)} Mo) | ${a.correlations.length} | ${a.iocs.length} |`
      );
    }, 120_000);
  }
  it('écrit le relevé', () => {
    mkdirSync('docs', { recursive: true });
    writeFileSync(
      'docs/perf-results.md',
      `| Incidents | Taille JSON | Import + parsing + SHA-256 | Analyse complète | Export XLSX | Corrélations | IOC |\n|---|---|---|---|---|---|---|\n${results.join('\n')}\n\nMesuré sous Node.js ${process.version} (moteur V8, proche de Chrome/Edge) — ${new Date().toISOString().slice(0, 10)}.\n`
    );
  });
});

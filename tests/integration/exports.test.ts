import { mkdirSync, writeFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  buildReport,
  SECTIONS,
  type ReportOptions,
  jiraTicket,
  userMessage,
  infraSummary
} from '../../src/reporting/builders';
import { renderDocx } from '../../src/reporting/formats/docx';
import { renderPdf } from '../../src/reporting/formats/pdf';
import { renderHtml, renderMarkdown, renderText, toCsv } from '../../src/reporting/formats/text';
import { renderXlsx } from '../../src/reporting/formats/xlsx';
import { workbook } from '../../src/reporting/tabular';
import { NO_PRIVACY } from '../../src/security/privacy';
import { demo } from '../helpers/pipeline';
import { zipEntries } from '../helpers/zip';

const OUT = 'docs/examples';

const base = (kind: ReportOptions['kind'], uids: string[] = []): ReportOptions => ({
  kind,
  title: 'Rapport de démonstration — données synthétiques',
  author: 'Analyste démo',
  date: '2026-12-01',
  reference: 'DEMO-2026-001',
  classification: 'Diffusion restreinte',
  periodFrom: '',
  periodTo: '',
  incidentUids: uids,
  sections: [...SECTIONS],
  detail: 'full',
  privacy: NO_PRIVACY,
  includePersonalData: true,
  includeEvidence: true,
  includeCharts: true,
  includeIocs: true,
  analystComment: '',
  generatedAt: '2026-12-01T10:00:00.000Z'
});

describe('exports documentaires', () => {
  it('génère des rapports dans tous les formats', async () => {
    const { files, analysis } = await demo();
    mkdirSync(OUT, { recursive: true });
    const ctx = { analysis, files, triage: new Map() };
    const uids = analysis.incidents
      .filter((i) => ['1900000000000000001', '1900000000000000002'].includes(i.threatId?.value ?? ''))
      .map((i) => i.uid);
    const tech = buildReport(ctx, base('technical', uids));
    const pdf = renderPdf(tech);
    const docx = await renderDocx(tech);
    writeFileSync(`${OUT}/rapport_technique.pdf`, pdf);
    writeFileSync(`${OUT}/rapport_technique.docx`, docx);
    writeFileSync(`${OUT}/rapport_technique.html`, renderHtml(tech));
    writeFileSync(`${OUT}/rapport_technique.md`, renderMarkdown(tech));
    writeFileSync(`${OUT}/rapport_technique.txt`, renderText(tech));
    for (const k of ['managerial', 'recurrence', 'periodic'] as const) {
      const d = buildReport(ctx, { ...base(k), includePersonalData: k !== 'managerial' });
      writeFileSync(`${OUT}/rapport_${k}.pdf`, renderPdf(d));
      writeFileSync(`${OUT}/rapport_${k}.docx`, await renderDocx(d));
    }
    const xlsx = await renderXlsx(workbook(analysis, files, new Map(), NO_PRIVACY), 'Données');
    writeFileSync(`${OUT}/donnees.xlsx`, xlsx);
    const sheet = workbook(analysis, files, new Map(), NO_PRIVACY)[0]!;
    writeFileSync(`${OUT}/incidents.csv`, toCsv(sheet.head, sheet.rows));
    const first = analysis.incidents.find((i) => i.uid === uids[0])!;
    writeFileSync(`${OUT}/ticket_jira.txt`, jiraTicket(ctx, first, NO_PRIVACY));
    writeFileSync(`${OUT}/message_utilisateur.txt`, userMessage(first, NO_PRIVACY, 'Équipe SOC'));
    writeFileSync(`${OUT}/synthese_infra.txt`, infraSummary(ctx, first, NO_PRIVACY));

    const head = new TextDecoder('latin1').decode(pdf.subarray(0, 8));
    expect(head).toBe('%PDF-1.4');
    const pdfText = new TextDecoder('latin1').decode(pdf);
    expect(pdfText).not.toMatch(/\/JavaScript|\/JS|\/Launch|\/URI|\/OpenAction/);
    expect(pdfText.trimEnd().endsWith('%%EOF')).toBe(true);
    const d = zipEntries(docx);
    expect(d.has('word/document.xml')).toBe(true);
    expect(d.get('word/document.xml')).toContain('Détection');
    // Aucune macro VBA ni partie binaire embarquée.
    expect([...d.keys()].some((k) => k.includes('vbaProject') || k.endsWith('.bin'))).toBe(false);
    const x = zipEntries(xlsx);
    expect(x.get('xl/worksheets/sheet1.xml')).not.toContain('<f>');
    expect(x.get('xl/worksheets/sheet1.xml')).toContain('t="inlineStr"');
    const html = renderHtml(tech);
    expect(html).not.toMatch(/<script/i);
    expect(html).toContain("default-src 'none'");
  });

  it('neutralise les formules CSV', async () => {
    const { analysis, files } = await demo();
    const sheet = workbook(analysis, files, new Map(), NO_PRIVACY)[0]!;
    const csv = toCsv(sheet.head, sheet.rows);
    expect(csv).not.toMatch(/(^|;)=HYPERLINK/m);
  });
});

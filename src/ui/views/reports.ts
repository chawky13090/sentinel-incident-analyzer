import { download, MIME } from '../../infrastructure/download';
import {
  buildReport,
  infraSummary,
  jiraTicket,
  jiraUpdate,
  SECTION_LABELS,
  SECTIONS,
  userMessage,
  type ReportKind,
  type ReportOptions,
  type Section
} from '../../reporting/builders';
import type { Block, ReportDoc } from '../../reporting/model';
import { renderDocx } from '../../reporting/formats/docx';
import { renderPdf } from '../../reporting/formats/pdf';
import { renderHtml, renderMarkdown, renderText, toCsv } from '../../reporting/formats/text';
import { renderXlsx } from '../../reporting/formats/xlsx';
import { workbook } from '../../reporting/tabular';
import type { PrivacyOptions } from '../../security/privacy';
import { t } from '../../i18n/fr';
import { button, clear, el } from '../dom';
import { card, checkbox, copyBtn, emptyState, field, input, select, textarea, toast } from '../components';
import type { Ctx } from '../context';

const KINDS: [ReportKind, string][] = [
  ['technical', 'Rapport d’investigation technique'],
  ['managerial', 'Synthèse managériale'],
  ['recurrence', 'Rapport de récurrence'],
  ['periodic', 'Rapport périodique']
];

const today = (): string => new Date().toISOString().slice(0, 10);
const shift = (days: number): string => new Date(Date.now() - days * 86_400_000).toISOString().slice(0, 10);

export function reportsView(ctx: Ctx, preselect?: string): HTMLElement {
  const s = ctx.store.get();
  const a = s.analysis;
  if (!a) return emptyState(t.empty);
  const kind = select(KINDS, preselect ? 'technical' : 'managerial');
  const title = input('Rapport d’investigation');
  const author = input(s.settings.analyst);
  const date = input(today(), 'date');
  const ref = input('', 'text', { placeholder: 'ex. SOC-2026-042' });
  const classif = select(
    [
      ['Diffusion restreinte', 'Diffusion restreinte'],
      ['Interne', 'Interne'],
      ['Confidentiel', 'Confidentiel'],
      ['Public', 'Public']
    ],
    'Diffusion restreinte'
  );
  const from = input('', 'date');
  const to = input('', 'date');
  const preset = select(
    [
      ['', 'Période personnalisée'],
      ['1', 'Quotidien (24 h)'],
      ['7', 'Hebdomadaire (7 j)'],
      ['30', 'Mensuel (30 j)']
    ],
    ''
  );
  preset.addEventListener('change', () => {
    if (!preset.value) return;
    from.value = shift(Number(preset.value));
    to.value = today();
  });
  const incidents = el('select', {
    class: 'input',
    multiple: true,
    size: 8,
    'aria-label': 'Incidents inclus (aucun = tous)'
  });
  for (const i of a.incidents) {
    const o = el(
      'option',
      { value: i.uid },
      `${i.uid} — ${i.detectionName?.value ?? ''} — ${i.endpoint?.value ?? ''}`
    );
    if (preselect === i.uid) o.selected = true;
    incidents.append(o);
  }
  const sectionBoxes = SECTIONS.map((sec) => [sec, checkbox(SECTION_LABELS[sec], true)] as const);
  const detail = select(
    [
      ['summary', 'Synthétique'],
      ['standard', 'Standard'],
      ['full', 'Complet (avec données brutes)']
    ],
    'standard'
  );
  const [pdLbl, pd] = checkbox('Inclure les données personnelles', false);
  const [evLbl, ev] = checkbox('Inclure les preuves techniques', true);
  const [chLbl, ch] = checkbox('Inclure les graphiques', true);
  const [ioLbl, io] = checkbox('Inclure les IOC', true);
  const [anLbl, an] = checkbox('Anonymiser les utilisateurs', false);
  const [psLbl, psd] = checkbox('Pseudonymiser les postes', false);
  const [ipLbl, ip] = checkbox('Masquer les adresses IP', false);
  const [paLbl, pa] = checkbox('Masquer les chemins de profils', false);
  const comment = textarea('', 3);
  const privacy = (): PrivacyOptions => ({
    anonymizeUsers: an.checked,
    pseudonymizeHosts: psd.checked,
    maskIps: ip.checked,
    maskPaths: pa.checked
  });
  const options = (): ReportOptions => ({
    kind: kind.value as ReportKind,
    title: title.value.trim() || 'Rapport',
    author: author.value.trim(),
    date: date.value,
    reference: ref.value.trim(),
    classification: classif.value,
    periodFrom: from.value,
    periodTo: to.value,
    incidentUids: [...incidents.selectedOptions].map((o) => o.value),
    sections: sectionBoxes.filter(([, [, c]]) => c.checked).map(([sec]) => sec as Section),
    detail: detail.value as ReportOptions['detail'],
    privacy: privacy(),
    includePersonalData: pd.checked,
    includeEvidence: ev.checked,
    includeCharts: ch.checked,
    includeIocs: io.checked,
    analystComment: comment.value,
    generatedAt: new Date().toISOString()
  });

  const preview = el('div', { class: 'preview', id: 'report-preview' });
  const actions = el('div', { class: 'row export-actions' });
  let doc: ReportDoc | null = null;
  let editable: Block[] = [];
  const current = (): ReportDoc => ({ meta: doc!.meta, blocks: editable });
  const fname = (ext: string): string => `rapport_${options().kind}_${date.value || today()}.${ext}`;
  const generate = (): void => {
    doc = buildReport({ analysis: a, files: s.files, triage: s.triage }, options());
    editable = [...doc.blocks];
    clear(preview);
    preview.append(
      el('h2', {}, doc.meta.title),
      el(
        'p',
        { class: 'muted' },
        `${doc.meta.classification} — ${doc.meta.reference || 'sans référence'} — ${doc.meta.author} — ${doc.meta.period}`
      )
    );
    editable.forEach((b, idx) => preview.append(previewBlock(b, (nb) => (editable[idx] = nb))));
    clear(actions);
    actions.append(
      button('PDF', () => download(fname('pdf'), renderPdf(current()), MIME.pdf), 'btn btn-primary'),
      button(
        'DOCX',
        () => void renderDocx(current()).then((b) => download(fname('docx'), b, MIME.docx)),
        'btn btn-primary'
      ),
      button('HTML imprimable', () => download(fname('html'), renderHtml(current()), MIME.html), 'btn'),
      button('Markdown', () => download(fname('md'), renderMarkdown(current()), MIME.md), 'btn'),
      button('TXT', () => download(fname('txt'), renderText(current()), MIME.txt), 'btn'),
      button('JSON', () => download(fname('json'), JSON.stringify(current(), null, 2), MIME.json), 'btn'),
      button('Imprimer', () => window.print(), 'btn')
    );
    toast('Aperçu généré : les paragraphes et titres sont modifiables avant export.');
  };

  const dataExports = el(
    'div',
    { class: 'row' },
    button(
      'Classeur XLSX (incidents, IOC, constats, corrélations, MITRE, sources)',
      () =>
        void renderXlsx(workbook(a, s.files, s.triage, privacy()), 'Données SIA').then((b) =>
          download(`donnees_${today()}.xlsx`, b, MIME.xlsx)
        ),
      'btn'
    ),
    button(
      'Incidents CSV',
      () => {
        const sh = workbook(a, s.files, s.triage, privacy())[0]!;
        download(`incidents_${today()}.csv`, toCsv(sh.head, sh.rows), MIME.csv);
      },
      'btn'
    ),
    button(
      'Incidents JSON (exact)',
      () =>
        download(
          `incidents_${today()}.json`,
          JSON.stringify(
            { incidents: a.incidents, findings: a.findings, correlations: a.correlations, mitre: a.mitre },
            null,
            2
          ),
          MIME.json
        ),
      'btn'
    )
  );

  return el(
    'div',
    {},
    el(
      'div',
      { class: 'grid2' },
      card(
        'Paramètres du rapport',
        field('Type', kind),
        field('Titre', title),
        el('div', { class: 'row' }, field('Auteur', author), field('Date', date)),
        el('div', { class: 'row' }, field('Référence de dossier', ref), field('Classification', classif)),
        el('div', { class: 'row' }, field('Période', preset), field('Du', from), field('Au', to)),
        field('Incidents inclus (aucun = tous ceux de la période)', incidents),
        field('Niveau de détail', detail),
        field('Commentaire / conclusion de l’auteur', comment)
      ),
      card(
        'Contenu et confidentialité',
        el(
          'fieldset',
          {},
          el('legend', {}, 'Sections (rapport technique)'),
          ...sectionBoxes.map(([, [lbl]]) => lbl)
        ),
        el('fieldset', {}, el('legend', {}, 'Inclusions'), pdLbl, evLbl, chLbl, ioLbl),
        el(
          'fieldset',
          {},
          el('legend', {}, 'Masquage (si données personnelles incluses)'),
          anLbl,
          psLbl,
          ipLbl,
          paLbl
        ),
        el(
          'p',
          { class: 'muted' },
          'Sans données personnelles, utilisateurs, postes, IP et chemins de profils sont automatiquement pseudonymisés. Les noms de fichiers exportés ne contiennent aucune donnée d’investigation.'
        )
      )
    ),
    el('div', { class: 'row' }, button('Générer l’aperçu', generate, 'btn btn-primary')),
    actions,
    preview,
    card(
      'Exports de données',
      dataExports,
      el(
        'p',
        { class: 'muted' },
        'XLSX : toutes les valeurs sont des cellules texte, aucune formule. CSV : neutralisation des formules (préfixe apostrophe), ce qui modifie la valeur affichée — utilisez le JSON pour les preuves exactes.'
      )
    ),
    shortContents(ctx, preselect, privacy)
  );
}

function previewBlock(b: Block, update: (b: Block) => void): HTMLElement {
  if (b.t === 'h' || b.t === 'p') {
    const ta = textarea(b.text, b.t === 'h' ? 1 : Math.min(8, Math.ceil(b.text.length / 100) + 1));
    ta.classList.add(b.t === 'h' ? `pv-h${b.level}` : 'pv-p');
    ta.setAttribute('aria-label', b.t === 'h' ? 'Titre modifiable' : 'Paragraphe modifiable');
    ta.addEventListener('input', () => update({ ...b, text: ta.value }));
    return ta;
  }
  if (b.t === 'kv' || b.t === 'table') {
    const head = b.t === 'kv' ? ['Élément', 'Valeur'] : b.head;
    const rows = b.t === 'kv' ? b.rows : b.rows;
    const tbl = el(
      'table',
      { class: 'data' },
      el('thead', {}, el('tr', {}, ...head.map((h) => el('th', {}, h)))),
      el(
        'tbody',
        {},
        ...rows.slice(0, 200).map((r) => el('tr', {}, ...head.map((_, i) => el('td', {}, r[i] ?? ''))))
      )
    );
    return el(
      'div',
      { class: 'table-scroll' },
      b.t === 'table' && b.title ? el('p', { class: 'muted' }, b.title) : '',
      tbl,
      rows.length > 200
        ? el('p', { class: 'muted' }, `… ${rows.length - 200} ligne(s) supplémentaire(s) dans l’export.`)
        : ''
    );
  }
  if (b.t === 'list') return el('ul', {}, ...b.items.map((i) => el('li', {}, i)));
  if (b.t === 'code') return el('pre', {}, b.text);
  if (b.t === 'chart')
    return el(
      'div',
      {},
      el('p', { class: 'muted' }, b.title),
      el('ul', {}, ...b.data.map(([k, v]) => el('li', {}, `${k} : ${v}`)))
    );
  return el('hr', {});
}

function shortContents(ctx: Ctx, preselect: string | undefined, privacy: () => PrivacyOptions): HTMLElement {
  const s = ctx.store.get();
  const a = s.analysis!;
  const pick = select(
    a.incidents.map((i) => [i.uid, `${i.uid} — ${i.detectionName?.value ?? ''}`] as [string, string]),
    preselect ?? a.incidents[0]?.uid ?? ''
  );
  const what = select(
    [
      ['jira', 'Ticket Jira'],
      ['jira-update', 'Mise à jour Jira'],
      ['user', 'Message au collaborateur'],
      ['infra', 'Synthèse responsable infrastructure']
    ],
    'jira'
  );
  const since = input('', 'datetime-local', { 'aria-label': 'Nouveaux éléments depuis' });
  const out = textarea('', 14);
  out.classList.add('mono');
  out.setAttribute('aria-label', 'Contenu généré (modifiable)');
  const gen = (): void => {
    const inc = a.incidents.find((i) => i.uid === pick.value);
    if (!inc) return;
    const c = { analysis: a, files: s.files, triage: s.triage };
    out.value =
      what.value === 'jira'
        ? jiraTicket(c, inc, privacy())
        : what.value === 'jira-update'
          ? jiraUpdate(c, inc, since.value ? new Date(since.value).toISOString() : '')
          : what.value === 'user'
            ? userMessage(inc, privacy(), s.settings.analyst)
            : infraSummary(c, inc, privacy());
  };
  [pick, what, since].forEach((x) => x.addEventListener('change', gen));
  gen();
  return card(
    'Contenus courts (Jira, communications)',
    el(
      'div',
      { class: 'row' },
      field('Incident', pick),
      field('Contenu', what),
      field('Depuis (mise à jour Jira)', since)
    ),
    el(
      'p',
      { class: 'muted' },
      'Texte généré à partir des seules données documentées ; modifiable avant copie.'
    ),
    out,
    el(
      'div',
      { class: 'row' },
      copyBtn(() => out.value),
      button('Télécharger TXT', () => download(`${what.value}.txt`, out.value, MIME.txt), 'btn btn-small'),
      button('Régénérer', gen, 'btn btn-small')
    )
  );
}

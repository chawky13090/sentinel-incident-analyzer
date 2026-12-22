import { CANONICAL_FIELDS, type CanonicalField } from '../../normalization/field-map';
import { normKey } from '../../normalization/flatten';
import { button, el } from '../dom';
import { card, dataTable, input, select, toast } from '../components';
import type { Ctx } from '../context';

const KIND_FR: Record<string, string> = {
  'threats-json': 'Menaces (JSON)',
  'indicators-json': 'Indicateurs (JSON)',
  'generic-json': 'JSON générique',
  'threats-csv': 'Menaces (CSV)',
  'kill-report-csv': 'Kill Report (CSV)',
  'quarantine-report-csv': 'Quarantine Report (CSV)',
  'generic-csv': 'CSV générique',
  text: 'Texte'
};

export function importView(ctx: Ctx): HTMLElement {
  const s = ctx.store.get();
  const picker = el('input', {
    type: 'file',
    multiple: true,
    accept: '.json,.csv,.tsv,.txt,.log,.ndjson',
    class: 'sr-only',
    id: 'file-picker'
  });
  const run = (files: File[]): void => {
    if (!files.length) return;
    ctx.store
      .importFiles(files)
      .catch((e: unknown) => toast(e instanceof Error ? e.message : 'Import impossible.'));
  };
  picker.addEventListener('change', () => run([...(picker.files ?? [])]));
  const drop = el(
    'div',
    {
      class: 'dropzone',
      tabindex: 0,
      role: 'button',
      'aria-label': 'Déposer des fichiers ou appuyer sur Entrée pour choisir'
    },
    el('strong', {}, 'Déposez ici vos exports SentinelOne'),
    el('p', {}, 'JSON, CSV, TXT, Indicators, Kill Report, Quarantine Report — plusieurs fichiers à la fois.'),
    el(
      'p',
      { class: 'muted' },
      'Les fichiers sont lus localement par le navigateur. Rien n’est transmis ni enregistré sur le disque.'
    )
  );
  drop.addEventListener('click', () => picker.click());
  drop.addEventListener('keydown', (e) => (e.key === 'Enter' || e.key === ' ') && picker.click());
  drop.addEventListener('dragover', (e) => {
    e.preventDefault();
    drop.classList.add('over');
  });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => {
    e.preventDefault();
    drop.classList.remove('over');
    run([...(e.dataTransfer?.files ?? [])]);
  });
  const body = el(
    'div',
    {},
    card(
      'Importer',
      drop,
      picker,
      el(
        'div',
        { class: 'row' },
        button('Charger le jeu de démonstration (synthétique)', () => void ctx.store.loadDemo(), 'btn'),
        s.busy ? button('Annuler', () => ctx.store.cancel(), 'btn btn-danger') : ''
      )
    )
  );
  if (s.files.length) {
    body.append(
      card(
        'Fichiers importés',
        dataTable(
          s.files,
          [
            { label: 'Fichier', value: (f) => f.name },
            { label: 'Type détecté', value: (f) => KIND_FR[f.kind] ?? f.kind },
            { label: 'Taille', value: (f) => `${f.size} o` },
            {
              label: 'Encodage',
              value: (f) =>
                `${f.encoding}${f.delimiter ? ` · sép. « ${f.delimiter === '\t' ? 'TAB' : f.delimiter} »` : ''}`
            },
            { label: 'Enreg.', value: (f) => String(f.recordCount) },
            { label: 'SHA-256', value: (f) => f.sha256, mono: true },
            {
              label: 'Anomalies',
              value: (f) => f.issues.map((i) => i.message).join(' '),
              render: (f) =>
                el(
                  'ul',
                  { class: 'issues' },
                  ...f.issues.map((i) => el('li', { class: `issue-${i.level}` }, i.message))
                )
            }
          ],
          { filter: false }
        )
      )
    );
    const unatt = s.analysis?.unattachedIndicators ?? [];
    if (unatt.length) {
      body.append(
        card(
          'Indicateurs non rattachés',
          el(
            'p',
            {},
            'Ces fichiers d’indicateurs ne contiennent pas de Threat ID. Vous pouvez les rattacher manuellement à une menace (qualification manuelle).'
          ),
          ...unatt.map((u) => {
            const f = s.files.find((x) => x.id === u.fileId);
            const i = input(s.indicatorLinks[u.fileId] ?? '', 'text', {
              placeholder: 'Threat ID',
              'aria-label': 'Threat ID'
            });
            return el(
              'div',
              { class: 'row' },
              el('span', {}, `${f?.name ?? u.fileId} (${u.count} indicateur(s)) `),
              i,
              button('Rattacher', () => ctx.store.linkIndicators(u.fileId, i.value), 'btn btn-small')
            );
          })
        )
      );
    }
    body.append(mappingCard(ctx));
  }
  return body;
}

function mappingCard(ctx: Ctx): HTMLElement {
  const s = ctx.store.get();
  const cols = new Set<string>();
  for (const f of s.files) if (f.kind !== 'text') f.columns.slice(0, 200).forEach((c) => cols.add(c));
  const opts: [string, string][] = [
    ['', '— automatique —'],
    ...CANONICAL_FIELDS.map((c) => [c, c] as [string, string])
  ];
  const rows = [...cols].sort().map((c) => {
    const key = normKey(c);
    const sel = select(opts, s.mapping[key] ?? '');
    sel.setAttribute('aria-label', `Champ canonique pour ${c}`);
    sel.addEventListener('change', () => ctx.store.setMapping(key, sel.value as CanonicalField | ''));
    return { c, sel };
  });
  return card(
    'Association manuelle des champs',
    el(
      'p',
      { class: 'muted' },
      'Les correspondances automatiques reposent sur des noms de champs usuels et peuvent être inexactes selon le type d’export. Une association manuelle prime et est signalée « Qualification manuelle » dans l’investigation. Seules les colonnes de premier niveau sont listées.'
    ),
    dataTable(
      rows,
      [
        { label: 'Champ source', value: (r) => r.c, mono: true },
        { label: 'Champ canonique', value: (r) => r.sel.value, render: (r) => r.sel }
      ],
      { pageSize: 25 }
    )
  );
}

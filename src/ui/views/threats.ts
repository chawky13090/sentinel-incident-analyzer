import type { Incident } from '../../domain/types';
import { familyDistribution, type ThreatAssessment } from '../../threats/classify';
import { FAMILIES, familyById, type ThreatFamily } from '../../threats/taxonomy';
import { t } from '../../i18n/fr';
import { barChart } from '../../visualization/charts';
import { el } from '../dom';
import { badge, card, copyBtn, dataTable, emptyState, kv, sevBadge, stat } from '../components';
import type { Ctx } from '../context';

const CONF = { high: 'élevée', medium: 'moyenne', low: 'faible' } as const;
const PRIO_HINT = {
  P1: 'Traitement immédiat',
  P2: 'Traitement prioritaire',
  P3: 'Traitement planifié',
  P4: 'Traitement courant'
} as const;

export const priorityBadge = (p: ThreatAssessment['priority']): HTMLElement =>
  badge(p, `prio prio-${p.toLowerCase()}`);

export const familyLabel = (a: ThreatAssessment | undefined): string =>
  a?.primary ? familyById(a.primary).label : 'Non classé';

const list = (items: readonly string[]): HTMLElement => el('ul', {}, ...items.map((x) => el('li', {}, x)));

/** Fiche explicative d'une famille de menace. */
export function familySheet(f: ThreatFamily, open = true): HTMLElement {
  const d = el('details', { class: 'threat-sheet' });
  d.open = open;
  d.append(
    el(
      'summary',
      {},
      el('strong', {}, f.label),
      ' ',
      sevBadge(f.baseSeverity),
      ' ',
      el('span', { class: 'muted' }, 'gravité de référence')
    ),
    el('p', {}, el('strong', {}, 'Définition — '), f.definition),
    el('p', {}, el('strong', {}, 'Fonctionnement — '), f.howItWorks),
    el('h4', {}, 'Impacts possibles'),
    list(f.impacts),
    el('h4', {}, 'Artefacts caractéristiques'),
    list(f.artefacts),
    el('h4', {}, 'Éléments à vérifier'),
    list(f.toVerify),
    el('h4', {}, 'Questions d’investigation'),
    list(f.questions),
    el('h4', {}, 'Traitement'),
    el('p', {}, f.handling),
    f.mitreTactics.length
      ? el('p', { class: 'muted' }, `Tactiques ATT&CK associées : ${f.mitreTactics.join(', ')}`)
      : ''
  );
  return d;
}

/** Onglet « Menace » d'un incident : qualification, récapitulatif et fiche. */
export function threatPanel(a: ThreatAssessment, inc: Incident): HTMLElement {
  const fam = a.primary ? familyById(a.primary) : null;
  const qual = card(
    'Qualification de la menace',
    el(
      'p',
      { class: 'note' },
      'Qualification déduite automatiquement de la classification fournie par la source et des comportements relevés. Elle ne remplace ni la sévérité SentinelOne ni la qualification de l’analyste, et ne conclut jamais à un faux positif.'
    ),
    kv([
      [
        'Famille principale',
        el('span', {}, el('strong', {}, familyLabel(a)), ' ', badge('Déduit', 'cert cert-deduced'))
      ],
      [
        'Familles secondaires',
        a.secondary.length ? a.secondary.map((x) => familyById(x).label).join(', ') : 'aucune'
      ],
      ['Confiance', CONF[a.confidence]],
      ['Sévérité SentinelOne (observée)', sevBadge(inc.severity.value)],
      ['Gravité estimée de la famille', a.estimatedSeverity ? sevBadge(a.estimatedSeverity) : 'non estimée'],
      [
        'Priorité de traitement',
        el('span', {}, priorityBadge(a.priority), ` ${PRIO_HINT[a.priority]} — ${a.priorityReason}`)
      ]
    ]),
    el('h4', {}, 'Justification'),
    list(a.justification),
    a.scores.length
      ? dataTable(
          a.scores,
          [
            { label: 'Famille', value: (s) => familyById(s.family).label },
            {
              label: 'Score',
              value: (s) => String(s.score).padStart(3, '0'),
              render: (s) => String(s.score)
            },
            { label: 'Indices', value: (s) => s.reasons.join(' | ') }
          ],
          { pageSize: 10 }
        )
      : ''
  );
  const recap = card(
    'Récapitulatif',
    el('p', { class: 'recap' }, a.recap),
    copyBtn(() => a.recap, 'Copier le récapitulatif')
  );
  return el(
    'div',
    {},
    qual,
    recap,
    fam
      ? card('Fiche de la menace', familySheet(fam))
      : card(
          'Fiche de la menace',
          el(
            'p',
            { class: 'muted' },
            'Incident non classé : aucune fiche ne s’applique. Consulter l’onglet Comportements et les données brutes.'
          )
        )
  );
}

/** Vue « Menaces » : répartition par famille, priorités et encyclopédie des familles. */
export function threatsView(ctx: Ctx): HTMLElement {
  const s = ctx.store.get();
  const a = s.analysis;
  const encyclopedia = card(
    `Encyclopédie des menaces (${FAMILIES.length} familles)`,
    el(
      'p',
      { class: 'muted' },
      'Fiches génériques de référence : définition, fonctionnement, impacts, artefacts, vérifications et questions d’investigation.'
    ),
    ...FAMILIES.map((f) => familySheet(f, false))
  );
  if (!a) return el('div', {}, emptyState(t.empty), encyclopedia);
  const all = a.incidents.map((i) => ({ inc: i, th: a.threats.get(i.uid)! }));
  const prio = (['P1', 'P2', 'P3', 'P4'] as const).map(
    (p) => [p, all.filter((x) => x.th.priority === p).length] as const
  );
  const dist = familyDistribution(all.map((x) => x.th));
  const stats = el(
    'div',
    { class: 'stats' },
    ...prio.map(([p, n]) => stat(`Priorité ${p} — ${PRIO_HINT[p]}`, n)),
    stat('Familles distinctes', dist.filter((d) => d.id !== 'unclassified').length),
    stat('Non classés', dist.find((d) => d.id === 'unclassified')?.count ?? 0)
  );
  const chart = card(
    'Répartition par famille de menace',
    barChart(
      dist.map((d) => [d.label, d.count] as [string, number]),
      { label: 'Répartition par famille de menace' }
    )
  );
  const table = card(
    'Incidents par priorité',
    dataTable(
      [...all].sort((x, y) => x.th.priority.localeCompare(y.th.priority)),
      [
        { label: 'Priorité', value: (x) => x.th.priority, render: (x) => priorityBadge(x.th.priority) },
        { label: 'Incident', value: (x) => x.inc.uid },
        { label: 'Famille', value: (x) => familyLabel(x.th) },
        { label: 'Confiance', value: (x) => CONF[x.th.confidence] },
        {
          label: 'Sévérité source',
          value: (x) => x.inc.severity.value,
          render: (x) => sevBadge(x.inc.severity.value)
        },
        { label: 'Détection', value: (x) => x.inc.detectionName?.value ?? '—' },
        { label: 'Poste', value: (x) => x.inc.endpoint?.value ?? '—' }
      ],
      { pageSize: 50, onRow: (x) => ctx.go({ name: 'incident', uid: x.inc.uid, tab: 'threat' }) }
    )
  );
  return el(
    'div',
    {},
    stats,
    el(
      'div',
      { class: 'grid2' },
      chart,
      card(
        'Lecture',
        el(
          'p',
          {},
          'Priorité = la plus forte entre la sévérité indiquée par SentinelOne (observée) et la gravité de référence de la famille de menace déduite. P1 : critique, P2 : élevée, P3 : moyenne, P4 : faible ou informative.'
        ),
        el(
          'p',
          { class: 'muted' },
          'Toutes les qualifications de cette vue sont déduites : à confirmer par l’analyste dans l’onglet Qualification.'
        )
      )
    ),
    table,
    encyclopedia
  );
}

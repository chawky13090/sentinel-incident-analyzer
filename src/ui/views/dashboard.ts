import { SEVERITIES } from '../../domain/types';
import { t } from '../../i18n/fr';
import { STATUS_LABELS } from '../../session/triage';
import { barChart, columnChart } from '../../visualization/charts';
import { button, el } from '../dom';
import { card, emptyState, stat } from '../components';
import type { Ctx } from '../context';

export function dashboardView(ctx: Ctx): HTMLElement {
  const s = ctx.store.get();
  const a = s.analysis;
  if (!a) {
    return emptyState(
      t.empty,
      button('Importer des fichiers', () => ctx.go({ name: 'import' }), 'btn btn-primary'),
      ' ',
      button('Mode démonstration', () => void ctx.store.loadDemo(), 'btn')
    );
  }
  const st = a.stats;
  const grid = el(
    'div',
    { class: 'stats' },
    stat('Incidents', st.incidents),
    stat('Détections uniques', st.uniqueDetections),
    stat('Postes concernés', st.endpoints),
    stat('Utilisateurs concernés', st.users),
    stat('Processus arrêtés', st.killed, 'Incidents avec une action « kill » documentée'),
    stat('Quarantaines', st.quarantined, 'Incidents avec une action de quarantaine documentée'),
    stat('Remédiations documentées', st.remediated),
    stat('Incidents récurrents', st.recurring, 'Même détection ou même hash sur ≥ 2 jours'),
    stat('En attente de qualification', st.pending)
  );
  const sevKeys = SEVERITIES.filter((k) => st.bySeverity[k] > 0);
  const sev = sevKeys.map((k) => [t.severity[k], st.bySeverity[k]] as [string, number]);
  const status = Object.entries(STATUS_LABELS).map(
    ([k, l]) => [l, st.byStatus[k as keyof typeof st.byStatus]] as [string, number]
  );
  return el(
    'div',
    {},
    grid,
    el(
      'div',
      { class: 'grid2' },
      card(
        'Répartition par sévérité',
        barChart(sev, { label: 'Répartition par sévérité', barClass: (i) => `bar-${sevKeys[i] ?? 'info'}` }),
        st.bySeverity.unknown
          ? el(
              'p',
              { class: 'muted' },
              'Sévérité « non renseignée » : la source ne fournit pas de champ de sévérité interprétable.'
            )
          : ''
      ),
      card('Statuts de traitement', barChart(status, { label: 'Statuts de traitement' })),
      card(
        'Répartition temporelle (par jour, UTC)',
        columnChart(st.byDay, 'Incidents par jour'),
        st.undated
          ? el(
              'p',
              { class: 'muted' },
              `${st.undated} incident(s) sans horodatage exploitable non représenté(s).`
            )
          : ''
      ),
      card('Principales détections', barChart(st.topDetections, { label: 'Principales détections' })),
      card('Principaux processus', barChart(st.topProcesses, { label: 'Principaux processus' })),
      card('Principaux postes', barChart(st.topEndpoints, { label: 'Principaux postes' }))
    ),
    a.warnings.length ? card('Avertissements', el('ul', {}, ...a.warnings.map((w) => el('li', {}, w)))) : ''
  );
}

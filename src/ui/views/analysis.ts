import { SEVERITIES, type Severity } from '../../domain/types';
import { RULES } from '../../detection-rules/rules';
import { t } from '../../i18n/fr';
import { download, MIME } from '../../infrastructure/download';
import { defang } from '../../indicators/extract';
import { filterTimeline } from '../../investigation/timeline';
import { ATTACK_VERSION, techniqueById, TECHNIQUES } from '../../mitre/attack-subset';
import { mappingKey } from '../../mitre/mapping';
import { toCsv } from '../../reporting/formats/text';
import { emptyTriage, STATUS_LABELS } from '../../session/triage';
import { columnChart } from '../../visualization/charts';
import { button, clear, el } from '../dom';
import {
  badge,
  card,
  certBadge,
  copyBtn,
  dataTable,
  emptyState,
  input,
  provText,
  select
} from '../components';
import type { Ctx } from '../context';

export function timelineView(ctx: Ctx): HTMLElement {
  const s = ctx.store.get();
  const a = s.analysis;
  if (!a) return emptyState(t.empty);
  const from = input('', 'date', { 'aria-label': 'Du' });
  const to = input('', 'date', { 'aria-label': 'Au' });
  const user = input('', 'search', { placeholder: 'Utilisateur', 'aria-label': 'Utilisateur' });
  const host = input('', 'search', { placeholder: 'Poste', 'aria-label': 'Poste' });
  const sev = select(
    [['', 'Toutes sévérités'], ...SEVERITIES.map((x) => [x, t.severity[x]] as [string, string])],
    ''
  );
  sev.setAttribute('aria-label', 'Filtrer par sévérité');
  const inc = input('', 'search', { placeholder: 'Incident (INC-…)', 'aria-label': 'Incident' });
  const out = el('div', {});
  const draw = (): void => {
    const ev = filterTimeline(a.timeline, {
      from: from.value ? `${from.value}T00:00:00.000Z` : undefined,
      to: to.value ? `${to.value}T23:59:59.999Z` : undefined,
      user: user.value || undefined,
      endpoint: host.value || undefined,
      severity: (sev.value || undefined) as Severity | undefined,
      incidentUid: inc.value.trim().toUpperCase() || undefined
    });
    const perDay = new Map<string, number>();
    ev.forEach(
      (e) =>
        e.at &&
        e.kind === 'detection' &&
        perDay.set(e.at.slice(0, 10), (perDay.get(e.at.slice(0, 10)) ?? 0) + 1)
    );
    clear(out);
    out.append(
      card(
        'Détections par jour (UTC)',
        columnChart(
          [...perDay].sort((x, y) => x[0].localeCompare(y[0])),
          'Détections par jour'
        )
      ),
      dataTable(
        ev,
        [
          { label: 'Horodatage (UTC)', value: (e) => e.at ?? '—' },
          { label: 'Incident', value: (e) => e.incidentUid },
          {
            label: 'Type',
            value: (e) =>
              ({
                detection: 'Détection',
                process: 'Processus',
                indicator: 'Indicateur',
                mitigation: 'Mitigation',
                analyst: 'Analyste'
              })[e.kind]
          },
          { label: 'Événement', value: (e) => e.label },
          { label: 'Poste', value: (e) => e.endpoint ?? '' },
          { label: 'Utilisateur', value: (e) => e.user ?? '' },
          { label: 'Nature', value: (e) => e.certainty, render: (e) => certBadge(e.certainty) }
        ],
        { onRow: (e) => ctx.go({ name: 'incident', uid: e.incidentUid, tab: 'timeline' }), pageSize: 100 }
      )
    );
  };
  [from, to, user, host, sev, inc].forEach((x) => x.addEventListener('input', draw));
  sev.addEventListener('change', draw);
  draw();
  return el(
    'div',
    {},
    el('div', { class: 'filters' }, from, to, user, host, sev, inc),
    el(
      'p',
      { class: 'muted' },
      'Seuls les événements horodatés par la source ou par l’analyste figurent dans la chronologie ; les horodatages sources sont conservés dans l’investigation.'
    ),
    out
  );
}

export function correlationView(ctx: Ctx): HTMLElement {
  const a = ctx.store.get().analysis;
  if (!a) return emptyState(t.empty);
  return el(
    'div',
    {},
    card(
      'Corrélations',
      el(
        'p',
        { class: 'muted' },
        'Chaque lien est justifié et assorti d’un niveau de confiance et de ses limites. Les incidents ne sont jamais fusionnés automatiquement.'
      ),
      dataTable(
        a.correlations,
        [
          { label: 'Type', value: (c) => c.kind },
          { label: 'Justification', value: (c) => c.justification },
          {
            label: 'Confiance',
            value: (c) => c.confidence,
            render: (c) => badge(c.confidence, `conf-${c.confidence}`)
          },
          { label: 'Incidents', value: (c) => c.incidentUids.join(', ') },
          { label: 'Données', value: (c) => c.data, mono: true },
          { label: 'Limites', value: (c) => c.limits }
        ],
        { onRow: (c) => ctx.go({ name: 'incident', uid: c.incidentUids[0]!, tab: 'correlation' }) }
      )
    ),
    card(
      'Récurrences',
      dataTable(a.recurrences, [
        { label: 'Base', value: (r) => (r.basis === 'hash' ? 'Même empreinte' : 'Même détection') },
        { label: 'Clé', value: (r) => r.key, mono: true },
        { label: 'Incidents', value: (r) => String(r.incidentUids.length) },
        { label: 'Jours', value: (r) => r.days.join(', ') },
        { label: 'Postes', value: (r) => r.endpoints.join(', ') },
        { label: 'Utilisateurs', value: (r) => r.users.join(', ') }
      ])
    )
  );
}

export function iocView(ctx: Ctx): HTMLElement {
  const a = ctx.store.get().analysis;
  if (!a) return emptyState(t.empty);
  const types = [...new Set(a.iocs.map((i) => i.type))].sort();
  const type = select([['', 'Tous types'], ...types.map((x) => [x, x] as [string, string])], '');
  type.setAttribute('aria-label', 'Filtrer par type d’IOC');
  const out = el('div', {});
  const rows = (): typeof a.iocs => a.iocs.filter((i) => !type.value || i.type === type.value);
  const draw = (): void => {
    clear(out);
    out.append(
      dataTable(
        rows(),
        [
          { label: 'Type', value: (i) => i.type },
          {
            label: 'Valeur (non active)',
            value: (i) => (i.type === 'url' || i.type === 'domain' ? defang(i.value) : i.value),
            mono: true
          },
          { label: 'Nature', value: (i) => i.certainty, render: (i) => certBadge(i.certainty) },
          { label: 'Occurrences', value: (i) => String(i.occurrences) },
          { label: 'Incidents', value: (i) => i.incidentUids.join(', ') || 'non rattaché' },
          { label: 'Provenance', value: (i) => i.sources.slice(0, 3).map(provText).join(' | ') },
          { label: 'Copier', value: () => '', render: (i) => copyBtn(() => i.value) }
        ],
        { pageSize: 100 }
      )
    );
  };
  type.addEventListener('change', draw);
  draw();
  const exportCsv = (): void =>
    download(
      'iocs.csv',
      toCsv(
        ['type', 'valeur', 'nature', 'occurrences', 'incidents'],
        rows().map((i) => [i.type, i.value, i.certainty, i.occurrences, i.incidentUids.join(' ')])
      ),
      MIME.csv
    );
  const exportJson = (): void => download('iocs.json', JSON.stringify(rows(), null, 2), MIME.json);
  return el(
    'div',
    {},
    el(
      'div',
      { class: 'filters' },
      type,
      button('Exporter CSV', exportCsv, 'btn'),
      button('Exporter JSON', exportJson, 'btn')
    ),
    el(
      'p',
      { class: 'muted' },
      'URL et domaines affichés sous forme neutralisée (hxxp, [.]). La copie fournit la valeur exacte. Aucune vérification externe n’est effectuée. L’export CSV neutralise les formules ; le JSON conserve les valeurs exactes.'
    ),
    out
  );
}

export function mitreView(ctx: Ctx): HTMLElement {
  const a = ctx.store.get().analysis;
  if (!a) return emptyState(t.empty);
  const tactics = new Map<string, Map<string, number>>();
  for (const m of a.mitre) {
    const tech = techniqueById(m.techniqueId);
    for (const tac of tech?.tactics ?? ['Hors référentiel local']) {
      const mm = tactics.get(tac) ?? new Map<string, number>();
      mm.set(m.techniqueId, (mm.get(m.techniqueId) ?? 0) + 1);
      tactics.set(tac, mm);
    }
  }
  const matrix = el('div', {
    class: 'matrix',
    tabindex: 0,
    role: 'region',
    'aria-label': 'Matrice MITRE ATT&CK (défilement horizontal)'
  });
  for (const [tac, techs] of tactics) {
    matrix.append(
      el(
        'div',
        { class: 'matrix-col' },
        el('h4', {}, tac),
        ...[...techs].map(([id, n]) =>
          el(
            'div',
            { class: 'matrix-cell', title: techniqueById(id)?.name ?? id },
            `${id} ${techniqueById(id)?.name ?? ''} (${n})`
          )
        )
      )
    );
  }
  return el(
    'div',
    {},
    card(
      'Couverture observée',
      el(
        'p',
        { class: 'muted' },
        `Référentiel local : ${ATTACK_VERSION} — ${TECHNIQUES.length} techniques. Origine distinguée : SentinelOne (source) / moteur local (déduit, non validé par défaut).`
      ),
      matrix
    ),
    card(
      'Correspondances',
      dataTable(a.mitre, [
        { label: 'Incident', value: (m) => m.incidentUid },
        { label: 'Technique', value: (m) => m.techniqueId },
        { label: 'Nom', value: (m) => techniqueById(m.techniqueId)?.name ?? '' },
        { label: 'Origine', value: (m) => m.origin },
        { label: 'Preuve', value: (m) => m.evidence },
        { label: 'Confiance', value: (m) => m.confidence },
        {
          label: 'Validation',
          value: (m) => (m.validated ? 'oui' : 'non'),
          render: (m) =>
            button(
              m.validated ? 'Validée ✓' : 'Valider',
              () => ctx.store.toggleMitre(mappingKey(m)),
              'btn btn-small'
            )
        }
      ])
    )
  );
}

export function aiView(ctx: Ctx): HTMLElement {
  const s = ctx.store.get();
  const a = s.analysis;
  if (!a) return emptyState(t.empty);
  const uids = new Set(a.findings.filter((f) => f.ruleId === 'SIA-R009').map((f) => f.incidentUid));
  const list = a.incidents.filter((i) => uids.has(i.uid));
  const app = (uid: string): string =>
    a.findings
      .find((f) => f.incidentUid === uid && f.ruleId === 'SIA-R009')
      ?.evidence[0]?.text.split(' : ')[0] ?? '';
  const byApp = new Map<string, number>();
  list.forEach((i) => byApp.set(app(i.uid), (byApp.get(app(i.uid)) ?? 0) + 1));
  return el(
    'div',
    {},
    card(
      'Incidents impliquant des assistants ou agents IA',
      el(
        'p',
        { class: 'muted' },
        'Identification par correspondance textuelle (nom, chemin, ligne de commande) : information déduite. Le nom d’un éditeur ne prouve ni la légitimité ni l’authenticité d’un binaire. Aucun faux positif n’est conclu automatiquement.'
      ),
      el('ul', {}, ...[...byApp].map(([k, n]) => el('li', {}, `${k} : ${n} incident(s)`)))
    ),
    dataTable(
      list,
      [
        { label: 'Incident', value: (i) => i.uid },
        { label: 'Application (déduite)', value: (i) => app(i.uid) },
        { label: 'Date (UTC)', value: (i) => i.detectedAt?.value ?? '' },
        { label: 'Utilisateur', value: (i) => i.user?.value ?? '' },
        { label: 'Poste', value: (i) => i.endpoint?.value ?? '' },
        {
          label: 'Lance un interpréteur',
          value: (i) =>
            a.findings.some((f) => f.incidentUid === i.uid && f.ruleId === 'SIA-R010') ? 'oui' : 'non'
        },
        {
          label: 'Action SentinelOne',
          value: (i) => [...new Set(i.mitigations.map((m) => m.action))].join(', ') || '—'
        },
        {
          label: 'Contexte documenté',
          value: (i) => ((s.triage.get(i.uid) ?? emptyTriage()).aiContext.userResponse ? 'oui' : 'non')
        },
        { label: 'Statut', value: (i) => STATUS_LABELS[(s.triage.get(i.uid) ?? emptyTriage()).status] }
      ],
      { onRow: (i) => ctx.go({ name: 'incident', uid: i.uid, tab: 'ai' }) }
    )
  );
}

export function rulesView(): HTMLElement {
  return el(
    'div',
    {},
    el(
      'p',
      { class: 'muted' },
      'Règles passives : elles analysent uniquement le texte des données importées et n’exécutent jamais leur contenu. Un déclenchement est une information déduite à vérifier.'
    ),
    ...RULES.map((r) =>
      card(
        `${r.id} v${r.version} — ${r.title}`,
        el(
          'dl',
          { class: 'kv' },
          el('dt', {}, 'Description'),
          el('dd', {}, r.description),
          el('dt', {}, 'Conditions'),
          el('dd', {}, r.conditions),
          el('dt', {}, 'Justification'),
          el('dd', {}, r.rationale),
          el('dt', {}, 'Données nécessaires'),
          el('dd', {}, r.requiredData.join(', ')),
          el('dt', {}, 'Confiance'),
          el('dd', {}, r.confidence),
          el('dt', {}, 'Limites'),
          el('dd', {}, r.limitations),
          el('dt', {}, 'MITRE'),
          el('dd', {}, r.mitre.join(', ') || '—'),
          el('dt', {}, 'Référence'),
          el('dd', {}, r.references.length ? el('code', {}, r.references.join(' ')) : '—')
        )
      )
    )
  );
}

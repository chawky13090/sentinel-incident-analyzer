import { verdictPanel } from './verdict';
import type { Incident, ProcessInfo, TriageStatus } from '../../domain/types';
import { SEVERITIES, TRIAGE_STATUSES } from '../../domain/types';
import { t } from '../../i18n/fr';
import { download, MIME } from '../../infrastructure/download';
import { defang } from '../../indicators/extract';
import { buildProcessForest } from '../../investigation/process-tree';
import { mappingKey } from '../../mitre/mapping';
import { techniqueById } from '../../mitre/attack-subset';
import { RULES } from '../../detection-rules/rules';
import { emptyTriage, STATUS_LABELS } from '../../session/triage';
import { exportableSvg, processTreeSvg, svgToPng } from '../../visualization/tree-view';
import { button, clear, el } from '../dom';
import {
  badge,
  card,
  certBadge,
  checkbox,
  dataTable,
  emptyState,
  factView,
  field,
  input,
  kv,
  provText,
  select,
  sevBadge,
  textarea,
  toast
} from '../components';
import type { Ctx } from '../context';
import { familyLabel, priorityBadge, threatPanel } from './threats';

/** Texte indexé pour la recherche globale. */
export function searchText(i: Incident, status: string, jira: string): string {
  return [
    i.uid,
    i.threatId?.value,
    i.incidentId?.value,
    i.storylineId?.value,
    i.detectionName?.value,
    i.user?.value,
    i.endpoint?.value,
    i.classification?.value,
    status,
    jira,
    ...i.ips.map((x) => x.value),
    ...i.files.map((x) => x.value),
    ...i.processes.flatMap((p) => [
      p.name?.value,
      p.path?.value,
      p.commandLine?.value,
      p.sha1?.value,
      p.sha256?.value,
      p.md5?.value
    ])
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
}

export function incidentsView(ctx: Ctx, query = ''): HTMLElement {
  const s = ctx.store.get();
  const a = s.analysis;
  if (!a) return emptyState(t.empty);
  const q = input(query, 'search', {
    placeholder: 'Rechercher…',
    'aria-label': 'Rechercher dans les incidents'
  });
  const sev = select(
    [['', 'Toutes sévérités'], ...SEVERITIES.map((x) => [x, t.severity[x]] as [string, string])],
    ''
  );
  sev.setAttribute('aria-label', 'Filtrer par sévérité');
  const st = select(
    [['', 'Tous statuts'], ...TRIAGE_STATUSES.map((x) => [x, STATUS_LABELS[x]] as [string, string])],
    ''
  );
  st.setAttribute('aria-label', 'Filtrer par statut');
  const [incLbl, incompleteOnly] = checkbox('Données incomplètes uniquement', false);
  const [dupLbl, hideDup] = checkbox('Masquer les doublons potentiels', false);
  const host = el('div', {});
  const draw = (): void => {
    const qq = q.value.toLowerCase().trim();
    const rows = a.incidents.filter((i) => {
      const tr = s.triage.get(i.uid) ?? emptyTriage();
      if (sev.value && i.severity.value !== sev.value) return false;
      if (st.value && tr.status !== st.value) return false;
      if (incompleteOnly.checked && i.incomplete.length === 0) return false;
      if (hideDup.checked && i.duplicateOf) return false;
      if (qq) {
        const hay =
          `${searchText(i, STATUS_LABELS[tr.status], tr.jiraRef)} ${tr.notes} ${tr.conclusion} ${tr.businessImpact}`.toLowerCase();
        return qq.split(/\s+/).every((w) => hay.includes(w));
      }
      return true;
    });
    clear(host);
    host.append(
      dataTable(
        rows,
        [
          { label: 'Incident', value: (i) => i.uid },
          {
            label: 'Date (UTC)',
            value: (i) =>
              i.detectedAt && i.detectedAt.certainty !== 'unavailable'
                ? i.detectedAt.value.replace('T', ' ').slice(0, 19)
                : '—'
          },
          { label: 'Détection', value: (i) => i.detectionName?.value ?? '—' },
          {
            label: 'Sévérité',
            value: (i) => String(SEVERITIES.indexOf(i.severity.value)),
            render: (i) => sevBadge(i.severity.value)
          },
          {
            label: 'Priorité',
            value: (i) => a.threats.get(i.uid)?.priority ?? 'P4',
            render: (i) => priorityBadge(a.threats.get(i.uid)?.priority ?? 'P4')
          },
          { label: 'Menace', value: (i) => familyLabel(a.threats.get(i.uid)) },
          { label: 'Poste', value: (i) => i.endpoint?.value ?? '—' },
          { label: 'Utilisateur', value: (i) => i.user?.value ?? '—' },
          { label: 'Statut', value: (i) => STATUS_LABELS[(s.triage.get(i.uid) ?? emptyTriage()).status] },
          {
            label: 'Signaux',
            value: (i) => String(a.findings.filter((f) => f.incidentUid === i.uid).length),
            render: (i) => {
              const n = a.findings.filter((f) => f.incidentUid === i.uid).length;
              return el(
                'span',
                {},
                n ? badge(`${n} règle(s)`, 'b-info') : '',
                i.duplicateOf ? badge('doublon ?', 'b-warn') : '',
                i.incomplete.length ? badge('incomplet', 'b-muted') : ''
              );
            }
          }
        ],
        {
          onRow: (i) => ctx.go({ name: 'incident', uid: i.uid }),
          filter: false,
          caption: 'Liste des incidents'
        }
      )
    );
  };
  [q, sev, st, incompleteOnly, hideDup].forEach((x) => x.addEventListener('input', draw));
  [sev, st, incompleteOnly, hideDup].forEach((x) => x.addEventListener('change', draw));
  draw();
  return el('div', {}, el('div', { class: 'filters' }, q, sev, st, incLbl, dupLbl), host);
}

const TABS: [string, string][] = [
  ['verdict', 'Verdict & rapport'],
  ['overview', 'Synthèse'],
  ['threat', 'Menace'],
  ['processes', 'Processus & arbre'],
  ['timeline', 'Chronologie'],
  ['behavior', 'Comportements'],
  ['iocs', 'IOC'],
  ['mitre', 'MITRE'],
  ['correlation', 'Corrélations'],
  ['triage', 'Qualification'],
  ['ai', 'Agent IA'],
  ['raw', 'Données brutes']
];

export function incidentView(ctx: Ctx, uid: string, tab = 'verdict'): HTMLElement {
  const s = ctx.store.get();
  const a = s.analysis;
  const inc = a?.incidents.find((i) => i.uid === uid);
  if (!a || !inc)
    return emptyState(
      'Incident introuvable.',
      button('Retour à la liste', () => ctx.go({ name: 'incidents' }), 'btn')
    );
  const tabs = el('div', { class: 'tabs', role: 'tablist' });
  for (const [id, label] of TABS) {
    const b = button(
      label,
      () => ctx.go({ name: 'incident', uid, tab: id }),
      `tab ${tab === id ? 'active' : ''}`,
      { role: 'tab', 'aria-selected': tab === id ? 'true' : 'false' }
    );
    tabs.append(b);
  }
  const header = el(
    'div',
    { class: 'inc-header' },
    button('← Incidents', () => ctx.go({ name: 'incidents' }), 'btn btn-small'),
    el('h2', {}, `${inc.uid} — ${inc.detectionName?.value ?? 'Détection sans nom'}`),
    sevBadge(inc.severity.value),
    priorityBadge(a.threats.get(uid)!.priority),
    badge(familyLabel(a.threats.get(uid)), 'b-info'),
    badge(STATUS_LABELS[(s.triage.get(uid) ?? emptyTriage()).status], 'b-status'),
    button('Rapport…', () => ctx.go({ name: 'reports', uid }), 'btn btn-small')
  );
  const legend = el(
    'p',
    { class: 'legend' },
    'Légende : ',
    certBadge('observed'),
    ' ',
    certBadge('deduced'),
    ' ',
    certBadge('correlation'),
    ' ',
    certBadge('manual'),
    ' ',
    certBadge('unavailable'),
    ' — survolez une valeur pour afficher sa provenance.'
  );
  const body = el('div', { class: 'tab-body', role: 'tabpanel' });
  body.append(renderTab(ctx, inc, tab));
  return el('div', {}, header, legend, tabs, body);
}

function procRows(ps: readonly ProcessInfo[]): HTMLElement {
  return dataTable(
    ps,
    [
      {
        label: 'Rôle',
        value: (p) =>
          ({ target: 'cible', parent: 'parent', child: 'processus', originator: 'origine' })[p.role]
      },
      { label: 'Nom', value: (p) => p.name?.value ?? '', render: (p) => factView(p.name) },
      { label: 'PID', value: (p) => p.pid?.value ?? '' },
      { label: 'PPID', value: (p) => p.ppid?.value ?? '' },
      {
        label: 'Ligne de commande',
        value: (p) => p.commandLine?.value ?? '',
        render: (p) => factView(p.commandLine, true)
      },
      { label: 'Chemin', value: (p) => p.path?.value ?? '', mono: true },
      {
        label: 'Empreinte',
        value: (p) => p.sha256?.value ?? p.sha1?.value ?? p.md5?.value ?? '',
        mono: true
      },
      {
        label: 'Signature',
        value: (p) =>
          p.signed
            ? `${p.signed.value === 'signed' ? 'Signé' : 'Non signé'}${p.publisher ? ` — ${p.publisher.value}` : ''}`
            : 'Non documentée'
      }
    ],
    { filter: false, pageSize: 25 }
  );
}

function renderTab(ctx: Ctx, inc: Incident, tab: string): HTMLElement {
  const s = ctx.store.get();
  const a = s.analysis!;
  const tri = s.triage.get(inc.uid) ?? emptyTriage();
  switch (tab) {
    case 'verdict':
      return verdictPanel(ctx, inc);
    case 'threat':
      return threatPanel(a.threats.get(inc.uid)!, inc);
    case 'processes': {
      const forest = buildProcessForest(inc);
      const details = el(
        'div',
        { class: 'tree-details' },
        el('p', { class: 'muted' }, 'Sélectionnez un nœud pour afficher ses détails.')
      );
      const handle = processTreeSvg(forest.roots, (n) => {
        clear(details);
        const p = n.process;
        details.append(
          kv([
            ['Processus', factView(p.name)],
            ['Chemin', factView(p.path, true)],
            ['PID / PPID', `${p.pid?.value ?? '?'} / ${p.ppid?.value ?? '?'}`],
            ['Ligne de commande', factView(p.commandLine, true)],
            ['Utilisateur', factView(p.user)],
            ['Démarrage', factView(p.startedAt)],
            ['SHA-256', factView(p.sha256, true)],
            ['SHA-1', factView(p.sha1, true)],
            ['MD5', factView(p.md5, true)],
            [
              'Lien vers le parent',
              n.link === 'pid'
                ? 'Correspondance PID/PPID (déduit)'
                : n.link === 'record'
                  ? 'Décrit dans le même enregistrement (observé)'
                  : 'Aucun parent connu'
            ],
            [
              'Mitigation',
              [n.killed ? 'Processus arrêté' : '', n.quarantined ? 'Fichier en quarantaine' : '']
                .filter(Boolean)
                .join(', ') || '—'
            ]
          ])
        );
      });
      const tools = el(
        'div',
        { class: 'row' },
        button('Zoom +', () => handle.zoom(1.2), 'btn btn-small'),
        button('Zoom −', () => handle.zoom(1 / 1.2), 'btn btn-small'),
        button('Réinitialiser la vue', () => handle.reset(), 'btn btn-small'),
        button(
          'Exporter SVG',
          () => download(`arbre_${inc.uid}.svg`, exportableSvg(handle.element, false), MIME.svg),
          'btn btn-small'
        ),
        button(
          'Exporter PNG',
          () => {
            const vb = handle.element.getAttribute('viewBox')!.split(' ').map(Number);
            svgToPng(exportableSvg(handle.element, false), vb[2]!, vb[3]!)
              .then((png) => download(`arbre_${inc.uid}.png`, png, MIME.png))
              .catch((e: unknown) => toast(`Export PNG impossible : ${e instanceof Error ? e.message : ''}`));
          },
          'btn btn-small'
        )
      );
      return el(
        'div',
        {},
        card(
          'Arbre de processus',
          el(
            'p',
            { class: 'muted' },
            'Seules les relations présentes dans les données sont tracées (trait plein : même enregistrement ; pointillés : correspondance PID/PPID unique). Les relations manquantes ne sont jamais reconstruites.'
          ),
          ...forest.ambiguous.map((x) => el('p', { class: 'warn' }, x)),
          tools,
          inc.processes.length
            ? el('div', { class: 'tree-layout' }, el('div', { class: 'tree-host' }, handle.element), details)
            : el('p', { class: 'na' }, 'Aucune information de processus.')
        ),
        card('Processus (tableau)', procRows(inc.processes))
      );
    }
    case 'timeline': {
      const ev = a.timeline.filter((e) => e.incidentUid === inc.uid);
      return card(
        'Chronologie de l’incident',
        dataTable(
          ev,
          [
            { label: 'Horodatage (UTC)', value: (e) => e.at ?? `Non horodaté${e.raw ? ` (${e.raw})` : ''}` },
            { label: 'Source brute', value: (e) => e.raw ?? '' },
            { label: 'Événement', value: (e) => e.label },
            { label: 'Nature', value: (e) => e.certainty, render: (e) => certBadge(e.certainty) }
          ],
          { filter: false }
        )
      );
    }
    case 'behavior': {
      const fs = a.findings.filter((f) => f.incidentUid === inc.uid);
      return el(
        'div',
        {},
        card(
          'Indicateurs comportementaux fournis par la source',
          inc.indicators.length
            ? dataTable(
                [...inc.indicators].sort((x, y) => (x.at ?? '').localeCompare(y.at ?? '')),
                [
                  { label: 'Horodatage', value: (i) => i.at ?? '' },
                  { label: 'Catégorie / sévérité', value: (i) => i.category ?? '' },
                  {
                    label: 'Description',
                    value: (i) => (i.detail ? `${i.description} — ${i.detail}` : i.description)
                  },
                  { label: 'Processus observés', value: (i) => (i.observables ?? []).join(', ') },
                  {
                    label: 'Tactiques / techniques',
                    value: (i) => i.tactics.map((x) => `${x.tactic}: ${x.techniques.join(', ')}`).join(' ; ')
                  },
                  { label: 'Provenance', value: (i) => provText(i.source) }
                ],
                { filter: false }
              )
            : el('p', { class: 'na' }, 'Aucun indicateur fourni.')
        ),
        card(
          'Constats des règles locales (informations déduites)',
          el(
            'p',
            { class: 'muted' },
            'Analyse statique et passive. Un comportement signalé ne constitue pas une preuve de compromission.'
          ),
          fs.length
            ? el(
                'div',
                {},
                ...fs.map((f) => {
                  const rule = RULES.find((r) => r.id === f.ruleId)!;
                  return el(
                    'details',
                    { class: 'finding' },
                    el(
                      'summary',
                      {},
                      `${f.ruleId} v${f.ruleVersion} — ${f.title} `,
                      badge(`confiance ${f.confidence}`, `conf-${f.confidence}`)
                    ),
                    el(
                      'ul',
                      {},
                      ...f.evidence.map((e) =>
                        el('li', { title: e.source ? provText(e.source) : '' }, el('code', {}, e.text))
                      )
                    ),
                    el(
                      'p',
                      { class: 'muted' },
                      `Justification : ${rule.rationale} Limites : ${rule.limitations}`
                    )
                  );
                })
              )
            : el('p', { class: 'na' }, 'Aucune règle déclenchée.')
        )
      );
    }
    case 'iocs': {
      const iocs = a.iocs.filter((i) => i.incidentUids.includes(inc.uid));
      return card(
        'IOC associés',
        dataTable(iocs, [
          { label: 'Type', value: (i) => i.type },
          {
            label: 'Valeur (inerte)',
            value: (i) => (i.type === 'url' || i.type === 'domain' ? defang(i.value) : i.value),
            mono: true
          },
          { label: 'Nature', value: (i) => i.certainty, render: (i) => certBadge(i.certainty) },
          { label: 'Autres incidents', value: (i) => String(i.incidentUids.length - 1) }
        ])
      );
    }
    case 'mitre': {
      const ms = a.mitre.filter((m) => m.incidentUid === inc.uid);
      return card(
        'Techniques MITRE ATT&CK',
        dataTable(
          ms,
          [
            { label: 'Technique', value: (m) => m.techniqueId },
            { label: 'Nom', value: (m) => techniqueById(m.techniqueId)?.name ?? 'Hors référentiel local' },
            { label: 'Tactique', value: (m) => techniqueById(m.techniqueId)?.tactics.join(', ') ?? '' },
            {
              label: 'Origine',
              value: (m) => (m.origin === 'sentinelone' ? 'SentinelOne' : 'Moteur local'),
              render: (m) =>
                badge(
                  m.origin === 'sentinelone' ? 'SentinelOne' : 'Moteur local (déduit)',
                  m.origin === 'sentinelone' ? 'b-info' : 'b-muted'
                )
            },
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
          ],
          { filter: false }
        )
      );
    }
    case 'correlation': {
      const cs = a.correlations.filter((c) => c.incidentUids.includes(inc.uid));
      return card(
        'Corrélations (aucune fusion automatique)',
        dataTable(
          cs,
          [
            { label: 'Justification', value: (c) => c.justification },
            { label: 'Confiance', value: (c) => c.confidence },
            { label: 'Incidents liés', value: (c) => c.incidentUids.filter((u) => u !== inc.uid).join(', ') },
            { label: 'Données utilisées', value: (c) => c.data, mono: true },
            { label: 'Limites', value: (c) => c.limits }
          ],
          {
            filter: false,
            onRow: (c) => {
              const other = c.incidentUids.find((u) => u !== inc.uid);
              if (other) ctx.go({ name: 'incident', uid: other });
            }
          }
        )
      );
    }
    case 'triage':
      return triageForm(ctx, inc.uid);
    case 'ai':
      return aiForm(ctx, inc);
    case 'raw':
      return card(
        'Données brutes (non modifiées)',
        el(
          'p',
          { class: 'muted' },
          'Tous les champs aplatis, y compris non interprétés. Valeurs affichées comme texte inerte.'
        ),
        dataTable(
          inc.fields,
          [
            { label: 'Champ', value: (f) => f.path, mono: true },
            { label: 'Valeur', value: (f) => f.value, mono: true },
            { label: 'Provenance', value: (f) => provText(f.source) }
          ],
          { pageSize: 100 }
        )
      );
    default: {
      const isAi = a.findings.some((f) => f.incidentUid === inc.uid && f.ruleId === 'SIA-R009');
      return el(
        'div',
        { class: 'grid2' },
        card(
          'Identification',
          kv([
            ['Threat ID', factView(inc.threatId, true)],
            ['Incident ID', factView(inc.incidentId, true)],
            ['Storyline ID', factView(inc.storylineId, true)],
            ['Détection', factView(inc.detectionName)],
            ['Sévérité', factView({ ...inc.severity, value: t.severity[inc.severity.value] })],
            ['Classification', factView(inc.classification)],
            ['Confiance (source)', factView(inc.confidence)],
            ['Horodatage (UTC)', factView(inc.detectedAt)],
            ['Horodatage source', inc.detectedAtRaw ?? undefined],
            ['Statut source', factView(inc.s1Status)],
            ['Verdict (source)', factView(inc.analystVerdict)]
          ])
        ),
        card(
          'Contexte',
          kv([
            ['Utilisateur', factView(inc.user)],
            ['Poste', factView(inc.endpoint)],
            ['Système', factView(inc.os)],
            [
              'Adresses IP',
              inc.ips.length ? el('span', {}, ...inc.ips.map((i) => factView(i, true))) : undefined
            ],
            [
              'Fichiers',
              inc.files.length ? el('span', {}, ...inc.files.map((f) => factView(f, true))) : undefined
            ],
            [
              'Réseau',
              inc.network.length
                ? el('span', {}, ...inc.network.map((n) => factView({ ...n, value: defang(n.value) }, true)))
                : undefined
            ],
            [
              'Mitigations',
              inc.mitigations.length
                ? el(
                    'ul',
                    {},
                    ...inc.mitigations.map((m) =>
                      el(
                        'li',
                        { title: provText(m.source) },
                        `${m.action}${m.status ? ` (${m.status})` : ''} — ${m.at ?? m.atRaw ?? 'non horodaté'} `,
                        certBadge(m.certainty)
                      )
                    )
                  )
                : undefined
            ],
            ['Qualification', `${STATUS_LABELS[tri.status]}${tri.jiraRef ? ` — ${tri.jiraRef}` : ''}`]
          ])
        ),
        inc.incomplete.length || inc.duplicateOf
          ? card(
              'Qualité des données',
              el(
                'ul',
                {},
                ...inc.incomplete.map((x) => el('li', {}, `Champ manquant : ${x}`)),
                inc.duplicateOf ? el('li', {}, `Doublon potentiel de ${inc.duplicateOf} (non fusionné)`) : ''
              )
            )
          : '',
        isAi
          ? card(
              'Agent IA',
              el(
                'p',
                {},
                'Un processus associé à un assistant ou agent IA a été identifié (correspondance textuelle, information déduite).'
              ),
              button(
                'Documenter le contexte IA',
                () => ctx.go({ name: 'incident', uid: inc.uid, tab: 'ai' }),
                'btn btn-small'
              )
            )
          : ''
      );
    }
  }
}

function triageForm(ctx: Ctx, uid: string): HTMLElement {
  const tr = ctx.store.get().triage.get(uid) ?? emptyTriage();
  const status = select(
    TRIAGE_STATUSES.map((x) => [x, STATUS_LABELS[x]] as [string, string]),
    tr.status
  );
  const notes = textarea(tr.notes);
  const impact = textarea(tr.businessImpact);
  const conclusion = textarea(tr.conclusion);
  const actions = textarea(tr.actionsTaken);
  const reco = textarea(tr.recommendations);
  const jira = input(tr.jiraRef, 'text', { maxlength: '200' });
  const date = input(tr.processedAt, 'date');
  const comment = textarea('', 2);
  const save = (): void => {
    ctx.store.updateTriage(uid, {
      status: status.value as TriageStatus,
      notes: notes.value,
      businessImpact: impact.value,
      conclusion: conclusion.value,
      actionsTaken: actions.value,
      recommendations: reco.value,
      jiraRef: jira.value,
      processedAt: date.value
    });
    toast('Qualification enregistrée (en mémoire).');
  };
  const fp = status.value === 'false-positive';
  return el(
    'div',
    { class: 'grid2' },
    card(
      'Qualification manuelle',
      el(
        'p',
        { class: 'muted' },
        'Les annotations sont conservées séparément des observations. Aucune conclusion n’est proposée automatiquement.'
      ),
      field('Statut', status),
      fp
        ? el(
            'p',
            { class: 'warn' },
            'Faux positif : la qualification doit être confirmée par un analyste. Toute exclusion ou levée de quarantaine reste soumise aux procédures de l’entreprise.'
          )
        : '',
      field('Notes', notes),
      field('Impact métier', impact),
      field('Conclusion', conclusion),
      field('Actions réalisées', actions),
      field('Mesures recommandées', reco),
      el('div', { class: 'row' }, field('Référence Jira', jira), field('Date de traitement', date)),
      button('Enregistrer', save, 'btn btn-primary')
    ),
    card(
      'Commentaires et historique',
      field('Nouveau commentaire', comment),
      button(
        'Ajouter',
        () => {
          ctx.store.comment(uid, comment.value);
          toast('Commentaire ajouté.');
        },
        'btn'
      ),
      el(
        'ol',
        { class: 'history' },
        ...[...tr.history]
          .reverse()
          .map((h) =>
            el(
              'li',
              {},
              el('small', {}, `${h.at} — ${h.author || 'analyste non renseigné'}`),
              el('div', {}, h.text)
            )
          )
      )
    )
  );
}

function aiForm(ctx: Ctx, inc: Incident): HTMLElement {
  const a = ctx.store.get().analysis!;
  const tr = ctx.store.get().triage.get(inc.uid) ?? emptyTriage();
  const fs = a.findings.filter(
    (f) => f.incidentUid === inc.uid && (f.ruleId === 'SIA-R009' || f.ruleId === 'SIA-R010')
  );
  const app = input(tr.aiContext.application || (fs[0]?.evidence[0]?.text.split(' : ')[0] ?? ''));
  const resp = textarea(tr.aiContext.userResponse);
  const team = textarea(tr.aiContext.teamActions);
  const impact = textarea(tr.aiContext.businessImpact);
  const same = a.incidents.filter(
    (i) =>
      i.uid !== inc.uid &&
      a.findings.some((f) => f.incidentUid === i.uid && f.ruleId === 'SIA-R009') &&
      i.user?.value === inc.user?.value
  );
  return el(
    'div',
    { class: 'grid2' },
    card(
      'Éléments observés',
      fs.length
        ? el('ul', {}, ...fs.flatMap((f) => f.evidence.map((e) => el('li', {}, el('code', {}, e.text)))))
        : el(
            'p',
            { class: 'na' },
            'Aucune application IA identifiée automatiquement. Le formulaire reste utilisable.'
          ),
      el(
        'p',
        { class: 'muted' },
        'Le nom d’un éditeur ne permet pas de considérer une application comme sûre. Aucune conclusion de faux positif n’est proposée automatiquement.'
      ),
      kv([
        [
          'Actions SentinelOne',
          [...new Set(inc.mitigations.map((m) => m.action))].join(', ') || 'Aucune documentée'
        ],
        ['Incidents IA du même utilisateur', same.length ? same.map((i) => i.uid).join(', ') : 'Aucun']
      ])
    ),
    card(
      'Contexte à documenter (qualification manuelle)',
      field('Application concernée', app),
      field('Réponse du collaborateur', resp),
      field('Actions de l’équipe infrastructure / sécurité', team),
      field('Impact métier', impact),
      el(
        'p',
        { class: 'warn' },
        'Rappel : la désactivation de l’EDR, la création d’exclusions, l’abaissement du niveau de sécurité, la réinstallation d’une application mise en quarantaine ou la levée d’une quarantaine relèvent des procédures et validations de l’entreprise.'
      ),
      button(
        'Enregistrer',
        () => {
          ctx.store.updateTriage(inc.uid, {
            aiContext: {
              application: app.value,
              userResponse: resp.value,
              teamActions: team.value,
              businessImpact: impact.value
            }
          });
          toast('Contexte IA enregistré (en mémoire).');
        },
        'btn btn-primary'
      )
    )
  );
}

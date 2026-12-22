import { familyDistribution } from '../threats/classify';
import { familyById } from '../threats/taxonomy';
import type { Analysis } from '../application/analyze';
import type { Fact, Incident, SourceFile, Triage } from '../domain/types';
import { APP_VERSION } from '../domain/version';
import { defang } from '../indicators/extract';
import { buildProcessForest, type TreeNode } from '../investigation/process-tree';
import { techniqueById, ATTACK_VERSION } from '../mitre/attack-subset';
import { Pseudonymizer, type PrivacyOptions } from '../security/privacy';
import { emptyTriage, STATUS_LABELS } from '../session/triage';
import type { Block, ReportDoc, ReportMeta } from './model';

export type ReportKind = 'technical' | 'managerial' | 'recurrence' | 'periodic';

const CONF_FR = { high: 'élevée', medium: 'moyenne', low: 'faible' } as const;

export const SECTIONS = [
  'identification',
  'threat',
  'context',
  'technical',
  'timeline',
  'tree',
  'behavior',
  'iocs',
  'correlations',
  'mitre',
  'mitigation',
  'impact',
  'pending',
  'conclusion',
  'sources'
] as const;
export type Section = (typeof SECTIONS)[number];

export const SECTION_LABELS: Readonly<Record<Section, string>> = {
  identification: 'Identification de l’incident',
  threat: 'Qualification de la menace et récapitulatif',
  context: 'Contexte',
  technical: 'Informations techniques',
  timeline: 'Chronologie',
  tree: 'Arbre de processus',
  behavior: 'Analyse comportementale',
  iocs: 'Indicateurs de compromission (IOC)',
  correlations: 'Corrélations',
  mitre: 'Techniques MITRE ATT&CK',
  mitigation: 'Actions de mitigation',
  impact: 'Impact',
  pending: 'Éléments restant à vérifier',
  conclusion: 'Conclusion de l’analyste',
  sources: 'Sources et preuves'
};

export interface ReportOptions {
  readonly kind: ReportKind;
  readonly title: string;
  readonly author: string;
  readonly date: string;
  readonly reference: string;
  readonly classification: string;
  readonly periodFrom: string;
  readonly periodTo: string;
  readonly incidentUids: readonly string[];
  readonly sections: readonly Section[];
  readonly detail: 'summary' | 'standard' | 'full';
  readonly privacy: PrivacyOptions;
  readonly includePersonalData: boolean;
  readonly includeEvidence: boolean;
  readonly includeCharts: boolean;
  readonly includeIocs: boolean;
  readonly analystComment: string;
  readonly generatedAt: string;
}

export interface ReportContext {
  readonly analysis: Analysis;
  readonly files: readonly SourceFile[];
  readonly triage: ReadonlyMap<string, Triage>;
}

const CERTAINTY_FR: Readonly<Record<Fact['certainty'], string>> = {
  observed: 'Fait observé',
  deduced: 'Information déduite',
  hypothesis: 'Hypothèse',
  correlation: 'Corrélation',
  unavailable: 'Information indisponible',
  manual: 'Qualification manuelle'
};

export const certaintyLabel = (c: Fact['certainty']): string => CERTAINTY_FR[c];

/** Sélectionne les incidents du rapport (liste explicite et/ou période). */
export function selectIncidents(
  ctx: ReportContext,
  o: Pick<ReportOptions, 'incidentUids' | 'periodFrom' | 'periodTo'>
): Incident[] {
  const ids = new Set(o.incidentUids);
  return ctx.analysis.incidents.filter((i) => {
    if (ids.size && !ids.has(i.uid)) return false;
    if (!o.periodFrom && !o.periodTo) return true;
    const t = i.detectedAt && i.detectedAt.certainty !== 'unavailable' ? i.detectedAt.value : null;
    if (!t) return false;
    return (!o.periodFrom || t >= o.periodFrom) && (!o.periodTo || t <= `${o.periodTo}T23:59:59.999Z`);
  });
}

class Writer {
  readonly blocks: Block[] = [];
  readonly ps: Pseudonymizer;
  constructor(readonly o: ReportOptions) {
    this.ps = new Pseudonymizer(
      o.includePersonalData
        ? o.privacy
        : { anonymizeUsers: true, pseudonymizeHosts: true, maskIps: true, maskPaths: true }
    );
  }
  h(level: 1 | 2 | 3, text: string): void {
    this.blocks.push({ t: 'h', level, text });
  }
  p(text: string, tone?: 'muted' | 'warn'): void {
    this.blocks.push(tone ? { t: 'p', text, tone } : { t: 'p', text });
  }
  kv(rows: [string, string | undefined][]): void {
    this.blocks.push({
      t: 'kv',
      rows: rows.map(([k, v]) => [k, v && v !== '' ? v : 'Information indisponible'] as const)
    });
  }
  table(head: string[], rows: string[][], title?: string): void {
    if (rows.length === 0) this.p('Aucune donnée disponible.', 'muted');
    else this.blocks.push(title ? { t: 'table', head, rows, title } : { t: 'table', head, rows });
  }
  list(items: string[]): void {
    if (items.length) this.blocks.push({ t: 'list', items });
    else this.p('Aucun élément.', 'muted');
  }
  chart(title: string, data: [string, number][]): void {
    if (this.o.includeCharts && data.length) this.blocks.push({ t: 'chart', title, data });
  }
  user(v?: string): string | undefined {
    return this.ps.user(v);
  }
  host(v?: string): string | undefined {
    return this.ps.host(v);
  }
  txt(v?: string): string | undefined {
    return this.ps.text(v);
  }
  fact(f: Fact | undefined, kind: 'user' | 'host' | 'text' = 'text'): string {
    if (!f) return 'Information indisponible';
    const v = kind === 'user' ? this.user(f.value) : kind === 'host' ? this.host(f.value) : this.txt(f.value);
    return `${v ?? ''} [${CERTAINTY_FR[f.certainty]}]${f.note ? ` — ${f.note}` : ''}`;
  }
}

function meta(o: ReportOptions): ReportMeta {
  return {
    title: o.title,
    author: o.author || 'Non renseigné',
    date: o.date,
    reference: o.reference,
    classification: o.classification,
    appVersion: APP_VERSION,
    generatedAt: o.generatedAt,
    period:
      o.periodFrom || o.periodTo
        ? `${o.periodFrom || '…'} → ${o.periodTo || '…'}`
        : 'Toutes les données importées'
  };
}

const sevFr: Record<string, string> = {
  critical: 'Critique',
  high: 'Élevée',
  medium: 'Moyenne',
  low: 'Faible',
  info: 'Information',
  unknown: 'Non renseignée'
};

function treeLines(w: Writer, nodes: readonly TreeNode[], depth = 0, out: string[] = []): string[] {
  for (const n of nodes) {
    const p = n.process;
    const flags = [
      n.killed ? 'arrêté' : '',
      n.quarantined ? 'quarantaine' : '',
      n.link === 'pid' ? 'lien PID/PPID' : n.link === 'record' ? 'lien source' : ''
    ]
      .filter(Boolean)
      .join(', ');
    out.push(
      `${'   '.repeat(depth)}${depth ? '└─ ' : ''}${w.txt(p.name?.value ?? p.path?.value ?? 'Processus sans nom')} (PID ${p.pid?.value ?? '?'}${p.ppid ? `, PPID ${p.ppid.value}` : ''})${flags ? ` [${flags}]` : ''}`
    );
    if (p.commandLine && w.o.detail !== 'summary')
      out.push(`${'   '.repeat(depth + 1)}  ${w.txt(p.commandLine.value)}`);
    treeLines(w, n.children, depth + 1, out);
  }
  return out;
}

function technicalIncident(w: Writer, ctx: ReportContext, inc: Incident): void {
  const o = w.o;
  const t = ctx.triage.get(inc.uid) ?? emptyTriage();
  const has = (s: Section): boolean => o.sections.includes(s);
  const findings = ctx.analysis.findings.filter((f) => f.incidentUid === inc.uid);
  w.h(1, `Incident ${inc.uid} — ${w.txt(inc.detectionName?.value) ?? 'Détection sans nom'}`);
  if (has('identification')) {
    w.h(2, SECTION_LABELS.identification);
    w.kv([
      ['Identifiant interne', inc.uid],
      ['Threat ID', inc.threatId?.value],
      ['Incident ID', inc.incidentId?.value],
      ['Storyline ID', inc.storylineId?.value],
      ['Détection', w.fact(inc.detectionName)],
      ['Sévérité', `${sevFr[inc.severity.value]} [${CERTAINTY_FR[inc.severity.certainty]}]`],
      ['Classification', w.fact(inc.classification)],
      ['Niveau de confiance (source)', w.fact(inc.confidence)],
      ['Horodatage (UTC)', w.fact(inc.detectedAt)],
      ['Horodatage source', inc.detectedAtRaw],
      ['Statut source', w.fact(inc.s1Status)],
      ['Verdict analyste (source)', w.fact(inc.analystVerdict)],
      ['Qualification (manuelle)', STATUS_LABELS[t.status]],
      ['Référence Jira', t.jiraRef]
    ]);
    if (inc.duplicateOf) w.p(`Doublon potentiel de ${inc.duplicateOf} (non fusionné).`, 'warn');
    if (inc.incomplete.length) w.p(`Données incomplètes : ${inc.incomplete.join(', ')}.`, 'warn');
  }
  const th = ctx.analysis.threats.get(inc.uid);
  if (has('threat') && th) {
    const fam = th.primary ? familyById(th.primary) : null;
    w.h(2, SECTION_LABELS.threat);
    w.p(
      'Qualification déduite (classification de la source et comportements relevés) : à confirmer par l’analyste.',
      'muted'
    );
    w.kv([
      ['Famille de menace', fam?.label ?? 'Non classé'],
      ['Familles secondaires', th.secondary.map((x) => familyById(x).label).join(', ') || 'aucune'],
      ['Confiance', CONF_FR[th.confidence]],
      ['Gravité estimée', th.estimatedSeverity ? sevFr[th.estimatedSeverity] : 'non estimée'],
      ['Priorité de traitement', `${th.priority} — ${th.priorityReason}`]
    ]);
    w.h(3, 'Justification');
    w.list(th.justification.map((x) => w.txt(x) ?? ''));
    w.h(3, 'Récapitulatif');
    // Les valeurs personnelles du récapitulatif suivent les options de confidentialité du rapport.
    let recap = th.recap;
    if (inc.user?.value) recap = recap.split(inc.user.value).join(w.user(inc.user.value) ?? '');
    if (inc.endpoint?.value) recap = recap.split(inc.endpoint.value).join(w.host(inc.endpoint.value) ?? '');
    w.p(w.txt(recap) ?? '');
    if (fam && o.detail !== 'summary') {
      w.h(3, `Fiche : ${fam.label}`);
      w.p(fam.definition);
      w.p(`Fonctionnement : ${fam.howItWorks}`);
      w.kv([
        ['Impacts possibles', fam.impacts.join(' ; ')],
        ['Éléments à vérifier', fam.toVerify.join(' ; ')],
        ['Questions d’investigation', fam.questions.join(' ; ')],
        ['Traitement', fam.handling]
      ]);
    }
  }
  if (has('context')) {
    w.h(2, SECTION_LABELS.context);
    w.kv([
      ['Utilisateur', w.fact(inc.user, 'user')],
      ['Poste', w.fact(inc.endpoint, 'host')],
      ['Système d’exploitation', w.fact(inc.os)],
      ['Adresses IP', inc.ips.map((i) => w.txt(i.value)).join(', ')]
    ]);
    if (t.notes) w.p(`Notes de l’analyste (qualification manuelle) : ${t.notes}`);
  }
  if (has('technical')) {
    w.h(2, SECTION_LABELS.technical);
    const rows = inc.processes.map((p) => [
      p.role,
      w.txt(p.name?.value) ?? '',
      p.pid?.value ?? '',
      p.ppid?.value ?? '',
      w.txt(p.path?.value) ?? '',
      o.detail === 'summary' ? '' : (w.txt(p.commandLine?.value) ?? ''),
      p.sha256?.value ?? p.sha1?.value ?? p.md5?.value ?? '',
      p.signed?.value === 'signed'
        ? `Signé${p.publisher ? ` (${p.publisher.value})` : ''}`
        : p.signed?.value === 'unsigned'
          ? 'Non signé'
          : 'Non documenté'
    ]);
    w.table(
      ['Rôle', 'Processus', 'PID', 'PPID', 'Chemin', 'Ligne de commande', 'Empreinte', 'Signature'],
      rows,
      'Processus (faits observés)'
    );
    if (inc.files.length)
      w.table(
        ['Fichier concerné'],
        inc.files.map((f) => [w.txt(f.value) ?? ''])
      );
    if (inc.network.length)
      w.table(
        ['Type', 'Valeur'],
        inc.network.map((n) => [n.note ?? '', defang(w.txt(n.value) ?? '')]),
        'Activité réseau documentée'
      );
  }
  if (has('timeline')) {
    w.h(2, SECTION_LABELS.timeline);
    const ev = ctx.analysis.timeline.filter((e) => e.incidentUid === inc.uid);
    w.table(
      ['Horodatage (UTC)', 'Événement', 'Nature'],
      ev.map((e) => [
        e.at ?? `Non horodaté${e.raw ? ` (${e.raw})` : ''}`,
        w.txt(e.label) ?? '',
        CERTAINTY_FR[e.certainty]
      ])
    );
  }
  if (has('tree')) {
    w.h(2, SECTION_LABELS.tree);
    const forest = buildProcessForest(inc);
    const lines = treeLines(w, forest.roots);
    if (lines.length) w.blocks.push({ t: 'code', text: lines.join('\n') });
    else w.p('Aucune information de processus.', 'muted');
    w.p(
      'Seules les relations présentes dans les sources sont représentées ; aucune relation manquante n’est reconstruite.',
      'muted'
    );
    forest.ambiguous.forEach((a) => w.p(a, 'warn'));
  }
  if (has('behavior')) {
    w.h(2, SECTION_LABELS.behavior);
    if (inc.indicators.length)
      w.table(
        ['Catégorie', 'Indicateur (source SentinelOne)', 'Tactiques'],
        inc.indicators.map((i) => [
          i.category ?? '',
          w.txt(i.description) ?? '',
          i.tactics.map((t2) => t2.tactic).join(', ')
        ])
      );
    w.table(
      ['Règle', 'Constat (information déduite)', 'Confiance', 'Éléments'],
      findings.map((f) => [
        `${f.ruleId} v${f.ruleVersion}`,
        f.title,
        f.confidence,
        o.includeEvidence
          ? f.evidence.map((e) => w.txt(e.text)).join(' ; ')
          : `${f.evidence.length} élément(s)`
      ]),
      'Règles locales passives'
    );
    w.p(
      'Un comportement signalé par une règle locale ne constitue pas une preuve de compromission.',
      'muted'
    );
  }
  if (has('iocs') && o.includeIocs) {
    w.h(2, SECTION_LABELS.iocs);
    const iocs = ctx.analysis.iocs.filter((i) => i.incidentUids.includes(inc.uid));
    w.table(
      ['Type', 'Valeur (non active)', 'Nature', 'Incidents'],
      iocs.map((i) => [
        i.type,
        i.type === 'url' || i.type === 'domain' ? defang(w.txt(i.value) ?? '') : (w.txt(i.value) ?? ''),
        CERTAINTY_FR[i.certainty],
        String(i.incidentUids.length)
      ])
    );
  }
  if (has('correlations')) {
    w.h(2, SECTION_LABELS.correlations);
    const cs = ctx.analysis.correlations.filter((c) => c.incidentUids.includes(inc.uid));
    w.table(
      ['Justification', 'Confiance', 'Incidents liés', 'Limites'],
      cs.map((c) => [
        w.txt(c.justification) ?? '',
        c.confidence,
        c.incidentUids
          .filter((u) => u !== inc.uid)
          .slice(0, 20)
          .join(', '),
        c.limits
      ])
    );
  }
  if (has('mitre')) {
    w.h(2, SECTION_LABELS.mitre);
    const ms = ctx.analysis.mitre.filter((m) => m.incidentUid === inc.uid);
    w.table(
      ['Technique', 'Nom', 'Tactique', 'Origine', 'Confiance', 'Validée', 'Preuve'],
      ms.map((m) => {
        const tech = techniqueById(m.techniqueId);
        return [
          m.techniqueId,
          tech?.name ?? 'Hors référentiel local',
          tech?.tactics.join(', ') ?? '',
          m.origin === 'sentinelone' ? 'SentinelOne' : m.origin === 'manual' ? 'Manuelle' : 'Moteur local',
          m.confidence,
          m.validated ? 'Oui' : 'Non',
          w.txt(m.evidence) ?? ''
        ];
      })
    );
    w.p(`Référentiel : ${ATTACK_VERSION}.`, 'muted');
  }
  if (has('mitigation')) {
    w.h(2, SECTION_LABELS.mitigation);
    w.table(
      ['Action', 'Statut', 'Horodatage', 'Nature'],
      inc.mitigations.map((m) => [
        m.action,
        m.status ?? '',
        m.at ?? m.atRaw ?? 'Non horodaté',
        CERTAINTY_FR[m.certainty]
      ]),
      'Actions documentées par la source'
    );
    if (t.actionsTaken) w.p(`Actions réalisées (déclarées par l’analyste) : ${t.actionsTaken}`);
  }
  if (has('impact')) {
    w.h(2, SECTION_LABELS.impact);
    w.p(
      t.businessImpact
        ? `Impact métier (qualification manuelle) : ${t.businessImpact}`
        : 'Impact métier non qualifié.',
      t.businessImpact ? undefined : 'muted'
    );
  }
  if (has('pending')) {
    w.h(2, SECTION_LABELS.pending);
    const items: string[] = [];
    inc.incomplete.forEach((x) => items.push(`Compléter : ${x}`));
    if (t.status === 'new') items.push('Qualifier l’incident.');
    if (!inc.processes.some((p) => p.signed)) items.push('Statut de signature non documenté par la source.');
    if (!t.businessImpact) items.push('Évaluer l’impact métier.');
    if (findings.some((f) => f.ruleId === 'SIA-R009') && !t.aiContext.userResponse)
      items.push('Recueillir le contexte d’usage de l’application IA auprès du collaborateur.');
    w.list(items);
  }
  if (has('conclusion')) {
    w.h(2, SECTION_LABELS.conclusion);
    w.p(
      t.conclusion ? `Qualification manuelle : ${t.conclusion}` : 'Aucune conclusion rédigée par l’analyste.',
      t.conclusion ? undefined : 'muted'
    );
    if (t.recommendations) w.p(`Mesures recommandées (analyste) : ${t.recommendations}`);
  }
  if (has('sources')) {
    w.h(2, SECTION_LABELS.sources);
    const ids = new Set(inc.records.map((r) => r.fileId));
    w.table(
      ['Fichier', 'SHA-256', 'Enregistrements'],
      ctx.files
        .filter((f) => ids.has(f.id))
        .map((f) => [
          f.name,
          f.sha256,
          inc.records
            .filter((r) => r.fileId === f.id)
            .map((r) => `#${r.index + 1}`)
            .join(', ')
        ])
    );
    if (o.includeEvidence && o.detail === 'full') {
      w.table(
        ['Champ source', 'Valeur brute', 'Fichier'],
        inc.fields
          .slice(0, 400)
          .map((f) => [f.path, w.txt(f.value) ?? '', `${f.source.fileName}#${f.source.recordIndex + 1}`]),
        'Données brutes (extrait)'
      );
    }
  }
}

function overview(w: Writer, list: readonly Incident[]): void {
  const sev = (k: string): number => list.filter((i) => i.severity.value === k).length;
  w.kv([
    ['Incidents inclus', String(list.length)],
    [
      'Postes concernés',
      String(new Set(list.map((i) => i.endpoint?.value.toLowerCase()).filter(Boolean)).size)
    ],
    [
      'Utilisateurs concernés',
      String(new Set(list.map((i) => i.user?.value.toLowerCase()).filter(Boolean)).size)
    ],
    [
      'Processus arrêtés (documentés)',
      String(list.filter((i) => i.mitigations.some((m) => /kill/i.test(m.action))).length)
    ],
    [
      'Quarantaines (documentées)',
      String(list.filter((i) => i.mitigations.some((m) => /quarantin/i.test(m.action))).length)
    ],
    [
      'Incidents sans horodatage exploitable',
      String(list.filter((i) => !i.detectedAt || i.detectedAt.certainty === 'unavailable').length)
    ]
  ]);
  w.chart(
    'Répartition par sévérité',
    (['critical', 'high', 'medium', 'low', 'info', 'unknown'] as const)
      .map((k) => [sevFr[k]!, sev(k)] as [string, number])
      .filter((d) => d[1] > 0)
  );
}

export function buildReport(ctx: ReportContext, o: ReportOptions): ReportDoc {
  const w = new Writer(o);
  const list = selectIncidents(ctx, o);
  const tri = (i: Incident): Triage => ctx.triage.get(i.uid) ?? emptyTriage();
  if (!o.includePersonalData)
    w.p(
      'Données personnelles exclues : utilisateurs, postes, adresses IP et chemins de profils pseudonymisés.',
      'muted'
    );
  if (o.analystComment.trim()) {
    w.h(1, 'Commentaire de l’auteur');
    w.p(o.analystComment.trim());
  }
  if (o.kind === 'technical') {
    if (list.length === 0) w.p('Aucun incident sélectionné.', 'warn');
    list.forEach((inc, n) => {
      if (n > 0) w.blocks.push({ t: 'pagebreak' });
      technicalIncident(w, ctx, inc);
    });
  } else if (o.kind === 'managerial') {
    w.h(1, 'Synthèse');
    overview(w, list);
    w.h(2, 'Répartition par famille de menace (déduite)');
    const dist = familyDistribution(list.map((i) => ctx.analysis.threats.get(i.uid)!).filter(Boolean));
    if (o.includeCharts)
      w.chart(
        'Familles de menace',
        dist.map((d) => [d.label, d.count])
      );
    w.table(
      ['Famille', 'Incidents'],
      dist.map((d) => [d.label, String(d.count)])
    );
    w.table(
      ['Priorité', 'Incidents'],
      (['P1', 'P2', 'P3', 'P4'] as const).map((p) => [
        p,
        String(list.filter((i) => ctx.analysis.threats.get(i.uid)?.priority === p).length)
      ])
    );
    w.h(2, 'Impact métier');
    const impacts = list
      .filter((i) => tri(i).businessImpact)
      .map((i) => `${i.uid} : ${tri(i).businessImpact}`);
    w.list(impacts.length ? impacts : ['Aucun impact métier qualifié par un analyste.']);
    w.h(2, 'État des mitigations');
    w.table(
      ['Statut de traitement', 'Incidents'],
      Object.entries(STATUS_LABELS).map(([k, label]) => [
        label,
        String(list.filter((i) => tri(i).status === k).length)
      ])
    );
    w.h(2, 'Incidents prioritaires');
    const prio = list.filter(
      (i) =>
        ['critical', 'high'].includes(i.severity.value) &&
        !['closed', 'false-positive'].includes(tri(i).status)
    );
    w.table(
      ['Incident', 'Détection', 'Sévérité', 'Poste', 'Statut'],
      prio.map((i) => [
        i.uid,
        w.txt(i.detectionName?.value) ?? '',
        sevFr[i.severity.value]!,
        w.host(i.endpoint?.value) ?? '',
        STATUS_LABELS[tri(i).status]
      ])
    );
    w.h(2, 'Actions entreprises');
    w.list(list.filter((i) => tri(i).actionsTaken).map((i) => `${i.uid} : ${tri(i).actionsTaken}`));
    w.h(2, 'Risques résiduels');
    const open = list.filter((i) => !['closed', 'false-positive'].includes(tri(i).status)).length;
    w.p(
      `${open} incident(s) non clos à la date du rapport. Les risques résiduels doivent être évalués par l’équipe sécurité ; ils ne sont pas déduits automatiquement.`
    );
    w.h(2, 'Prochaines étapes');
    w.list(list.filter((i) => tri(i).recommendations).map((i) => `${i.uid} : ${tri(i).recommendations}`));
  } else if (o.kind === 'recurrence') {
    w.h(1, 'Récurrences');
    const ids = new Set(list.map((i) => i.uid));
    const recs = ctx.analysis.recurrences.filter((r) => r.incidentUids.some((u) => ids.has(u)));
    if (!recs.length)
      w.p('Aucune récurrence détectée (même détection ou même hash sur au moins deux jours distincts).');
    for (const r of recs) {
      w.h(2, `${r.basis === 'hash' ? 'Empreinte' : 'Détection'} : ${w.txt(r.key)}`);
      w.kv([
        [
          'Justification',
          `Observé sur ${r.days.length} jours distincts (${r.basis === 'hash' ? 'même empreinte' : 'même nom de détection'}).`
        ],
        ['Incidents', r.incidentUids.join(', ')],
        ['Postes', r.endpoints.map((e) => w.host(e)).join(', ')],
        ['Utilisateurs', r.users.map((u) => w.user(u)).join(', ')],
        ['Jours', r.days.join(', ')]
      ]);
      const apps = [
        ...new Set(
          list
            .filter((i) => r.incidentUids.includes(i.uid))
            .flatMap((i) => i.processes.filter((p) => p.role === 'target').map((p) => p.name?.value ?? ''))
        )
      ].filter(Boolean);
      w.p(`Applications concernées : ${apps.join(', ') || 'non documentées'}.`);
      w.chart(
        'Évolution temporelle',
        r.days.map((d) => [
          d,
          list.filter((i) => r.incidentUids.includes(i.uid) && i.detectedAt?.value.startsWith(d)).length
        ])
      );
      const impacts = r.incidentUids.map((u) => ctx.triage.get(u)?.businessImpact).filter(Boolean);
      w.p(
        impacts.length
          ? `Impacts cumulés (qualifiés) : ${impacts.join(' ; ')}`
          : 'Impacts cumulés : non qualifiés.'
      );
    }
  } else {
    w.h(1, 'Rapport périodique');
    overview(w, list);
    const byDay = new Map<string, number>();
    for (const i of list)
      if (i.detectedAt && i.detectedAt.certainty !== 'unavailable')
        byDay.set(i.detectedAt.value.slice(0, 10), (byDay.get(i.detectedAt.value.slice(0, 10)) ?? 0) + 1);
    w.chart(
      'Incidents par jour',
      [...byDay].sort((a, b) => a[0].localeCompare(b[0]))
    );
    w.h(2, 'Liste des incidents');
    w.table(
      ['Incident', 'Horodatage (UTC)', 'Détection', 'Sévérité', 'Poste', 'Statut'],
      list.map((i) => [
        i.uid,
        i.detectedAt?.value ?? '',
        w.txt(i.detectionName?.value) ?? '',
        sevFr[i.severity.value]!,
        w.host(i.endpoint?.value) ?? '',
        STATUS_LABELS[tri(i).status]
      ])
    );
    const top = new Map<string, number>();
    list.forEach(
      (i) => i.detectionName && top.set(i.detectionName.value, (top.get(i.detectionName.value) ?? 0) + 1)
    );
    w.chart('Principales détections', [...top].sort((a, b) => b[1] - a[1]).slice(0, 10));
  }
  return { meta: meta(o), blocks: w.blocks };
}

/* ---------- Contenus courts copiables (Jira, communications) ---------- */

function headline(inc: Incident): string {
  return `${inc.detectionName?.value ?? 'Détection'} sur ${inc.endpoint?.value ?? 'poste non renseigné'}`;
}

export function jiraTicket(ctx: ReportContext, inc: Incident, privacy: PrivacyOptions): string {
  const ps = new Pseudonymizer(privacy);
  const t = ctx.triage.get(inc.uid) ?? emptyTriage();
  const findings = ctx.analysis.findings.filter((f) => f.incidentUid === inc.uid);
  const target = inc.processes.find((p) => p.role === 'target');
  const lines = [
    `h2. [SOC] ${ps.text(inc.detectionName?.value) ?? 'Détection'} — ${ps.host(inc.endpoint?.value) ?? 'poste non renseigné'}`,
    '',
    'h3. Contexte',
    `* Incident interne : ${inc.uid}`,
    `* Threat ID : ${inc.threatId?.value ?? 'non renseigné'}`,
    `* Horodatage (UTC) : ${inc.detectedAt?.value ?? 'non renseigné'}`,
    `* Utilisateur : ${ps.user(inc.user?.value) ?? 'non renseigné'}`,
    `* Poste : ${ps.host(inc.endpoint?.value) ?? 'non renseigné'}`,
    `* Sévérité (source) : ${sevFr[inc.severity.value]}`,
    '',
    'h3. Description',
    `Détection « ${ps.text(inc.detectionName?.value) ?? 'non nommée'} » remontée par SentinelOne${inc.classification ? `, classification « ${inc.classification.value} »` : ''}.`,
    '',
    'h3. Éléments techniques',
    `* Processus : ${ps.text(target?.name?.value ?? target?.path?.value) ?? 'non documenté'}`,
    ...(target?.commandLine
      ? [`* Ligne de commande : {noformat}${ps.text(target.commandLine.value)}{noformat}`]
      : []),
    ...(target?.sha256 || target?.sha1
      ? [`* Empreinte : ${target.sha256?.value ?? target.sha1?.value}`]
      : []),
    ...findings.map((f) => `* Constat local (déduit) ${f.ruleId} : ${f.title}`),
    '',
    'h3. Impact',
    t.businessImpact || 'Non qualifié à ce stade.',
    '',
    'h3. Actions entreprises',
    ...(inc.mitigations.length
      ? inc.mitigations.map((m) => `* SentinelOne : ${m.action}${m.status ? ` (${m.status})` : ''}`)
      : ['* Aucune mitigation documentée par la source.']),
    ...(t.actionsTaken ? [`* Équipe : ${t.actionsTaken}`] : []),
    '',
    'h3. Prochaines étapes',
    t.recommendations || '* Qualification de l’incident en cours.'
  ];
  return lines.join('\n');
}

export function jiraUpdate(ctx: ReportContext, inc: Incident, since: string): string {
  const t = ctx.triage.get(inc.uid) ?? emptyTriage();
  const entries = t.history.filter((h) => !since || h.at > since);
  if (!entries.length)
    return `Aucun nouvel élément documenté${since ? ` depuis ${since}` : ''} pour ${inc.uid}.`;
  return [
    `*Mise à jour ${inc.uid}* — statut : ${STATUS_LABELS[t.status]}`,
    ...entries.map((e) => `* ${e.at} (${e.author || 'analyste'}) : ${e.text}`)
  ].join('\n');
}

export function userMessage(inc: Incident, privacy: PrivacyOptions, sender: string): string {
  const ps = new Pseudonymizer(privacy);
  const target = inc.processes.find((p) => p.role === 'target');
  return [
    'Objet : Demande d’information — alerte de sécurité sur votre poste',
    '',
    'Bonjour,',
    '',
    `Notre solution de sécurité a signalé une activité sur le poste ${ps.host(inc.endpoint?.value) ?? '(poste)'}${inc.detectedAt ? ` le ${inc.detectedAt.value.slice(0, 16).replace('T', ' à ')} (UTC)` : ''}${target?.name ? `, impliquant l’application ou le processus « ${target.name.value} »` : ''}.`,
    '',
    'Afin de compléter notre analyse, pourriez-vous nous indiquer :',
    '1. Si vous utilisiez cette application à ce moment-là et dans quel but ;',
    '2. Si vous avez récemment installé un logiciel, une extension ou ouvert une pièce jointe inhabituelle ;',
    '3. Si vous avez constaté un comportement anormal de votre poste.',
    '',
    'Il s’agit d’une vérification de routine : aucune action de votre part n’est nécessaire sur le poste. Merci de ne pas tenter de réinstaller ou de restaurer un élément bloqué par la solution de sécurité sans l’accord de l’équipe.',
    '',
    'Cordialement,',
    sender || 'L’équipe sécurité'
  ].join('\n');
}

export function infraSummary(ctx: ReportContext, inc: Incident, privacy: PrivacyOptions): string {
  const ps = new Pseudonymizer(privacy);
  const t = ctx.triage.get(inc.uid) ?? emptyTriage();
  const mit = [...new Set(inc.mitigations.map((m) => m.action))].join(', ') || 'aucune documentée';
  return [
    `[${inc.uid}] ${ps.text(headline(inc))}`,
    `Date (UTC) : ${inc.detectedAt?.value ?? 'n/d'} — Sévérité source : ${sevFr[inc.severity.value]} — Statut : ${STATUS_LABELS[t.status]}`,
    `Mitigation SentinelOne : ${mit}.`,
    `Impact : ${t.businessImpact || 'non qualifié'}.`,
    `Suite : ${t.recommendations || 'qualification en cours'}.`
  ].join('\n');
}

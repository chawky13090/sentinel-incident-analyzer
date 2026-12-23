import type { Incident, MitreMapping, RuleFinding, Severity } from '../domain/types';
import { techniqueById } from '../mitre/attack-subset';
import { normalizeTime } from '../normalization/time';
import type { ThreatAssessment } from '../threats/classify';
import { familyById } from '../threats/taxonomy';

/**
 * Verdict proposé pour un incident : une aide à la décision argumentée, jamais une conclusion.
 * Chaque argument cite le fait qui le fonde ; le poids sert uniquement à ordonner et à trancher.
 */
export type VerdictLevel = 'malicious' | 'suspicious' | 'benign';

export interface Argument {
  readonly weight: number;
  readonly text: string;
}

export interface TimelineItem {
  readonly at: string;
  readonly text: string;
}

export interface Containment {
  readonly state: 'contained' | 'partial' | 'none';
  readonly label: string;
  readonly details: readonly string[];
}

export interface RecommendedAction {
  readonly when: 'Immédiat' | 'Investigation' | 'Clôture';
  readonly text: string;
}

export interface Verdict {
  readonly level: VerdictLevel;
  readonly label: string;
  readonly score: number;
  readonly headline: string;
  readonly forMalicious: readonly Argument[];
  readonly againstMalicious: readonly Argument[];
  readonly containment: Containment;
  readonly timeline: readonly TimelineItem[];
  readonly actions: readonly RecommendedAction[];
  readonly questions: readonly string[];
  readonly huntQueries: readonly string[];
  readonly missing: readonly string[];
  readonly related: readonly string[];
}

const LEVEL_LABEL: Record<VerdictLevel, string> = {
  malicious: 'Malveillant probable',
  suspicious: 'Suspect — à confirmer',
  benign: 'Faux positif probable'
};

const SEV_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0, unknown: -1 };

/** Outils de développement, d'administration ou agents IA dont le comportement peut être légitime. */
const DEV_TOOLS =
  /^(claude|code|cursor|windsurf|copilot|chatgpt|node|python|pythonw|py|git|bash|wsl|windowsterminal|wt|devenv|msbuild|dotnet|java|idea64|pycharm64|rider64|npm|pnpm|yarn|docker|ollama)(\.exe)?$/i;

/** Comportements dont la seule présence pèse fortement (rarement légitimes). */
const STRONG_SIGNALS: readonly [RegExp, number, string][] = [
  [
    /event viewer logs|clear.*(event )?logs?|wevtutil/i,
    3,
    'effacement ou altération des journaux d’événements'
  ],
  [/clipboard phishing/i, 3, 'hameçonnage par presse-papiers (type « ClickFix »)'],
  [/lsass|credential|mimikatz/i, 3, 'accès aux identifiants'],
  [/ransom|encrypt(ed|ion) of (user )?files/i, 4, 'chiffrement de fichiers'],
  [
    /connected to the web|download(ed)?|network connection/i,
    1,
    'interpréteur ayant communiqué avec Internet'
  ],
  [/(encoded|obfuscated) (powershell|cmd)|amsi/i, 1, 'commande encodée ou obfusquée'],
  [/persistent|autorun|startup folder|scheduled task|registry value/i, 2, 'mécanisme de persistance'],
  [/code cave|hook|vectored exception|dll hijack/i, 2, 'technique d’injection ou de détournement de code'],
  [/\.?net (code|assembly)|reflective/i, 1, 'chargement de code .NET en mémoire']
];

const base = (v: string): string => (v.split(/[\\/]/).pop() ?? v).trim();

function iso(v: string | undefined): string | null {
  return v ? normalizeTime(v, 0, true).iso : null;
}

function fmt(isoValue: string): string {
  return isoValue.replace('T', ' ').replace(/\.\d+Z$|Z$/, ' UTC');
}

function containmentOf(inc: Incident): Containment {
  const ms = inc.mitigations;
  if (ms.length === 0)
    return {
      state: 'none',
      label: 'Aucune action de SentinelOne documentée dans les fichiers importés',
      details: []
    };
  const groups = new Map<string, { ok: number; ko: number; first?: string }>();
  for (const m of ms) {
    const k = m.action.toLowerCase();
    const g = groups.get(k) ?? { ok: 0, ko: 0 };
    if (!m.status || /success|succès|ok|done|mitigated/i.test(m.status)) g.ok++;
    else g.ko++;
    const t = iso(m.at ?? m.atRaw);
    if (t && (!g.first || t < g.first)) g.first = t;
    groups.set(k, g);
  }
  const NAME: Record<string, string> = {
    kill: 'processus arrêté(s)',
    quarantine: 'fichier(s) mis en quarantaine'
  };
  const details = [...groups].map(
    ([k, g]) =>
      `${g.ok} ${NAME[k] ?? `action(s) « ${k} »`}${g.ko ? `, ${g.ko} en échec` : ''}${g.first ? ` (à partir de ${fmt(g.first)})` : ''}`
  );
  const failed = [...groups.values()].some((g) => g.ko > 0);
  const quarantined = groups.has('quarantine');
  return failed
    ? { state: 'partial', label: 'Confinement PARTIEL : au moins une action a échoué', details }
    : quarantined
      ? { state: 'contained', label: 'Menace neutralisée par SentinelOne sur le poste', details }
      : {
          state: 'partial',
          label: 'Processus arrêtés, mais aucune mise en quarantaine documentée',
          details
        };
}

function timelineOf(inc: Incident): TimelineItem[] {
  const items: TimelineItem[] = [];
  const t0 = iso(inc.detectedAt?.value);
  // Indicateurs : une ligne par type distinct (première occurrence).
  const seen = new Set<string>();
  for (const i of [...inc.indicators].sort((a, b) => (a.at ?? '').localeCompare(b.at ?? ''))) {
    const t = iso(i.at);
    if (!t || seen.has(i.description)) continue;
    seen.add(i.description);
    const proc = i.observables?.length
      ? ` [${[...new Set(i.observables.map(base))].slice(0, 2).join(', ')}]`
      : '';
    items.push({ at: t, text: `${i.description}${proc}` });
  }
  if (items.length === 0 && t0)
    items.push({ at: t0, text: `Détection « ${inc.detectionName?.value ?? 'sans nom'} »` });
  const byAction = new Map<string, { n: number; first: string }>();
  for (const m of inc.mitigations) {
    const t = iso(m.at ?? m.atRaw);
    if (!t) continue;
    const g = byAction.get(m.action) ?? { n: 0, first: t };
    g.n++;
    if (t < g.first) g.first = t;
    byAction.set(m.action, g);
  }
  for (const [a, g] of byAction)
    items.push({
      at: g.first,
      text:
        a.toLowerCase() === 'kill'
          ? `SentinelOne arrête ${g.n} processus`
          : a.toLowerCase() === 'quarantine'
            ? `SentinelOne met ${g.n} fichier(s) en quarantaine`
            : `SentinelOne : ${a} (${g.n})`
    });
  items.sort((a, b) => a.at.localeCompare(b.at));
  if (items.length > 12) {
    const head = items.slice(0, 10);
    const tail = items.slice(-2);
    return [...head, { at: tail[0]!.at, text: `… ${items.length - 12} autre(s) événement(s) …` }, ...tail];
  }
  return items;
}

/** Construit le verdict proposé pour un incident. */
export function buildVerdict(
  inc: Incident,
  t: ThreatAssessment,
  findings: readonly RuleFinding[],
  others: readonly Incident[] = []
): Verdict {
  const pro: Argument[] = [];
  const con: Argument[] = [];

  // Indicateurs de la source, par sévérité.
  const high = inc.indicators.filter((i) => /high|critical/i.test(i.severity ?? i.category ?? ''));
  if (high.length)
    pro.push({
      weight: Math.min(3, 1 + high.length),
      text: `${high.length} comportement(s) jugé(s) de sévérité élevée par SentinelOne : ${[...new Set(high.map((i) => i.description))].slice(0, 3).join(' ; ')}`
    });
  // Signaux forts, chacun compté une fois.
  const texts = [
    ...inc.indicators.map((i) => `${i.description} ${i.detail ?? ''}`),
    ...findings.map((f) => f.title),
    inc.classification?.value ?? '',
    inc.detectionName?.value ?? ''
  ].join('\n');
  for (const [re, w, label] of STRONG_SIGNALS)
    if (re.test(texts)) pro.push({ weight: w, text: `Comportement observé : ${label}` });
  // Tactiques MITRE fournies par la source.
  const tactics = new Set<string>();
  for (const i of inc.indicators) for (const x of i.tactics) if (x.tactic) tactics.add(x.tactic);
  const serious = [...tactics].filter((x) =>
    /defense evasion|credential|command and control|exfiltration|impact|persistence|privilege/i.test(x)
  );
  if (serious.length)
    pro.push({
      weight: Math.min(2, serious.length),
      text: `Tactiques MITRE ATT&CK relevées par SentinelOne : ${serious.join(', ')}`
    });
  // Famille de menace.
  if (t.primary) {
    const fam = familyById(t.primary);
    if (SEV_RANK[fam.baseSeverity] >= 3)
      pro.push({
        weight: 2,
        text: `Famille de menace probable : ${fam.label} (gravité de référence élevée)`
      });
  }
  // Sévérité indiquée par la source elle-même.
  if (inc.severity.certainty === 'observed' && SEV_RANK[inc.severity.value] >= 3)
    pro.push({
      weight: inc.severity.value === 'critical' ? 3 : 2,
      text: `Sévérité ${inc.severity.value === 'critical' ? 'critique' : 'élevée'} attribuée par SentinelOne`
    });
  // Constats des règles locales de confiance élevée (déduits, plafonnés).
  const strongRules = findings.filter((f) => f.confidence === 'high');
  if (strongRules.length)
    pro.push({
      weight: Math.min(3, strongRules.length),
      text: `Règles locales déclenchées (déduit) : ${strongRules
        .slice(0, 3)
        .map((f) => f.title)
        .join(' ; ')}`
    });
  // Classification de la source.
  const cls = inc.classification?.value ?? '';
  if (/malicious|malware|trojan|ransom|exploit/i.test(cls))
    pro.push({ weight: 2, text: `SentinelOne a classé la menace comme malveillante : « ${cls} »` });
  else if (/suspicious|pua|pup/i.test(cls))
    pro.push({ weight: 1, text: `SentinelOne a classé la menace comme suspecte : « ${cls} »` });
  // La source a jugé nécessaire d'agir.
  if (inc.mitigations.some((m) => /kill|quarantin/i.test(m.action)))
    pro.push({ weight: 1, text: 'SentinelOne a jugé nécessaire d’arrêter ou de mettre en quarantaine' });

  // Arguments contraires.
  const names = new Set<string>();
  if (inc.detectionName?.value) names.add(base(inc.detectionName.value).split(' ')[0]!);
  for (const p of inc.processes) if (p.name?.value) names.add(base(p.name.value));
  for (const i of inc.indicators) for (const o of i.observables ?? []) names.add(base(o));
  const dev = [...names].filter((n) => DEV_TOOLS.test(n));
  if (dev.length)
    con.push({
      weight: 2,
      text: `Processus à l’origine : outil de développement ou agent IA (${dev.slice(0, 3).join(', ')}). Ces outils lancent légitimement PowerShell ou cmd : vérifier ce que l’utilisateur leur a demandé.`
    });
  if (t.primary === 'ai-agent' || t.primary === 'pup')
    con.push({
      weight: 2,
      text: `Famille probable : ${familyById(t.primary).label} (gravité de référence faible)`
    });
  if (inc.indicators.length && !high.length && SEV_RANK[inc.severity.value] <= 1)
    con.push({ weight: 1, text: 'Aucun comportement de sévérité élevée' });
  if (inc.analystVerdict && /false|faux|benign/i.test(inc.analystVerdict.value))
    con.push({ weight: 4, text: `Verdict déjà posé dans la console : « ${inc.analystVerdict.value} »` });
  if (!tactics.size && !findings.length && !inc.indicators.length)
    con.push({ weight: 1, text: 'Aucun comportement détaillé dans les fichiers importés' });

  // Incidents liés : même classification, même agent ou même Threat ID, dans un délai de 7 jours.
  const day = (x: Incident): number => Date.parse(x.detectedAt?.value ?? '') || NaN;
  const agentOf = (x: Incident): string | undefined => x.indicators.find((i) => i.agentUuid)?.agentUuid;
  const related = others
    .filter((o) => o.uid !== inc.uid)
    .filter((o) => {
      const near = Math.abs(day(o) - day(inc)) <= 7 * 86_400_000;
      const sameCls = !!cls && o.classification?.value === cls;
      const sameAgent = !!agentOf(inc) && agentOf(o) === agentOf(inc);
      const sameHost = inc.endpoint?.certainty === 'observed' && o.endpoint?.value === inc.endpoint.value;
      return (near || Number.isNaN(day(o))) && (sameCls || sameAgent || sameHost);
    })
    .map(
      (o) =>
        `${o.uid} — ${o.detectionName?.value ?? 'sans nom'}${o.classification?.value === cls ? ' (même classification)' : ''}${o.detectedAt ? `, ${fmt(iso(o.detectedAt.value) ?? o.detectedAt.value)}` : ''}`
    );
  if (related.length)
    pro.push({
      weight: 1,
      text: `${related.length} autre(s) incident(s) lié(s) sur la période : l’activité ne semble pas isolée`
    });

  pro.sort((a, b) => b.weight - a.weight);
  con.sort((a, b) => b.weight - a.weight);
  const score =
    Math.min(
      10,
      pro.reduce((s, a) => s + a.weight, 0)
    ) - con.reduce((s, a) => s + a.weight, 0);
  // « Faux positif » exige un argument contraire substantiel : un manque de données ne suffit pas.
  const substantive = con.some((c) => c.weight >= 2);
  const level: VerdictLevel = score >= 6 ? 'malicious' : score >= 2 || !substantive ? 'suspicious' : 'benign';

  const containment = containmentOf(inc);
  const timeline = timelineOf(inc);

  const who = inc.user
    ? ` (utilisateur ${inc.user.value}${inc.user.certainty === 'deduced' ? ', déduit' : ''})`
    : '';
  const where = inc.endpoint?.value ?? 'poste non identifié';
  const fam = t.primary ? familyById(t.primary).label.toLowerCase() : 'activité suspecte non classée';
  const headline =
    `${LEVEL_LABEL[level]} — ${fam} sur ${where}${who}. ` +
    (containment.state === 'contained'
      ? 'SentinelOne a neutralisé la menace sur le poste ; reste à établir l’origine et l’étendue.'
      : containment.state === 'partial'
        ? 'Le confinement n’est pas complet : action prioritaire.'
        : 'Aucune action de confinement documentée : vérifier l’état du poste dans la console.');

  const actions: RecommendedAction[] = [];
  if (level !== 'benign' && containment.state !== 'contained')
    actions.push({
      when: 'Immédiat',
      text: 'Isoler le poste du réseau depuis la console SentinelOne (Network Quarantine) et vérifier que la menace est bien en statut « Mitigated ».'
    });
  if (level === 'malicious')
    actions.push({
      when: 'Immédiat',
      text: `Prévenir l’utilisateur${inc.user ? ` ${inc.user.value}` : ''} de ne plus utiliser le poste et ne pas l’éteindre (conservation des traces).`
    });
  if (
    /identifiants|credential|hameçonnage|clickfix/i.test(pro.map((p) => p.text).join(' ')) ||
    t.primary === 'infostealer'
  )
    actions.push({
      when: 'Immédiat',
      text: 'Réinitialiser le mot de passe de l’utilisateur, révoquer ses sessions (Entra ID / Microsoft 365) et vérifier les connexions récentes.'
    });
  actions.push({
    when: 'Investigation',
    text: `Ouvrir la menace dans la console (Threat ID ${inc.threatId?.value ?? 'non renseigné'}) → Storyline : identifier le processus initial et la commande PowerShell complète.`
  });
  if (dev.length)
    actions.push({
      when: 'Investigation',
      text: `Demander à l’utilisateur ce qu’il a demandé à ${dev[0]} juste avant ${timeline[0] ? fmt(timeline[0].at) : 'la détection'}, et récupérer le script ou la conversation concernée.`
    });
  actions.push({
    when: 'Investigation',
    text: 'Rechercher le même comportement sur les autres postes (requêtes ci-dessous dans Event Search / Deep Visibility).'
  });
  if (/persistance/.test(pro.map((p) => p.text).join(' ')))
    actions.push({
      when: 'Investigation',
      text: 'Contrôler les mécanismes de persistance sur le poste : tâches planifiées, clés Run, dossier Démarrage.'
    });
  if (/journaux/.test(pro.map((p) => p.text).join(' ')))
    actions.push({
      when: 'Investigation',
      text: 'Les journaux d’événements ont pu être altérés : s’appuyer sur la télémétrie SentinelOne et les journaux centralisés (SIEM), pas sur le poste.'
    });
  actions.push(
    level === 'benign'
      ? {
          when: 'Clôture',
          text: 'Si l’action est confirmée légitime : marquer « False positive » dans la console avec justification. Pas d’exclusion sans validation formelle de l’équipe sécurité.'
        }
      : {
          when: 'Clôture',
          text: 'Après remédiation : rattacher les preuves (Storyline, rapports Kill/Quarantine) au ticket, marquer « True positive » dans la console, et analyser pour éviter que l’incident se reproduise.'
        }
  );

  const questions = [
    ...(dev.length ? [`Qu’a demandé l’utilisateur à ${dev[0]} à ce moment-là ?`] : []),
    'L’utilisateur a-t-il copié-collé une commande, ouvert une pièce jointe ou un lien juste avant ?',
    ...(t.primary ? familyById(t.primary).questions.slice(0, 2) : [])
  ].slice(0, 4);

  const agent = inc.indicators.find((i) => i.agentUuid)?.agentUuid;
  const procs = [...names].filter((n) => /\.exe$/i.test(n)).slice(0, 3);
  const huntQueries = [
    ...(procs.length
      ? [
          `src.process.name in (${procs.map((p) => `"${p}"`).join(', ')}) AND tgt.process.name in ("powershell.exe", "pwsh.exe", "cmd.exe")`
        ]
      : []),
    ...(agent ? [`agent.uuid = "${agent}"`] : []),
    ...(/encod/i.test(texts)
      ? ['tgt.process.cmdline contains:anycase ("-enc", "-encodedcommand", "frombase64string")']
      : [])
  ];

  const missing = [
    ...(!inc.endpoint || inc.endpoint.certainty !== 'observed' ? ['nom du poste'] : []),
    ...(!inc.user || inc.user.certainty !== 'observed' ? ['utilisateur'] : []),
    ...(!inc.processes.some((p) => p.commandLine) ? ['ligne de commande'] : [])
  ];

  return {
    level,
    label: LEVEL_LABEL[level],
    score,
    headline,
    forMalicious: pro,
    againstMalicious: con,
    containment,
    timeline,
    actions,
    questions,
    huntQueries,
    related,
    missing
  };
}

/** Techniques MITRE de l'incident, libellées. */
export function techniquesOf(inc: Incident, mitre: readonly MitreMapping[]): string[] {
  return [...new Set(mitre.filter((m) => m.incidentUid === inc.uid).map((m) => m.techniqueId))].map(
    (id) => `${id}${techniqueById(id) ? ` ${techniqueById(id)!.name}` : ''}`
  );
}

/** Rapport prêt à coller : `jira` (balisage wiki Jira) ou `mail` (texte brut). */
export function verdictReport(
  inc: Incident,
  v: Verdict,
  techniques: readonly string[],
  format: 'jira' | 'mail'
): string {
  const J = format === 'jira';
  const h = (s: string): string => (J ? `h3. ${s}` : `${s.toUpperCase()}\n${'-'.repeat(s.length)}`);
  const li = (s: string): string => (J ? `* ${s}` : `- ${s}`);
  const code = (s: string): string => (J ? `{noformat}${s}{noformat}` : `    ${s}`);
  const title = `[SOC] ${v.label} — ${inc.detectionName?.value ?? 'Détection'} — ${inc.endpoint?.value ?? 'poste non identifié'}`;
  const lines = [
    J ? `h2. ${title}` : title,
    '',
    J ? `*Verdict proposé :* ${v.label}` : `Verdict proposé : ${v.label}`,
    v.headline,
    '',
    h('Identification'),
    li(`Threat ID : ${inc.threatId?.value ?? 'non renseigné'}`),
    li(`Classification : ${inc.classification?.value ?? 'non renseignée'}`),
    li(
      `Poste : ${inc.endpoint?.value ?? 'non identifié'}${inc.endpoint?.certainty === 'deduced' ? ' (déduit)' : ''}`
    ),
    li(
      `Utilisateur : ${inc.user?.value ?? 'non identifié'}${inc.user?.certainty === 'deduced' ? ' (déduit, à confirmer)' : ''}`
    ),
    li(
      `Première activité : ${inc.detectedAt ? fmt(iso(inc.detectedAt.value) ?? inc.detectedAt.value) : 'non renseignée'}`
    ),
    '',
    h('Ce qui s’est passé'),
    ...v.timeline.map((x) => li(`${fmt(x.at)} — ${x.text}`)),
    '',
    h('Arguments en faveur d’une menace réelle'),
    ...(v.forMalicious.length ? v.forMalicious.map((a) => li(a.text)) : [li('Aucun')]),
    '',
    h('Arguments en faveur d’un faux positif'),
    ...(v.againstMalicious.length ? v.againstMalicious.map((a) => li(a.text)) : [li('Aucun')]),
    '',
    ...(v.related.length ? [h('Incidents liés'), ...v.related.map((r) => li(r)), ''] : []),
    h('Confinement'),
    li(v.containment.label),
    ...v.containment.details.map((d) => li(d)),
    ...(techniques.length ? ['', h('MITRE ATT&CK'), li(techniques.slice(0, 12).join(', '))] : []),
    '',
    h('Actions recommandées'),
    ...v.actions.map((a) => li(`[${a.when}] ${a.text}`)),
    '',
    h('Questions à poser à l’utilisateur'),
    ...v.questions.map((q) => li(q)),
    ...(v.huntQueries.length
      ? ['', h('Recherche sur le parc (Event Search)'), ...v.huntQueries.map(code)]
      : []),
    ...(v.missing.length
      ? [
          '',
          li(`Informations absentes des exports : ${v.missing.join(', ')} (à compléter depuis la console).`)
        ]
      : []),
    '',
    J
      ? '_Verdict proposé par Sentinel Incident Analyzer à partir des exports SentinelOne : aide à la décision, à valider par l’analyste._'
      : 'Verdict proposé par Sentinel Incident Analyzer à partir des exports SentinelOne : aide à la décision, à valider par l’analyste.'
  ];
  return lines.join('\n');
}

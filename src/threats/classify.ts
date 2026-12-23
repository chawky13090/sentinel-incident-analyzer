/**
 * Qualification d'un incident : famille de menace probable, confiance, gravité estimée, priorité
 * de traitement, justification et récapitulatif rédigé.
 *
 * Tout est « déduit » : la classification combine (1) la classification et le nom de détection
 * fournis par la source (observés) et (2) les constats des règles locales. Elle ne remplace ni la
 * sévérité de la source ni la qualification de l'analyste, et ne conclut jamais à un faux positif.
 */
import type { Incident, RuleFinding, Severity } from '../domain/types';
import {
  FAMILIES,
  familyById,
  GENERIC_RULE_CAP,
  RULE_SIGNALS,
  SOURCE_KEYWORDS,
  type FamilyId,
  type ThreatFamily
} from './taxonomy';

export interface FamilyScore {
  readonly family: FamilyId;
  readonly score: number;
  readonly reasons: readonly string[];
}

export type Priority = 'P1' | 'P2' | 'P3' | 'P4';

export interface ThreatAssessment {
  readonly incidentUid: string;
  /** Famille principale ; null si aucun indice suffisant (« Non classé »). */
  readonly primary: FamilyId | null;
  readonly secondary: readonly FamilyId[];
  readonly scores: readonly FamilyScore[];
  readonly confidence: 'high' | 'medium' | 'low';
  readonly estimatedSeverity: Exclude<Severity, 'unknown'> | null;
  readonly priority: Priority;
  readonly priorityReason: string;
  readonly justification: readonly string[];
  readonly recap: string;
  readonly certainty: 'deduced';
}

const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0, unknown: -1 };
const SEV_FR: Record<Severity, string> = {
  critical: 'critique',
  high: 'élevée',
  medium: 'moyenne',
  low: 'faible',
  info: 'informative',
  unknown: 'non renseignée'
};
const PRIO: readonly Priority[] = ['P4', 'P4', 'P3', 'P2', 'P1'];

/** Classe un incident à partir de ses données et des constats des règles. */
export function assess(inc: Incident, findings: readonly RuleFinding[]): ThreatAssessment {
  const acc = new Map<FamilyId, { score: number; reasons: string[] }>();
  const add = (f: FamilyId, w: number, why: string): void => {
    const cur = acc.get(f) ?? { score: 0, reasons: [] };
    cur.score += w;
    if (cur.reasons.length < 8) cur.reasons.push(why);
    acc.set(f, cur);
  };

  // (1) Classification et nom de détection de la source : indices observés, poids fort.
  const srcText = `${inc.classification?.value ?? ''} ${inc.detectionName?.value ?? ''}`
    .toLowerCase()
    .slice(0, 2000);
  let sourceMatched = false;
  for (const [re, fam] of SOURCE_KEYWORDS)
    if (re.test(srcText)) {
      if (acc.has(fam) && acc.get(fam)!.reasons.some((r) => r.startsWith('Source'))) continue;
      add(
        fam,
        fam === 'loader' ? 3 : 5,
        `Source : « ${(inc.classification?.value ?? inc.detectionName?.value ?? '').slice(0, 80)} »`
      );
      sourceMatched = true;
    }

  // (2) Constats des règles locales : indices déduits.
  const fromRules = new Map<FamilyId, number>();
  for (const f of findings)
    for (const [fam, w] of RULE_SIGNALS[f.ruleId] ?? []) {
      const cap = GENERIC_RULE_CAP[fam] ?? Infinity;
      const used = fromRules.get(fam) ?? 0;
      const eff = Math.min(w, cap - used);
      fromRules.set(fam, used + Math.max(0, eff));
      add(fam, Math.max(0, eff), `${f.ruleId} — ${f.title}`);
    }

  // (3) Indicateurs comportementaux de la source : indices observés, poids faible, plafonné.
  const fromInd = new Map<FamilyId, number>();
  for (const ind of inc.indicators) {
    const text = `${ind.description} ${ind.detail ?? ''}`.toLowerCase().slice(0, 1000);
    for (const [re, fam] of SOURCE_KEYWORDS) {
      if (!re.test(text)) continue;
      const n = fromInd.get(fam) ?? 0;
      if (n >= 3) continue;
      fromInd.set(fam, n + 1);
      add(fam, 1, `Indicateur SentinelOne : « ${ind.description.slice(0, 80)} »`);
    }
  }

  const scores: FamilyScore[] = [...acc.entries()]
    .map(([family, v]) => ({ family, score: v.score, reasons: v.reasons }))
    .sort(
      (a, b) =>
        b.score - a.score || RANK[familyById(b.family).baseSeverity] - RANK[familyById(a.family).baseSeverity]
    );

  const top = scores[0];
  const primary = top && top.score >= 2 ? top.family : null;
  const second = scores[1];
  const margin = top ? top.score - (second?.score ?? 0) : 0;
  const confidence: ThreatAssessment['confidence'] = !top
    ? 'low'
    : top.score >= 6 && margin >= 2
      ? 'high'
      : top.score >= 3 || sourceMatched
        ? 'medium'
        : 'low';
  const secondary = scores
    .slice(1)
    .filter((s) => s.score >= 2)
    .slice(0, 4)
    .map((s) => s.family);

  // Gravité estimée : la plus grave des familles retenues (principale + secondaires).
  const retained = primary ? [primary, ...secondary] : [];
  const estimatedSeverity = retained.length
    ? retained.map((f) => familyById(f).baseSeverity).sort((a, b) => RANK[b] - RANK[a])[0]!
    : null;

  // Priorité : la plus forte entre la sévérité de la source (observée) et la gravité estimée.
  const srcRank = RANK[inc.severity.value];
  const estRank = estimatedSeverity ? RANK[estimatedSeverity] : -1;
  const best = Math.max(srcRank, estRank, 0);
  const priority = PRIO[best]!;
  const priorityReason =
    srcRank >= estRank
      ? `Sévérité ${SEV_FR[inc.severity.value]} indiquée par la source`
      : `Gravité ${SEV_FR[estimatedSeverity!]} estimée pour la famille « ${familyById(primary ?? secondary[0]!).label} » (supérieure à la sévérité de la source : ${SEV_FR[inc.severity.value]})`;

  const justification: string[] = [];
  if (!primary)
    justification.push(
      'Aucun indice suffisant pour rattacher une famille de menace : incident « non classé ».'
    );
  else {
    justification.push(
      `Famille retenue : ${familyById(primary).label} (score ${top!.score}${second ? `, suivante : ${familyById(second.family).label} ${second.score}` : ''}).`
    );
    for (const r of top!.reasons) justification.push(r);
  }
  if (!sourceMatched)
    justification.push(
      'La classification de la source ne désigne pas de famille connue : qualification fondée sur les comportements.'
    );

  const recap = buildRecap(inc, findings, primary ? familyById(primary) : null, confidence, priority);
  return {
    incidentUid: inc.uid,
    primary,
    secondary,
    scores,
    confidence,
    estimatedSeverity,
    priority,
    priorityReason,
    justification,
    recap,
    certainty: 'deduced'
  };
}

const CONF_FR = { high: 'élevée', medium: 'moyenne', low: 'faible' } as const;

function procChain(inc: Incident): string | null {
  const byKey = new Map(inc.processes.map((p) => [p.key, p]));
  const target = inc.processes.find((p) => p.role === 'target') ?? inc.processes[0];
  if (!target) return null;
  const chain: string[] = [];
  let cur: typeof target | undefined = target;
  const seen = new Set<string>();
  while (cur && !seen.has(cur.key) && chain.length < 6) {
    seen.add(cur.key);
    chain.unshift(cur.name?.value ?? cur.path?.value ?? `PID ${cur.pid?.value ?? '?'}`);
    cur = cur.parentKey ? byKey.get(cur.parentKey) : undefined;
  }
  return chain.join(' → ');
}

/** Récapitulatif rédigé, construit uniquement à partir des faits disponibles. */
export function buildRecap(
  inc: Incident,
  findings: readonly RuleFinding[],
  family: ThreatFamily | null,
  confidence: ThreatAssessment['confidence'],
  priority: Priority
): string {
  const v = (x: { value: string } | undefined, fallback = 'non renseigné'): string => x?.value || fallback;
  const parts: string[] = [];
  parts.push(
    `Le ${v(inc.detectedAt, 'date non renseignée')}, SentinelOne a signalé « ${v(inc.detectionName, 'détection sans nom')} » ` +
      `(sévérité ${SEV_FR[inc.severity.value]}) sur le poste ${v(inc.endpoint)}${inc.user ? `, utilisateur ${inc.user.value}` : ''}.`
  );
  const chain = procChain(inc);
  if (chain) parts.push(`Chaîne de processus observée : ${chain}.`);
  const target = inc.processes.find((p) => p.role === 'target') ?? inc.processes[0];
  if (target?.commandLine)
    parts.push(
      `Ligne de commande : ${target.commandLine.value.slice(0, 220)}${target.commandLine.value.length > 220 ? '…' : ''}`
    );
  if (findings.length)
    parts.push(
      `Comportements relevés par les règles locales (${findings.length}) : ${findings
        .slice(0, 6)
        .map((f) => f.title.toLowerCase())
        .join(' ; ')}${findings.length > 6 ? ' ; …' : ''}.`
    );
  else parts.push('Aucun comportement relevé par les règles locales.');
  parts.push(
    family
      ? `Qualification déduite : ${family.label} (confiance ${CONF_FR[confidence]}), priorité ${priority}. ${family.definition}`
      : `Qualification déduite : non classé, priorité ${priority}.`
  );
  const acts = [...new Set(inc.mitigations.map((m) => `${m.action}${m.status ? ` (${m.status})` : ''}`))];
  parts.push(
    acts.length
      ? `Actions SentinelOne documentées : ${acts.join(', ')}.`
      : 'Aucune action SentinelOne documentée dans les données.'
  );
  if (inc.incomplete.length) parts.push(`Données manquantes : ${inc.incomplete.slice(0, 5).join(', ')}.`);
  if (family) parts.push(`À vérifier en priorité : ${family.toVerify.slice(0, 2).join(' ; ')}.`);
  parts.push('Ce récapitulatif est une aide à l’analyse : il ne constitue pas une conclusion.');
  return parts.join(' ');
}

/** Répartition des incidents par famille principale (« non classé » inclus). */
export function familyDistribution(
  list: readonly ThreatAssessment[]
): { id: FamilyId | 'unclassified'; label: string; count: number }[] {
  const counts = new Map<FamilyId | 'unclassified', number>();
  for (const a of list)
    counts.set(a.primary ?? 'unclassified', (counts.get(a.primary ?? 'unclassified') ?? 0) + 1);
  return [
    ...FAMILIES.map((f) => ({ id: f.id as FamilyId | 'unclassified', label: f.label })),
    { id: 'unclassified' as const, label: 'Non classé' }
  ]
    .map((f) => ({ ...f, count: counts.get(f.id) ?? 0 }))
    .filter((f) => f.count > 0)
    .sort((a, b) => b.count - a.count);
}

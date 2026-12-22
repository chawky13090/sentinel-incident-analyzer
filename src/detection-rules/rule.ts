import type { Incident, ProcessInfo, Provenance, RuleFinding } from '../domain/types';

/** Définition déclarative et documentée d'une règle comportementale passive. */
export interface DetectionRule {
  readonly id: string;
  readonly version: string;
  readonly title: string;
  readonly description: string;
  readonly conditions: string;
  readonly rationale: string;
  readonly requiredData: readonly string[];
  readonly confidence: 'low' | 'medium' | 'high';
  readonly limitations: string;
  readonly references: readonly string[];
  readonly mitre: readonly string[];
  /** Retourne les éléments de preuve ; tableau vide si la règle ne se déclenche pas. */
  readonly evaluate: (incident: Incident) => { text: string; source?: Provenance }[];
}

/** Longueur maximale analysée par champ : borne le coût des expressions régulières. */
export const MAX_SCAN = 8192;

export const lc = (s: string | undefined): string => (s ?? '').slice(0, MAX_SCAN).toLowerCase();

export function baseName(p: string | undefined): string {
  const s = lc(p);
  return s.slice(Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/')) + 1);
}

export const procName = (p: ProcessInfo): string => baseName(p.name?.value ?? p.path?.value);

export function runRule(rule: DetectionRule, incident: Incident): RuleFinding | null {
  const evidence = rule.evaluate(incident);
  if (evidence.length === 0) return null;
  return {
    ruleId: rule.id,
    ruleVersion: rule.version,
    title: rule.title,
    incidentUid: incident.uid,
    confidence: rule.confidence,
    evidence: evidence.slice(0, 20),
    mitre: rule.mitre,
    certainty: 'deduced'
  };
}

import type { Incident, MitreMapping, RuleFinding } from '../domain/types';
import { extractTechniqueIds, techniqueById } from './attack-subset';

/**
 * Correspondances MITRE : celles fournies par la source (indicateurs SentinelOne) sont distinguées
 * de celles proposées par les règles locales (toujours non validées par défaut).
 */
export function mitreMappings(
  incidents: readonly Incident[],
  findings: readonly RuleFinding[],
  validated: ReadonlySet<string>
): MitreMapping[] {
  const out = new Map<string, MitreMapping>();
  const key = (uid: string, id: string, origin: string): string => `${uid}|${id}|${origin}`;
  for (const inc of incidents) {
    for (const ind of inc.indicators) {
      for (const t of ind.tactics) {
        for (const tech of t.techniques) {
          for (const id of extractTechniqueIds(tech)) {
            const k = key(inc.uid, id, 'sentinelone');
            if (!out.has(k)) {
              out.set(k, {
                incidentUid: inc.uid,
                techniqueId: id,
                origin: 'sentinelone',
                evidence: `Indicateur source : ${ind.description}`,
                confidence: 'high',
                validated: validated.has(k)
              });
            }
          }
        }
      }
    }
  }
  for (const f of findings) {
    for (const id of f.mitre) {
      const k = key(f.incidentUid, id, 'local-engine');
      if (!out.has(k) && techniqueById(id)) {
        out.set(k, {
          incidentUid: f.incidentUid,
          techniqueId: id,
          origin: 'local-engine',
          evidence: `${f.ruleId} — ${f.title}`,
          confidence: f.confidence,
          validated: validated.has(k)
        });
      }
    }
  }
  return [...out.values()];
}

export const mappingKey = (m: Pick<MitreMapping, 'incidentUid' | 'techniqueId' | 'origin'>): string =>
  `${m.incidentUid}|${m.techniqueId}|${m.origin}`;

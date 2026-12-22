import { assess, type ThreatAssessment } from '../threats/classify';
import { correlate, recurrences, type Recurrence } from '../correlation/engine';
import { RULES } from '../detection-rules/rules';
import { runRule } from '../detection-rules/rule';
import type {
  Correlation,
  Incident,
  Ioc,
  MitreMapping,
  RawRecord,
  RuleFinding,
  SourceFile,
  Triage
} from '../domain/types';
import { collectIocs } from '../indicators/extract';
import { computeStats, type DashboardStats } from '../investigation/stats';
import { buildTimeline, type TimelineEvent } from '../investigation/timeline';
import { mitreMappings } from '../mitre/mapping';
import { buildIncidents, type BuildOptions } from '../normalization/build-incidents';

export interface Analysis {
  readonly incidents: readonly Incident[];
  readonly findings: readonly RuleFinding[];
  readonly correlations: readonly Correlation[];
  readonly recurrences: readonly Recurrence[];
  readonly iocs: readonly Ioc[];
  readonly mitre: readonly MitreMapping[];
  readonly timeline: readonly TimelineEvent[];
  readonly stats: DashboardStats;
  readonly warnings: readonly string[];
  readonly unattachedIndicators: readonly { fileId: string; count: number }[];
  /** Qualification déduite de chaque incident (famille, priorité, récapitulatif), par uid. */
  readonly threats: ReadonlyMap<string, ThreatAssessment>;
}

/** Pipeline complet, déterministe et sans effet de bord. */
export function analyze(
  files: readonly SourceFile[],
  records: readonly RawRecord[],
  triage: ReadonlyMap<string, Triage>,
  validatedMitre: ReadonlySet<string>,
  opts: BuildOptions
): Analysis {
  const built = buildIncidents(files, records, opts);
  const incidents = built.incidents;
  const findings = incidents.flatMap((i) =>
    RULES.map((r) => runRule(r, i)).filter((f): f is RuleFinding => f !== null)
  );
  const byInc = new Map<string, RuleFinding[]>();
  for (const f of findings) {
    const l = byInc.get(f.incidentUid);
    if (l) l.push(f);
    else byInc.set(f.incidentUid, [f]);
  }
  const threats = new Map(incidents.map((i) => [i.uid, assess(i, byInc.get(i.uid) ?? [])] as const));
  const recs = recurrences(incidents);
  const textIds = new Set(files.filter((f) => f.kind === 'text').map((f) => f.id));
  return {
    incidents,
    findings,
    correlations: correlate(incidents),
    recurrences: recs,
    iocs: collectIocs(
      incidents,
      records.filter((r) => textIds.has(r.fileId)),
      files
    ),
    mitre: mitreMappings(incidents, findings, validatedMitre),
    timeline: buildTimeline(incidents, triage),
    stats: computeStats(incidents, triage, recs),
    warnings: built.warnings,
    unattachedIndicators: built.unattachedIndicators,
    threats
  };
}

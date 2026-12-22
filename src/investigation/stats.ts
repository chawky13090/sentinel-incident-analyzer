import type { Incident, Severity, Triage, TriageStatus } from '../domain/types';
import { SEVERITIES, TRIAGE_STATUSES } from '../domain/types';
import type { Recurrence } from '../correlation/engine';

export interface DashboardStats {
  readonly incidents: number;
  readonly uniqueDetections: number;
  readonly endpoints: number;
  readonly users: number;
  readonly bySeverity: Readonly<Record<Severity, number>>;
  readonly killed: number;
  readonly quarantined: number;
  readonly remediated: number;
  readonly recurring: number;
  readonly pending: number;
  readonly byDay: readonly [string, number][];
  readonly topProcesses: readonly [string, number][];
  readonly topDetections: readonly [string, number][];
  readonly topEndpoints: readonly [string, number][];
  readonly byStatus: Readonly<Record<TriageStatus, number>>;
  readonly undated: number;
}

function top(values: readonly (string | undefined)[], n: number): [string, number][] {
  const m = new Map<string, number>();
  for (const v of values) if (v) m.set(v, (m.get(v) ?? 0) + 1);
  return [...m].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, n);
}

/** Statistiques calculées exclusivement à partir des incidents importés (fonction pure). */
export function computeStats(
  incidents: readonly Incident[],
  triage: ReadonlyMap<string, Triage>,
  recs: readonly Recurrence[]
): DashboardStats {
  const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  const byStatus = Object.fromEntries(TRIAGE_STATUSES.map((s) => [s, 0])) as Record<TriageStatus, number>;
  for (const i of incidents) {
    bySeverity[i.severity.value]++;
    byStatus[triage.get(i.uid)?.status ?? 'new']++;
  }
  const recurringSet = new Set(recs.flatMap((r) => r.incidentUids));
  const dated = incidents.filter((i) => i.detectedAt && i.detectedAt.certainty !== 'unavailable');
  const byDay = top(
    dated.map((i) => i.detectedAt!.value.slice(0, 10)),
    10_000
  ).sort((a, b) => a[0].localeCompare(b[0]));
  const has = (i: Incident, re: RegExp): boolean => i.mitigations.some((m) => re.test(m.action));
  return {
    incidents: incidents.length,
    uniqueDetections: new Set(incidents.map((i) => i.detectionName?.value.toLowerCase()).filter(Boolean))
      .size,
    endpoints: new Set(incidents.map((i) => i.endpoint?.value.toLowerCase()).filter(Boolean)).size,
    users: new Set(incidents.map((i) => i.user?.value.toLowerCase()).filter(Boolean)).size,
    bySeverity,
    killed: incidents.filter((i) => has(i, /kill/i)).length,
    quarantined: incidents.filter((i) => has(i, /quarantin/i)).length,
    remediated: incidents.filter((i) => has(i, /remediat|rollback|remédi/i)).length,
    recurring: recurringSet.size,
    pending: byStatus.new,
    byDay,
    topProcesses: top(
      incidents.flatMap((i) => [
        ...new Set(i.processes.filter((p) => p.role === 'target').map((p) => p.name?.value ?? p.path?.value))
      ]),
      10
    ),
    topDetections: top(
      incidents.map((i) => i.detectionName?.value),
      10
    ),
    topEndpoints: top(
      incidents.map((i) => i.endpoint?.value),
      10
    ),
    byStatus,
    undated: incidents.length - dated.length
  };
}

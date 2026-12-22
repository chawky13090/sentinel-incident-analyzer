import type { Incident, Severity, Triage } from '../domain/types';

export type TimelineKind = 'detection' | 'process' | 'indicator' | 'mitigation' | 'analyst';

export interface TimelineEvent {
  readonly at: string | null;
  readonly raw?: string;
  readonly kind: TimelineKind;
  readonly incidentUid: string;
  readonly label: string;
  readonly severity: Severity;
  readonly user?: string;
  readonly endpoint?: string;
  readonly certainty: 'observed' | 'deduced' | 'manual' | 'unavailable';
}

/** Chronologie : uniquement les événements horodatés par la source ou par l'analyste. */
export function buildTimeline(
  incidents: readonly Incident[],
  triage: ReadonlyMap<string, Triage>
): TimelineEvent[] {
  const ev: TimelineEvent[] = [];
  for (const inc of incidents) {
    const common = {
      incidentUid: inc.uid,
      severity: inc.severity.value,
      user: inc.user?.value,
      endpoint: inc.endpoint?.value
    };
    const ok = inc.detectedAt && inc.detectedAt.certainty !== 'unavailable';
    ev.push({
      ...common,
      at: ok ? inc.detectedAt!.value : null,
      raw: inc.detectedAtRaw,
      kind: 'detection',
      label: `Détection : ${inc.detectionName?.value ?? 'nom indisponible'}`,
      certainty: ok ? (inc.detectedAt!.certainty === 'deduced' ? 'deduced' : 'observed') : 'unavailable'
    });
    for (const p of inc.processes) {
      if (p.startedAt)
        ev.push({
          ...common,
          at: safeIso(p.startedAt.value),
          raw: p.startedAt.value,
          kind: 'process',
          label: `Processus ${p.name?.value ?? p.pid?.value ?? ''}`,
          certainty: 'observed'
        });
    }
    for (const m of inc.mitigations) {
      ev.push({
        ...common,
        at: m.at ?? null,
        raw: m.atRaw,
        kind: 'mitigation',
        label: `Mitigation : ${m.action}${m.status ? ` (${m.status})` : ''}`,
        certainty: m.at ? (m.certainty === 'deduced' ? 'deduced' : 'observed') : 'unavailable'
      });
    }
    for (const h of triage.get(inc.uid)?.history ?? []) {
      ev.push({
        ...common,
        at: h.at,
        kind: 'analyst',
        label: `Analyste (${h.author || 'non renseigné'}) : ${h.text}`,
        certainty: 'manual'
      });
    }
  }
  return ev.sort((a, b) => (a.at ?? '9999').localeCompare(b.at ?? '9999'));
}

function safeIso(v: string): string | null {
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

export interface TimelineFilter {
  readonly from?: string;
  readonly to?: string;
  readonly user?: string;
  readonly endpoint?: string;
  readonly severity?: Severity;
  readonly incidentUid?: string;
}

export function filterTimeline(ev: readonly TimelineEvent[], f: TimelineFilter): TimelineEvent[] {
  const lc = (s?: string): string => (s ?? '').toLowerCase();
  return ev.filter(
    (e) =>
      (!f.from || (e.at !== null && e.at >= f.from)) &&
      (!f.to || (e.at !== null && e.at <= f.to)) &&
      (!f.user || lc(e.user).includes(lc(f.user))) &&
      (!f.endpoint || lc(e.endpoint).includes(lc(f.endpoint))) &&
      (!f.severity || e.severity === f.severity) &&
      (!f.incidentUid || e.incidentUid === f.incidentUid)
  );
}

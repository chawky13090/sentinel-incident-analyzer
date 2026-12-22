import type { Correlation, Incident } from '../domain/types';

interface KeyDef {
  readonly kind: string;
  readonly label: string;
  readonly confidence: Correlation['confidence'];
  readonly limits: string;
  readonly keys: (i: Incident) => string[];
}

const low = (s: string | undefined): string => (s ?? '').trim().toLowerCase();

const KEY_DEFS: readonly KeyDef[] = [
  {
    kind: 'storyline',
    label: 'Même Storyline ID',
    confidence: 'high',
    limits: 'Identifiant attribué par SentinelOne ; sa portée dépend de la console.',
    keys: (i) => (i.storylineId ? [low(i.storylineId.value)] : [])
  },
  {
    kind: 'incident-id',
    label: 'Même Incident ID',
    confidence: 'high',
    limits: 'Regroupement déjà effectué par la source.',
    keys: (i) => (i.incidentId ? [low(i.incidentId.value)] : [])
  },
  {
    kind: 'hash',
    label: 'Même empreinte de fichier',
    confidence: 'high',
    limits: 'Un même binaire légitime (outil commun) peut apparaître sur de nombreux postes.',
    keys: (i) => [
      ...new Set(
        i.processes.flatMap((p) =>
          [p.sha256?.value, p.sha1?.value, p.md5?.value].filter((x): x is string => !!x).map(low)
        )
      )
    ]
  },
  {
    kind: 'path',
    label: 'Même chemin de fichier ou d’exécutable',
    confidence: 'medium',
    limits: 'Un chemin identique ne garantit pas un contenu identique.',
    keys: (i) => [
      ...new Set([
        ...i.files.map((f) => low(f.value)),
        ...i.processes.map((p) => low(p.path?.value)).filter(Boolean)
      ])
    ]
  },
  {
    kind: 'detection-endpoint',
    label: 'Même détection sur le même poste',
    confidence: 'medium',
    limits: 'Peut refléter une récurrence d’un faux positif comme une réinfection.',
    keys: (i) =>
      i.detectionName && i.endpoint ? [`${low(i.detectionName.value)}@${low(i.endpoint.value)}`] : []
  },
  {
    kind: 'process-cmd',
    label: 'Même ligne de commande',
    confidence: 'medium',
    limits: 'Des scripts de déploiement identiques produisent des lignes de commande identiques.',
    keys: (i) => [...new Set(i.processes.map((p) => low(p.commandLine?.value)).filter((c) => c.length >= 12))]
  },
  {
    kind: 'indicator',
    label: 'Même indicateur comportemental (source)',
    confidence: 'medium',
    limits: 'Un indicateur générique peut être partagé par des activités sans lien.',
    keys: (i) => [...new Set(i.indicators.map((x) => low(x.description)).filter(Boolean))]
  },
  {
    kind: 'similar-detection',
    label: 'Détections similaires (nom normalisé, sans chiffres ni ponctuation)',
    confidence: 'low',
    limits: 'Similarité purement lexicale : des menaces distinctes peuvent porter des noms proches.',
    keys: (i) => {
      const n = low(i.detectionName?.value)
        .replace(/[^a-zà-ÿ]+/g, ' ')
        .trim();
      return n.length >= 6 ? [n] : [];
    }
  },
  {
    kind: 'user',
    label: 'Même utilisateur',
    confidence: 'low',
    limits: 'Corrélation faible : un utilisateur peut être concerné par des incidents sans lien.',
    keys: (i) => (i.user ? [low(i.user.value)] : [])
  }
];

/** Fenêtre de proximité temporelle par poste (minutes). */
export const PROXIMITY_MINUTES = 15;

/**
 * Corrélation par index inversé (O(n) par clé). Chaque lien est justifié et conservé séparément ;
 * aucune fusion automatique d'incidents n'est réalisée.
 */
export function correlate(incidents: readonly Incident[], maxGroup = 500): Correlation[] {
  const out: Correlation[] = [];
  for (const def of KEY_DEFS) {
    const idx = new Map<string, string[]>();
    for (const inc of incidents)
      for (const k of def.keys(inc)) {
        if (!k) continue;
        const list = idx.get(k);
        if (list) list.push(inc.uid);
        else idx.set(k, [inc.uid]);
      }
    for (const [k, uids] of idx) {
      const uniq = [...new Set(uids)];
      if (uniq.length < 2) continue;
      out.push({
        id: `${def.kind}:${k}`,
        kind: def.kind,
        key: k,
        incidentUids: uniq.slice(0, maxGroup),
        justification: `${def.label} (${uniq.length} incidents).`,
        data: k,
        confidence: def.confidence,
        limits: uniq.length > maxGroup ? `${def.limits} Groupe tronqué à ${maxGroup} incidents.` : def.limits
      });
    }
  }
  const byEndpoint = new Map<string, { uid: string; t: number }[]>();
  for (const inc of incidents) {
    const t = inc.detectedAt?.certainty !== 'unavailable' ? Date.parse(inc.detectedAt?.value ?? '') : NaN;
    if (!inc.endpoint || Number.isNaN(t)) continue;
    const k = low(inc.endpoint.value);
    const list = byEndpoint.get(k);
    if (list) list.push({ uid: inc.uid, t });
    else byEndpoint.set(k, [{ uid: inc.uid, t }]);
  }
  for (const [ep, list] of byEndpoint) {
    list.sort((a, b) => a.t - b.t);
    let cluster: typeof list = [];
    const flush = (): void => {
      if (cluster.length >= 2) {
        out.push({
          id: `time:${ep}:${cluster[0]!.t}`,
          kind: 'time-proximity',
          key: ep,
          incidentUids: cluster.map((c) => c.uid),
          justification: `${cluster.length} incidents sur le poste « ${ep} » à moins de ${PROXIMITY_MINUTES} min d’intervalle.`,
          data: `${new Date(cluster[0]!.t).toISOString()} → ${new Date(cluster[cluster.length - 1]!.t).toISOString()}`,
          confidence: 'medium',
          limits: 'La proximité temporelle seule ne démontre pas de lien causal.'
        });
      }
    };
    for (const e of list) {
      const last = cluster[cluster.length - 1];
      if (last && e.t - last.t > PROXIMITY_MINUTES * 60_000) {
        flush();
        cluster = [];
      }
      cluster.push(e);
    }
    flush();
  }
  return out;
}

export interface Recurrence {
  readonly key: string;
  readonly basis: 'detection' | 'hash';
  readonly incidentUids: readonly string[];
  readonly days: readonly string[];
  readonly endpoints: readonly string[];
  readonly users: readonly string[];
}

/** Récurrence : même détection (ou même hash) observée sur au moins deux jours distincts. */
export function recurrences(incidents: readonly Incident[]): Recurrence[] {
  const groups = new Map<string, { basis: Recurrence['basis']; list: Incident[] }>();
  for (const inc of incidents) {
    const keys: [string, Recurrence['basis']][] = [];
    if (inc.detectionName) keys.push([`d:${low(inc.detectionName.value)}`, 'detection']);
    const h = inc.processes.find((p) => p.sha256 || p.sha1);
    if (h) keys.push([`h:${low(h.sha256?.value ?? h.sha1?.value)}`, 'hash']);
    for (const [k, basis] of keys) {
      const g = groups.get(k) ?? { basis, list: [] };
      g.list.push(inc);
      groups.set(k, g);
    }
  }
  const out: Recurrence[] = [];
  for (const [k, g] of groups) {
    const days = [
      ...new Set(
        g.list
          .map((i) =>
            i.detectedAt?.certainty !== 'unavailable' ? i.detectedAt?.value.slice(0, 10) : undefined
          )
          .filter((d): d is string => !!d)
      )
    ].sort();
    if (days.length < 2) continue;
    out.push({
      key: k.slice(2),
      basis: g.basis,
      incidentUids: g.list.map((i) => i.uid),
      days,
      endpoints: [...new Set(g.list.map((i) => i.endpoint?.value).filter((x): x is string => !!x))],
      users: [...new Set(g.list.map((i) => i.user?.value).filter((x): x is string => !!x))]
    });
  }
  return out.sort((a, b) => b.incidentUids.length - a.incidentUids.length);
}

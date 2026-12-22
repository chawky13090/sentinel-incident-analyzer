import type { Incident, ProcessInfo } from '../domain/types';

export interface TreeNode {
  readonly process: ProcessInfo;
  readonly children: readonly TreeNode[];
  /** Nature du lien vers le parent : décrit dans le même enregistrement, ou par PID/PPID. */
  readonly link: 'root' | 'record' | 'pid';
  readonly flagged: boolean;
  readonly killed: boolean;
  readonly quarantined: boolean;
}

export interface ProcessForest {
  readonly roots: readonly TreeNode[];
  readonly ambiguous: readonly string[];
}

/**
 * Construit l'arbre à partir des seules relations présentes dans les données :
 * - parentKey (parent décrit dans le même enregistrement) ;
 * - PPID égal au PID d'un unique autre processus de l'incident.
 * Une correspondance multiple (réutilisation de PID) n'est PAS résolue : elle est signalée.
 * Les cycles éventuels (données incohérentes) sont rompus.
 */
export function buildProcessForest(inc: Incident): ProcessForest {
  const killed = inc.mitigations.some((m) => /kill/i.test(m.action));
  const quarantined = inc.mitigations.some((m) => /quarantin/i.test(m.action));
  const byKey = new Map(inc.processes.map((p) => [p.key, p]));
  const parent = new Map<string, { key: string; link: 'record' | 'pid' }>();
  const ambiguous: string[] = [];
  for (const p of inc.processes) {
    if (p.parentKey && byKey.has(p.parentKey)) parent.set(p.key, { key: p.parentKey, link: 'record' });
    else if (p.ppid) {
      const cands = inc.processes.filter((x) => x !== p && x.pid?.value === p.ppid!.value);
      if (cands.length === 1) parent.set(p.key, { key: cands[0]!.key, link: 'pid' });
      else if (cands.length > 1)
        ambiguous.push(`PPID ${p.ppid.value} correspond à ${cands.length} processus : lien non établi.`);
    }
  }
  for (const k of [...parent.keys()]) {
    const seen = new Set<string>([k]);
    let cur = parent.get(k)?.key;
    while (cur) {
      if (seen.has(cur)) {
        parent.delete(k);
        ambiguous.push('Relation circulaire dans les données : lien ignoré.');
        break;
      }
      seen.add(cur);
      cur = parent.get(cur)?.key;
    }
  }
  const children = new Map<string, ProcessInfo[]>();
  for (const [child, { key }] of parent) {
    const list = children.get(key) ?? [];
    list.push(byKey.get(child)!);
    children.set(key, list);
  }
  const make = (p: ProcessInfo, depth: number): TreeNode => {
    const isTarget = p.role === 'target';
    return {
      process: p,
      link: parent.get(p.key)?.link ?? 'root',
      flagged: isTarget,
      killed: killed && isTarget,
      quarantined: quarantined && isTarget,
      children: depth > 64 ? [] : (children.get(p.key) ?? []).map((c) => make(c, depth + 1))
    };
  };
  return { roots: inc.processes.filter((p) => !parent.has(p.key)).map((p) => make(p, 0)), ambiguous };
}

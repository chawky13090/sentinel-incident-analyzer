import type {
  BehaviorIndicator,
  Fact,
  Incident,
  MitigationAction,
  ProcessInfo,
  Provenance,
  RawRecord,
  Severity,
  SourceFile
} from '../domain/types';
import type { Limits } from '../security/limits';
import { hashType, isIPv4, isIPv6, isPid } from '../validators/values';
import type { ManualMapping } from './field-map';
import { FieldIndex, type FlatField } from './fields';
import { flatten, normKey } from './flatten';
import { normalizeTime } from './time';

export interface BuildOptions {
  readonly limits: Limits;
  readonly mapping: ManualMapping;
  /** Décalage (minutes) appliqué aux horodatages sans fuseau. */
  readonly assumedOffsetMinutes: number;
  readonly dayFirst: boolean;
  /** Rattachements manuels d'un fichier d'indicateurs à un Threat ID. */
  readonly indicatorLinks: Readonly<Record<string, string>>;
}

export interface BuildResult {
  readonly incidents: readonly Incident[];
  readonly unattachedIndicators: readonly { fileId: string; count: number }[];
  readonly warnings: readonly string[];
}

const SEVERITY_WORDS: readonly [RegExp, Severity][] = [
  [/^(critical|critique|crit)$/i, 'critical'],
  [/^(high|haute|élevée|elevee|eleve|élevé)$/i, 'high'],
  [/^(medium|moyenne|moyen|med)$/i, 'medium'],
  [/^(low|faible|basse)$/i, 'low'],
  [/^(info|informational|information|informative)$/i, 'info']
];

export function parseSeverity(v: string | undefined): Severity {
  if (!v) return 'unknown';
  const s = v.trim();
  for (const [re, sev] of SEVERITY_WORDS) if (re.test(s)) return sev;
  return 'unknown';
}

interface Draft {
  uid: string;
  idx: FieldIndex[];
  records: { fileId: string; index: number }[];
  processes: ProcessInfo[];
  indicators: BehaviorIndicator[];
  mitigations: MitigationAction[];
  fields: { path: string; value: string; source: Provenance }[];
}

/** Regroupe les éléments de tableaux "x[i].clé" -> { prefix, items: Map<clé normalisée, champ> }. */
const ARRAY_ITEMS = new WeakMap<readonly FlatField[], Map<string, Map<string, FlatField>[]>>();
function arrayItems(fields: readonly FlatField[]): Map<string, Map<string, FlatField>[]> {
  // Appelé par plusieurs extracteurs sur les mêmes champs d'un enregistrement : calcul unique.
  const cached = ARRAY_ITEMS.get(fields);
  if (cached) return cached;
  const out = new Map<string, Map<string, FlatField>[]>();
  ARRAY_ITEMS.set(fields, out);
  for (const f of fields) {
    const m = /^(.*?)\[(\d+)\]\.([^[\]]+)$/.exec(f.path);
    if (!m) continue;
    const prefix = normKey(m[1]!);
    const i = Number(m[2]);
    if (i > 10_000) continue;
    let list = out.get(prefix);
    if (!list) out.set(prefix, (list = []));
    while (list.length <= i) list.push(new Map());
    list[i]!.set(normKey(m[3]!), f);
  }
  return out;
}

function pickItem(item: Map<string, FlatField>, keys: readonly string[]): FlatField | undefined {
  for (const k of keys) {
    const v = item.get(k);
    if (v && v.value.trim() !== '') return v;
  }
  return undefined;
}

function factOf(f: FlatField | undefined, src: (p: string) => Provenance): Fact | undefined {
  return f ? { value: f.value.trim(), certainty: 'observed', sources: [src(f.path)] } : undefined;
}

function hashFacts(ix: FieldIndex): Pick<ProcessInfo, 'md5' | 'sha1' | 'sha256'> {
  const out: { md5?: Fact; sha1?: Fact; sha256?: Fact } = {};
  for (const field of ['md5', 'sha1', 'sha256'] as const) {
    const f = ix.fact(field);
    if (!f) continue;
    const t = hashType(f.value);
    if (t && !out[t]) out[t] = { ...f, value: f.value.toLowerCase() };
  }
  return out;
}

function signedFact(ix: FieldIndex): Fact<'signed' | 'unsigned'> | undefined {
  const f = ix.fact('signed');
  if (!f) return undefined;
  const v = f.value.toLowerCase();
  if (['true', 'signed', 'valid', 'yes', 'oui', 'signé', 'signe'].includes(v))
    return { ...f, value: 'signed' };
  if (['false', 'unsigned', 'invalid', 'no', 'non', 'non signé', 'not signed'].includes(v))
    return { ...f, value: 'unsigned' };
  return undefined;
}

/** Processus décrits en tableau (ex. "processes[i]") lorsque leurs éléments portent un PID. */
function arrayProcesses(
  fields: readonly FlatField[],
  src: (p: string) => Provenance,
  recKey: string
): ProcessInfo[] {
  const out: ProcessInfo[] = [];
  for (const [prefix, items] of arrayItems(fields)) {
    if (!/process|proc|children|events/.test(prefix)) continue;
    items.forEach((item, i) => {
      const pid = pickItem(item, ['pid', 'processid']);
      if (!pid || !isPid(pid.value)) return;
      const ppid = pickItem(item, ['ppid', 'parentpid', 'parentprocessid']);
      const sha = pickItem(item, ['sha256', 'sha1', 'md5', 'hash']);
      const t = sha ? hashType(sha.value) : null;
      const sig = pickItem(item, ['signed', 'signaturestatus', 'issigned']);
      const sigV = sig?.value.toLowerCase();
      out.push({
        key: `${recKey}:${prefix}:${i}`,
        role: 'child',
        name: factOf(pickItem(item, ['name', 'processname', 'image']), src),
        path: factOf(pickItem(item, ['path', 'imagepath', 'processpath']), src),
        pid: factOf(pid, src),
        ppid: ppid && isPid(ppid.value) ? factOf(ppid, src) : undefined,
        commandLine: factOf(pickItem(item, ['commandline', 'cmdline', 'command']), src),
        user: factOf(pickItem(item, ['user', 'username']), src),
        startedAt: factOf(pickItem(item, ['starttime', 'timestamp', 'time', 'createdat']), src),
        publisher: factOf(pickItem(item, ['publisher', 'signer']), src),
        ...(sig && sigV
          ? {
              signed: {
                value: ['true', 'signed', 'valid', 'yes'].includes(sigV)
                  ? ('signed' as const)
                  : ('unsigned' as const),
                certainty: 'observed' as const,
                sources: [src(sig.path)]
              }
            }
          : {}),
        ...(sha && t
          ? { [t]: { value: sha.value.toLowerCase(), certainty: 'observed', sources: [src(sha.path)] } }
          : {})
      });
    });
  }
  return out;
}

function indicatorsFrom(
  fields: readonly FlatField[],
  src: (p: string) => Provenance,
  ix: FieldIndex,
  topLevel: boolean
): BehaviorIndicator[] {
  const out: BehaviorIndicator[] = [];
  const groups = arrayItems(fields);
  const fromItem = (item: Map<string, FlatField>, all: readonly FlatField[], prefixPath: string): void => {
    const desc = pickItem(item, ['description', 'name', 'indicator']);
    if (!desc) return;
    const cat = pickItem(item, ['category']);
    const tactics: { tactic: string; techniques: string[] }[] = [];
    const tacticNames = all.filter(
      (f) => f.path.startsWith(prefixPath) && /tactics\[\d+\]\.name$/i.test(f.path)
    );
    for (const t of tacticNames) {
      const tp = t.path.slice(0, t.path.length - '.name'.length);
      const techs = all
        .filter((f) => f.path.startsWith(`${tp}.techniques[`) && /\.(name|link)$/i.test(f.path))
        .map((f) => f.value.trim());
      tactics.push({ tactic: t.value.trim(), techniques: techs });
    }
    out.push({
      category: cat?.value.trim(),
      description: desc.value.trim(),
      tactics,
      source: src(desc.path)
    });
  };
  for (const [prefix, items] of groups) {
    if (prefix !== 'indicators') continue;
    items.forEach((item, i) => {
      const anyPath = [...item.values()][0]?.path ?? '';
      const p = anyPath.slice(0, anyPath.indexOf(`[${i}]`) + `[${i}]`.length);
      fromItem(item, fields, p);
    });
  }
  if (out.length === 0 && topLevel) {
    const desc = ix.fields.find((f) => normKey(f.path) === 'description');
    const cat = ix.fields.find((f) => normKey(f.path) === 'category');
    if (desc) {
      const top = new Map<string, FlatField>([['description', desc]]);
      if (cat) top.set('category', cat);
      fromItem(top, fields, '');
    }
  }
  return out;
}

function mitigationsFrom(
  fields: readonly FlatField[],
  src: (p: string) => Provenance,
  opts: BuildOptions
): MitigationAction[] {
  const out: MitigationAction[] = [];
  for (const [prefix, items] of arrayItems(fields)) {
    if (!/mitigation/.test(prefix)) continue;
    for (const item of items) {
      const action = pickItem(item, ['action', 'actiontype', 'name']);
      if (!action) continue;
      const status = pickItem(item, ['status']);
      const at = pickItem(item, [
        'mitigationstartedat',
        'mitigationendedat',
        'lastupdate',
        'timestamp',
        'createdat'
      ]);
      const t = at ? normalizeTime(at.value, opts.assumedOffsetMinutes, opts.dayFirst) : undefined;
      out.push({
        action: action.value.trim(),
        status: status?.value.trim(),
        at: t?.iso ?? undefined,
        atRaw: at?.value,
        certainty: 'observed',
        source: src(action.path)
      });
    }
  }
  return out;
}

function reportMitigation(
  kind: SourceFile['kind'],
  ix: FieldIndex,
  opts: BuildOptions,
  src: Provenance
): MitigationAction[] {
  if (kind !== 'kill-report-csv' && kind !== 'quarantine-report-csv') return [];
  const explicit = ix.fact('action');
  const at = ix.find('actionAt') ?? ix.find('detectedAt');
  const t = at ? normalizeTime(at.value, opts.assumedOffsetMinutes, opts.dayFirst) : undefined;
  return [
    {
      action: explicit?.value ?? (kind === 'kill-report-csv' ? 'kill' : 'quarantine'),
      status: ix.fact('status')?.value,
      at: t?.iso ?? undefined,
      atRaw: at?.value,
      certainty: explicit ? 'observed' : 'deduced',
      source: explicit?.sources[0] ?? src
    }
  ];
}

function mergeFact<T>(a: Fact<T> | undefined, b: Fact<T> | undefined): Fact<T> | undefined {
  if (!a) return b;
  if (!b || a.value === b.value) return a && b ? { ...a, sources: [...a.sources, ...b.sources] } : a;
  return { ...a, note: `Valeur divergente dans une autre source : « ${String(b.value)} ».` };
}

function firstFact(ixs: readonly FieldIndex[], field: Parameters<FieldIndex['fact']>[0]): Fact | undefined {
  let acc: Fact | undefined;
  for (const ix of ixs) acc = mergeFact(acc, ix.fact(field));
  return acc;
}

function finalize(d: Draft, opts: BuildOptions): Incident {
  const ixs = d.idx;
  const detectedRaw = firstFact(ixs, 'detectedAt');
  let detectedAt: Fact | undefined;
  if (detectedRaw) {
    const t = normalizeTime(detectedRaw.value, opts.assumedOffsetMinutes, opts.dayFirst);
    detectedAt = t.iso
      ? {
          value: t.iso,
          certainty: t.assumedZone ? 'deduced' : 'observed',
          sources: detectedRaw.sources,
          ...(t.assumedZone ? { note: 'Fuseau absent de la source : décalage configuré appliqué.' } : {})
        }
      : {
          value: detectedRaw.value,
          certainty: 'unavailable',
          sources: detectedRaw.sources,
          note: 'Horodatage non reconnu.'
        };
  }
  const sevFact = firstFact(ixs, 'severity');
  const severity: Fact<Severity> = sevFact
    ? { ...sevFact, value: parseSeverity(sevFact.value) }
    : {
        value: 'unknown',
        certainty: 'unavailable',
        sources: [],
        note: 'Aucun champ de sévérité dans les sources.'
      };

  const processes: ProcessInfo[] = [];
  ixs.forEach((ix, n) => {
    const name = ix.fact('processName');
    const path = ix.fact('processPath');
    const cmd = ix.fact('commandLine');
    const pid = ix.fact('pid');
    const hashes = hashFacts(ix);
    if (name || path || cmd || pid) {
      const key = `${d.uid}:t${n}`;
      const parentName = ix.fact('parentName');
      const parentPath = ix.fact('parentPath');
      const ppid = ix.fact('ppid') ?? ix.fact('parentPid');
      const parentKey = parentName || parentPath ? `${key}:p` : undefined;
      if (parentKey) {
        processes.push({
          key: parentKey,
          role: 'parent',
          name: parentName,
          path: parentPath,
          pid: ppid && isPid(ppid.value) ? ppid : undefined,
          commandLine: ix.fact('parentCommandLine')
        });
      }
      processes.push({
        key,
        role: 'target',
        name,
        path,
        pid: pid && isPid(pid.value) ? pid : undefined,
        ppid: ppid && isPid(ppid.value) ? ppid : undefined,
        commandLine: cmd,
        user: ix.fact('user'),
        signed: signedFact(ix),
        publisher: ix.fact('publisher'),
        ...hashes,
        ...(parentKey ? { parentKey } : {})
      });
    }
  });
  processes.push(...d.processes);

  const ips: Fact[] = [];
  const network: Fact[] = [];
  const seenIp = new Set<string>();
  for (const ix of ixs) {
    for (const f of ix.fields) {
      const k = normKey(f.path);
      const leaf = k.slice(k.lastIndexOf('.') + 1);
      const v = f.value.trim();
      if (
        (/ipv4|ipv6|ipaddress|^ip$|agentip|externalip|localip|inet/.test(leaf) || /inet/.test(k)) &&
        (isIPv4(v) || isIPv6(v))
      ) {
        if (!seenIp.has(v)) {
          seenIp.add(v);
          ips.push({ value: v, certainty: 'observed', sources: [ix.source(f.path)] });
        }
      }
    }
    for (const field of ['remoteIp', 'url', 'domain'] as const) {
      const fct = ix.fact(field);
      if (fct) network.push({ ...fct, note: field });
    }
  }
  const files: Fact[] = [];
  for (const ix of ixs) {
    const fp = ix.fact('filePath');
    if (fp && !files.some((x) => x.value === fp.value)) files.push(fp);
  }

  const threatId = firstFact(ixs, 'threatId');
  const detectionName = firstFact(ixs, 'detectionName');
  const endpoint = firstFact(ixs, 'endpoint');
  const incomplete: string[] = [];
  if (!threatId) incomplete.push('Threat ID');
  if (!detectionName) incomplete.push('Nom de détection');
  if (!detectedAt || detectedAt.certainty === 'unavailable') incomplete.push('Horodatage');
  if (!endpoint) incomplete.push('Poste');
  return {
    uid: d.uid,
    threatId,
    incidentId: firstFact(ixs, 'incidentId'),
    storylineId: firstFact(ixs, 'storylineId'),
    detectionName,
    severity,
    classification: firstFact(ixs, 'classification'),
    confidence: firstFact(ixs, 'confidence'),
    detectedAt,
    detectedAtRaw: detectedRaw?.value,
    user: firstFact(ixs, 'user'),
    endpoint,
    os: firstFact(ixs, 'os'),
    ips,
    processes,
    files,
    network,
    indicators: d.indicators,
    mitigations: d.mitigations,
    s1Status: firstFact(ixs, 'status') ?? firstFact(ixs, 'mitigationStatus'),
    analystVerdict: firstFact(ixs, 'analystVerdict'),
    fields: d.fields,
    records: d.records,
    incomplete
  };
}

/** Empreinte de déduplication pour les enregistrements sans Threat ID. */
function fingerprint(i: Incident): string {
  const hash = i.processes.find((p) => p.sha1 || p.sha256);
  return [
    i.detectionName?.value ?? '',
    i.endpoint?.value ?? '',
    hash?.sha256?.value ?? hash?.sha1?.value ?? i.files[0]?.value ?? '',
    i.detectedAt?.value ?? ''
  ]
    .join('|')
    .toLowerCase();
}

/**
 * Construit les incidents normalisés. Fonction pure : mêmes entrées -> mêmes sorties.
 * - Les enregistrements partageant un Threat ID sont regroupés (même entité dans plusieurs fichiers).
 * - Les rapports Kill/Quarantine sont rattachés par Threat ID, sinon par hash + poste ; à défaut, ils
 *   forment un incident distinct signalé incomplet.
 * - Les indicateurs sont rattachés par Threat ID (champ présent ou association manuelle).
 * - Aucune relation n'est inventée.
 */
export function buildIncidents(
  files: readonly SourceFile[],
  records: readonly RawRecord[],
  opts: BuildOptions
): BuildResult {
  const fileById = new Map(files.map((f) => [f.id, f]));
  const drafts = new Map<string, Draft>();
  const order: Draft[] = [];
  const warnings: string[] = [];
  const unattached = new Map<string, number>();
  const pendingReports: { ix: FieldIndex; kind: SourceFile['kind']; rec: RawRecord; fields: FlatField[] }[] =
    [];
  const pendingIndicators: { ix: FieldIndex; rec: RawRecord; fields: FlatField[] }[] = [];

  const newDraft = (uid: string): Draft => {
    const d: Draft = {
      uid,
      idx: [],
      records: [],
      processes: [],
      indicators: [],
      mitigations: [],
      fields: []
    };
    order.push(d);
    return d;
  };

  for (const rec of records) {
    const file = fileById.get(rec.fileId);
    if (!file) continue;
    const fields = flatten(rec.data, opts.limits);
    const prov = { fileId: file.id, fileName: file.name, recordIndex: rec.index };
    const ix = new FieldIndex(fields, prov, opts.mapping);
    if (file.kind === 'text') continue;
    if (file.kind === 'indicators-json') {
      pendingIndicators.push({ ix, rec, fields });
      continue;
    }
    if (file.kind === 'kill-report-csv' || file.kind === 'quarantine-report-csv') {
      pendingReports.push({ ix, kind: file.kind, rec, fields });
      continue;
    }
    const tid = ix.find('threatId')?.value.trim();
    const key = tid ? `t:${tid}` : `r:${rec.fileId}:${rec.index}`;
    let d = drafts.get(key);
    if (!d) drafts.set(key, (d = newDraft(`INC-${String(order.length + 1).padStart(5, '0')}`)));
    attach(d, ix, rec, fields, opts);
  }

  for (const p of pendingReports) {
    const tid = p.ix.find('threatId')?.value.trim();
    let d = tid ? drafts.get(`t:${tid}`) : undefined;
    if (!d) {
      const h = p.ix.find('sha1') ?? p.ix.find('sha256');
      const ep = p.ix.find('endpoint')?.value.trim().toLowerCase();
      if (h && ep) {
        const hv = h.value.trim().toLowerCase();
        d = order.find((x) =>
          x.idx.some(
            (i) =>
              i.find('endpoint')?.value.trim().toLowerCase() === ep &&
              [i.find('sha1'), i.find('sha256')].some((f) => f?.value.trim().toLowerCase() === hv)
          )
        );
      }
    }
    const src = p.ix.source('');
    if (d) {
      d.mitigations.push(...reportMitigation(p.kind, p.ix, opts, src));
      d.records.push({ fileId: p.rec.fileId, index: p.rec.index });
      d.fields.push(...p.fields.map((f) => ({ ...f, source: p.ix.source(f.path) })));
    } else {
      const nd = newDraft(`INC-${String(order.length + 1).padStart(5, '0')}`);
      if (tid) drafts.set(`t:${tid}`, nd);
      attach(nd, p.ix, p.rec, p.fields, opts);
      nd.mitigations.push(...reportMitigation(p.kind, p.ix, opts, src));
    }
  }

  for (const p of pendingIndicators) {
    const tid = p.ix.find('threatId')?.value.trim() ?? opts.indicatorLinks[p.rec.fileId];
    const d = tid ? drafts.get(`t:${tid}`) : undefined;
    const inds = indicatorsFrom(p.fields, (path) => p.ix.source(path), p.ix, true);
    if (!d) {
      unattached.set(p.rec.fileId, (unattached.get(p.rec.fileId) ?? 0) + inds.length);
      continue;
    }
    d.indicators.push(...inds);
    d.records.push({ fileId: p.rec.fileId, index: p.rec.index });
  }

  const incidents = order.filter((d) => d.idx.length > 0).map((d) => finalize(d, opts));
  const byFp = new Map<string, string>();
  const result = incidents.map((inc) => {
    if (inc.threatId) return inc;
    const fp = fingerprint(inc);
    const prev = byFp.get(fp);
    if (prev) return { ...inc, duplicateOf: prev };
    byFp.set(fp, inc.uid);
    return inc;
  });
  const dupCount = result.filter((i) => i.duplicateOf).length;
  if (dupCount) warnings.push(`${dupCount} doublon(s) potentiel(s) signalé(s) (non fusionnés).`);
  return {
    incidents: result,
    unattachedIndicators: [...unattached].map(([fileId, count]) => ({ fileId, count })),
    warnings
  };
}

function attach(d: Draft, ix: FieldIndex, rec: RawRecord, fields: FlatField[], opts: BuildOptions): void {
  const src = (p: string): Provenance => ix.source(p);
  d.idx.push(ix);
  d.records.push({ fileId: rec.fileId, index: rec.index });
  for (const f of fields) d.fields.push({ path: f.path, value: f.value, source: src(f.path) });
  d.processes.push(...arrayProcesses(fields, src, `${d.uid}:r${d.idx.length}`));
  d.indicators.push(...indicatorsFrom(fields, src, ix, false));
  d.mitigations.push(...mitigationsFrom(fields, src, opts));
}

import type { Fact, Incident, Ioc, IocType, Provenance, RawRecord, SourceFile } from '../domain/types';
import { hashType, isDomain, isIPv4, isIPv6 } from '../validators/values';

interface Acc {
  type: IocType;
  value: string;
  incidents: Set<string>;
  occurrences: number;
  certainty: Ioc['certainty'];
  sources: Provenance[];
}

const MAX_TEXT = 16_384;

/** Extrait des URL d'un texte (forme simple, sans retour arrière coûteux). */
export function extractUrls(text: string): string[] {
  return [...text.slice(0, MAX_TEXT).matchAll(/\bh(?:xx|tt)ps?:\/\/[^\s"'<>`]{1,2048}/gi)].map((m) =>
    m[0].replace(/[),.;\]]+$/, '')
  );
}

export function extractIps(text: string): string[] {
  const out: string[] = [];
  for (const m of text.slice(0, MAX_TEXT).matchAll(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g))
    if (isIPv4(m[0])) out.push(m[0]);
  for (const m of text
    .slice(0, MAX_TEXT)
    .matchAll(/(?:^|[\s"'(=,[])([0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})(?=$|[\s"'),\]/])/gi)) {
    if (isIPv6(m[1]!)) out.push(m[1]!.toLowerCase());
  }
  return out;
}

export function hostOfUrl(u: string): string | null {
  const m = /^h(?:xx|tt)ps?:\/\/(?:[^@/\s]*@)?(\[[^\]]+\]|[^:/?#\s]+)/i.exec(u);
  return m ? m[1]!.toLowerCase().replace(/^\[|\]$/g, '') : null;
}

/** Rend une URL non cliquable (convention « defang »). */
export const defang = (u: string): string => u.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');

/**
 * Centralise les IOC : observés (champs structurés) ou extraits par analyse textuelle (déduits).
 * Les textes libres (fichiers TXT) produisent des IOC non rattachés à un incident.
 */
export function collectIocs(
  incidents: readonly Incident[],
  textRecords: readonly RawRecord[] = [],
  files: readonly SourceFile[] = []
): Ioc[] {
  const map = new Map<string, Acc>();
  const add = (
    type: IocType,
    valueIn: string,
    uid: string | null,
    certainty: Ioc['certainty'],
    src?: Provenance
  ): void => {
    const value =
      type === 'path' || type === 'filename' || type === 'process' || type === 'url'
        ? valueIn.trim()
        : valueIn.trim().toLowerCase();
    if (!value || value.length > 4096) return;
    const k = `${type}|${type === 'path' || type === 'filename' || type === 'process' ? value.toLowerCase() : value}`;
    let a = map.get(k);
    if (!a) map.set(k, (a = { type, value, incidents: new Set(), occurrences: 0, certainty, sources: [] }));
    if (uid) a.incidents.add(uid);
    a.occurrences++;
    if (certainty === 'observed') a.certainty = 'observed';
    if (src && a.sources.length < 50) a.sources.push(src);
  };
  const scanText = (text: string, uid: string | null, src?: Provenance): void => {
    for (const u of extractUrls(text)) {
      add('url', u, uid, 'deduced', src);
      const h = hostOfUrl(u);
      if (h && isDomain(h)) add('domain', h, uid, 'deduced', src);
    }
    for (const ip of extractIps(text)) add(isIPv4(ip) ? 'ipv4' : 'ipv6', ip, uid, 'deduced', src);
    for (const m of text.slice(0, MAX_TEXT).matchAll(/\b[0-9a-f]{32,64}\b/gi)) {
      const t = hashType(m[0]);
      if (t) add(t, m[0], uid, 'deduced', src);
    }
  };
  const fact = (type: IocType, f: Fact | undefined, uid: string): void => {
    if (f) add(type, f.value, uid, 'observed', f.sources[0]);
  };
  for (const inc of incidents) {
    for (const ip of inc.ips)
      add(isIPv4(ip.value) ? 'ipv4' : 'ipv6', ip.value, inc.uid, 'observed', ip.sources[0]);
    for (const n of inc.network) {
      if (isIPv4(n.value)) add('ipv4', n.value, inc.uid, 'observed', n.sources[0]);
      else if (isIPv6(n.value)) add('ipv6', n.value, inc.uid, 'observed', n.sources[0]);
      else if (/^h(xx|tt)ps?:\/\//i.test(n.value)) add('url', n.value, inc.uid, 'observed', n.sources[0]);
      else if (isDomain(n.value)) add('domain', n.value, inc.uid, 'observed', n.sources[0]);
    }
    for (const p of inc.processes) {
      fact('md5', p.md5, inc.uid);
      fact('sha1', p.sha1, inc.uid);
      fact('sha256', p.sha256, inc.uid);
      fact('path', p.path, inc.uid);
      if (p.name) add('process', p.name.value, inc.uid, 'observed', p.name.sources[0]);
      if (p.commandLine) scanText(p.commandLine.value, inc.uid, p.commandLine.sources[0]);
    }
    for (const f of inc.files) {
      add('path', f.value, inc.uid, 'observed', f.sources[0]);
      const base = f.value.slice(Math.max(f.value.lastIndexOf('\\'), f.value.lastIndexOf('/')) + 1);
      if (base) add('filename', base, inc.uid, 'deduced', f.sources[0]);
    }
  }
  const fileName = new Map(files.map((f) => [f.id, f.name]));
  for (const r of textRecords) {
    const line = r.data['line'];
    if (typeof line === 'string')
      scanText(line, null, {
        fileId: r.fileId,
        fileName: fileName.get(r.fileId) ?? r.fileId,
        recordIndex: r.index,
        fieldPath: 'line'
      });
  }
  return [...map.values()]
    .map((a) => ({
      type: a.type,
      value: a.value,
      incidentUids: [...a.incidents].sort(),
      occurrences: a.occurrences,
      certainty: a.certainty,
      sources: a.sources
    }))
    .sort(
      (x, y) =>
        y.incidentUids.length - x.incidentUids.length ||
        x.type.localeCompare(y.type) ||
        x.value.localeCompare(y.value)
    );
}

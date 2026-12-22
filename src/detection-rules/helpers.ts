import type { Incident, ProcessInfo, Provenance } from '../domain/types';
import { lc, procName } from './rule';

export type Ev = { text: string; source?: Provenance };

export const snippet = (s: string): string => (s.length > 160 ? `${s.slice(0, 160)}…` : s);

export function eachProcess(
  inc: Incident,
  test: (p: ProcessInfo, cmd: string, name: string) => string | null
): Ev[] {
  const out: Ev[] = [];
  for (const p of inc.processes) {
    const cmd = lc(p.commandLine?.value);
    const name = procName(p);
    const why = test(p, cmd, name);
    if (why) out.push({ text: why, source: (p.commandLine ?? p.name ?? p.path)?.sources[0] });
  }
  return out;
}

export const label = (p: ProcessInfo): string =>
  p.name?.value ?? p.path?.value ?? `PID ${p.pid?.value ?? '?'}`;

export const SHELLS = [
  'cmd.exe',
  'powershell.exe',
  'pwsh.exe',
  'pwsh',
  'bash',
  'sh',
  'zsh',
  'wscript.exe',
  'cscript.exe',
  'mshta.exe'
];
export const OFFICE = [
  'winword.exe',
  'excel.exe',
  'powerpnt.exe',
  'outlook.exe',
  'onenote.exe',
  'msaccess.exe'
];
export function parentOf(inc: Incident, p: ProcessInfo): ProcessInfo | undefined {
  if (p.parentKey) return inc.processes.find((x) => x.key === p.parentKey);
  if (!p.ppid) return undefined;
  const candidates = inc.processes.filter((x) => x !== p && x.pid?.value === p.ppid?.value);
  return candidates.length === 1 ? candidates[0] : undefined;
}

import { analyze } from '../../src/application/analyze';
import { demoFiles } from '../../src/application/demo-data';
import type { RawRecord, SourceFile, Triage } from '../../src/domain/types';
import { importFile, type InputFile } from '../../src/parsers/importer';
import { DEFAULT_LIMITS } from '../../src/security/limits';

export const NOW = (): string => '2026-12-01T10:00:00.000Z';
export const OPTS = {
  limits: DEFAULT_LIMITS,
  mapping: {},
  assumedOffsetMinutes: 0,
  dayFirst: true,
  indicatorLinks: {}
};

export async function load(inputs: InputFile[]): Promise<{ files: SourceFile[]; records: RawRecord[] }> {
  const files: SourceFile[] = [];
  const records: RawRecord[] = [];
  for (const [i, f] of inputs.entries()) {
    const r = await importFile(f, `F${i + 1}`, DEFAULT_LIMITS, NOW);
    files.push(r.file);
    records.push(...r.records);
  }
  return { files, records };
}

export async function demo(triage = new Map<string, Triage>()) {
  const { files, records } = await load(demoFiles());
  return { files, records, analysis: analyze(files, records, triage, new Set(), OPTS) };
}

export const file = (name: string, text: string): InputFile => ({
  name,
  bytes: new TextEncoder().encode(text)
});

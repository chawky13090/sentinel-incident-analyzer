/** Modèle documentaire neutre, rendu ensuite dans chaque format (PDF, DOCX, XLSX, HTML, MD, TXT). */
export type Block =
  | { readonly t: 'h'; readonly level: 1 | 2 | 3; readonly text: string }
  | { readonly t: 'p'; readonly text: string; readonly tone?: 'muted' | 'warn' }
  | { readonly t: 'kv'; readonly rows: readonly (readonly [string, string])[] }
  | {
      readonly t: 'table';
      readonly head: readonly string[];
      readonly rows: readonly (readonly string[])[];
      readonly title?: string;
    }
  | { readonly t: 'list'; readonly items: readonly string[] }
  | { readonly t: 'code'; readonly text: string }
  | { readonly t: 'chart'; readonly title: string; readonly data: readonly (readonly [string, number])[] }
  | { readonly t: 'pagebreak' };

export interface ReportMeta {
  readonly title: string;
  readonly author: string;
  readonly date: string;
  readonly reference: string;
  readonly classification: string;
  readonly appVersion: string;
  readonly generatedAt: string;
  readonly period: string;
}

export interface ReportDoc {
  readonly meta: ReportMeta;
  readonly blocks: readonly Block[];
}

export const footerText = (m: ReportMeta): string =>
  `${m.classification} — Réf. ${m.reference || 'n/a'} — Sentinel Incident Analyzer ${m.appVersion} — généré le ${m.generatedAt}`;

import { sha256Sync } from '../../infrastructure/sha256';
import { footerText, type ReportDoc } from '../model';
import { xmlEscape } from './xml';

/** Neutralise les injections de formules (OWASP CSV Injection) : préfixe « ' » si nécessaire. */
export function csvSafe(v: string): string {
  return /^[=+\-@\t\r|%]/.test(v) ? `'${v}` : v;
}

export function toCsv(
  head: readonly string[],
  rows: readonly (readonly (string | number)[])[],
  sep = ';'
): string {
  const cell = (v: string | number): string => {
    const s = typeof v === 'number' ? String(v) : csvSafe(v);
    return /["\n\r]/.test(s) || s.includes(sep) || s.includes("'") ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return `\uFEFF${[head, ...rows].map((r) => r.map(cell).join(sep)).join('\r\n')}\r\n`;
}

const mdEsc = (s: string): string => s.replace(/([\\`*_{}[\]<>|#])/g, '\\$1').replace(/\n/g, ' ');

export function renderMarkdown(doc: ReportDoc): string {
  const m = doc.meta;
  const out: string[] = [`# ${mdEsc(m.title)}`, '', `| Élément | Valeur |`, `|---|---|`];
  for (const [k, v] of metaRows(doc)) out.push(`| ${k} | ${mdEsc(v)} |`);
  out.push('');
  for (const b of doc.blocks) {
    switch (b.t) {
      case 'h':
        out.push(`${'#'.repeat(b.level + 1)} ${mdEsc(b.text)}`, '');
        break;
      case 'p':
        out.push(b.tone === 'warn' ? `> **Attention :** ${mdEsc(b.text)}` : mdEsc(b.text), '');
        break;
      case 'kv':
        out.push(
          '| Élément | Valeur |',
          '|---|---|',
          ...b.rows.map(([k, v]) => `| ${mdEsc(k)} | ${mdEsc(v)} |`),
          ''
        );
        break;
      case 'table':
        if (b.title) out.push(`*${mdEsc(b.title)}*`, '');
        out.push(
          `| ${b.head.map(mdEsc).join(' | ')} |`,
          `|${b.head.map(() => '---').join('|')}|`,
          ...b.rows.map((r) => `| ${b.head.map((_, i) => mdEsc(r[i] ?? '')).join(' | ')} |`),
          ''
        );
        break;
      case 'list':
        out.push(...b.items.map((i) => `- ${mdEsc(i)}`), '');
        break;
      case 'code': {
        const fence = '`'.repeat(Math.max(3, ...[...b.text.matchAll(/`+/g)].map((x) => x[0].length + 1)));
        out.push(fence, b.text, fence, '');
        break;
      }
      case 'chart':
        out.push(
          `*${mdEsc(b.title)}*`,
          '',
          '| Catégorie | Valeur |',
          '|---|---|',
          ...b.data.map(([k, v]) => `| ${mdEsc(k)} | ${v} |`),
          ''
        );
        break;
      case 'pagebreak':
        out.push('---', '');
    }
  }
  out.push('---', `_${mdEsc(footerText(m))}_`, '');
  return out.join('\n');
}

function metaRows(doc: ReportDoc): [string, string][] {
  const m = doc.meta;
  return [
    ['Classification', m.classification],
    ['Référence', m.reference],
    ['Auteur', m.author],
    ['Date', m.date],
    ['Période', m.period],
    ['Généré le', m.generatedAt],
    ['Application', `Sentinel Incident Analyzer ${m.appVersion}`]
  ];
}

export function renderText(doc: ReportDoc): string {
  const out: string[] = [doc.meta.title.toUpperCase(), '='.repeat(Math.min(80, doc.meta.title.length)), ''];
  for (const [k, v] of metaRows(doc)) out.push(`${k} : ${v}`);
  out.push('');
  for (const b of doc.blocks) {
    switch (b.t) {
      case 'h':
        out.push('', b.text, (b.level === 1 ? '=' : '-').repeat(Math.min(80, b.text.length)));
        break;
      case 'p':
        out.push(b.tone === 'warn' ? `[!] ${b.text}` : b.text, '');
        break;
      case 'kv':
        out.push(...b.rows.map(([k, v]) => `  ${k} : ${v}`), '');
        break;
      case 'table':
        if (b.title) out.push(b.title);
        out.push(`  ${b.head.join(' | ')}`, ...b.rows.map((r) => `  ${r.join(' | ')}`), '');
        break;
      case 'list':
        out.push(...b.items.map((i) => `  - ${i}`), '');
        break;
      case 'code':
        out.push(...b.text.split('\n').map((l) => `    ${l}`), '');
        break;
      case 'chart':
        out.push(b.title, ...b.data.map(([k, v]) => `  ${k} : ${v}`), '');
        break;
      case 'pagebreak':
        out.push('');
    }
  }
  out.push('', footerText(doc.meta));
  return out.join('\n');
}

const h = xmlEscape;

function svgBars(data: readonly (readonly [string, number])[]): string {
  const max = Math.max(1, ...data.map((d) => d[1]));
  const rowH = 20;
  const rows = data
    .map(([k, v], i) => {
      const w = Math.round((v / max) * 380);
      const y = i * rowH;
      return `<text x="0" y="${y + 14}" font-size="11" fill="#1a202c">${h(k.length > 40 ? `${k.slice(0, 40)}…` : k)}</text><rect x="260" y="${y + 4}" width="${Math.max(w, v ? 1 : 0)}" height="12" fill="#2e5a88"/><text x="${266 + w}" y="${y + 14}" font-size="11" fill="#1a202c">${v}</text>`;
    })
    .join('');
  return `<svg xmlns="http://www.w3.org/2000/svg" role="img" width="700" height="${data.length * rowH + 4}" viewBox="0 0 700 ${data.length * rowH + 4}">${rows}</svg>`;
}

const CSS = `body{font-family:Calibri,Segoe UI,Arial,sans-serif;color:#1a202c;max-width:960px;margin:24px auto;padding:0 16px;line-height:1.45}h1{color:#1f3a5f}h2{color:#1f3a5f;border-bottom:1px solid #b8c2d0;padding-bottom:4px}h3{color:#2e5a88}table{border-collapse:collapse;width:100%;margin:8px 0 16px;font-size:12px}th,td{border:1px solid #8a96a8;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-word}th{background:#dce3ec}pre{background:#f1f3f6;padding:8px;white-space:pre-wrap;word-break:break-all;font-size:11px}.warn{background:#fff4e0;color:#7a4a00;padding:6px}.muted{color:#5a6474;font-size:12px}footer{margin-top:32px;color:#5a6474;font-size:11px;border-top:1px solid #b8c2d0;padding-top:6px}@media print{.pb{page-break-after:always}body{margin:0}}`;

function hashB64(s: string): string {
  const hex = sha256Sync(new TextEncoder().encode(s));
  let bin = '';
  for (let i = 0; i < hex.length; i += 2) bin += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16));
  return btoa(bin);
}

/** HTML autonome, imprimable et passif : aucun script, CSP bloquant toute ressource externe. */
export function renderHtml(doc: ReportDoc): string {
  const parts: string[] = [];
  const table = (head: readonly string[], rows: readonly (readonly string[])[]): string =>
    `<table><thead><tr>${head.map((c) => `<th>${h(c)}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => `<tr>${head.map((_, i) => `<td>${h(r[i] ?? '')}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
  parts.push(`<h1>${h(doc.meta.title)}</h1>`, table(['Élément', 'Valeur'], metaRows(doc)));
  for (const b of doc.blocks) {
    switch (b.t) {
      case 'h':
        parts.push(`<h${b.level + 1}>${h(b.text)}</h${b.level + 1}>`);
        break;
      case 'p':
        parts.push(`<p${b.tone ? ` class="${b.tone}"` : ''}>${h(b.text)}</p>`);
        break;
      case 'kv':
        parts.push(table(['Élément', 'Valeur'], b.rows));
        break;
      case 'table':
        parts.push((b.title ? `<p class="muted">${h(b.title)}</p>` : '') + table(b.head, b.rows));
        break;
      case 'list':
        parts.push(`<ul>${b.items.map((i) => `<li>${h(i)}</li>`).join('')}</ul>`);
        break;
      case 'code':
        parts.push(`<pre>${h(b.text)}</pre>`);
        break;
      case 'chart':
        parts.push(`<p class="muted">${h(b.title)}</p>${svgBars(b.data)}`);
        break;
      case 'pagebreak':
        parts.push('<div class="pb"></div>');
    }
  }
  const csp = `default-src 'none'; style-src 'sha256-${hashB64(CSS)}'; img-src 'none'; script-src 'none'; base-uri 'none'; form-action 'none'`;
  return `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><meta name="referrer" content="no-referrer"><title>${h(doc.meta.title)}</title><style>${CSS}</style></head><body>${parts.join('\n')}<footer>${h(footerText(doc.meta))}</footer></body></html>`;
}

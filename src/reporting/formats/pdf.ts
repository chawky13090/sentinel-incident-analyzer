import { footerText, type Block, type ReportDoc } from '../model';

/**
 * Générateur PDF 1.4 autonome : polices standard (Helvetica, Helvetica-Bold, Courier) en
 * WinAnsiEncoding, mise en page A4 avec césure par mots, tableaux paginés (en-tête répété),
 * graphiques en barres vectoriels, en-tête/pied de page et numérotation « Page n / N ».
 * Limite documentée : les caractères hors Windows-1252 sont remplacés par « ? ».
 * Aucun JavaScript, aucune action, aucun lien, aucune ressource externe.
 */
const W = 595.28;
const H = 841.89;
const M = 50;
const CONTENT_W = W - 2 * M;
const TOP = H - M - 18;
const BOTTOM = M + 24;

// Largeurs Helvetica (AFM Adobe, 1/1000 em) pour les caractères 32..126.
const HELV = [
  278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556,
  556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278,
  500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469,
  556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500,
  278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584
];

type Font = 'F1' | 'F2' | 'F3';

const CP1252_EXTRA: Record<number, number> = {
  0x20ac: 0x80,
  0x201a: 0x82,
  0x0192: 0x83,
  0x201e: 0x84,
  0x2026: 0x85,
  0x2020: 0x86,
  0x2021: 0x87,
  0x02c6: 0x88,
  0x2030: 0x89,
  0x0160: 0x8a,
  0x2039: 0x8b,
  0x0152: 0x8c,
  0x017d: 0x8e,
  0x2018: 0x91,
  0x2019: 0x92,
  0x201c: 0x93,
  0x201d: 0x94,
  0x2022: 0x95,
  0x2013: 0x96,
  0x2014: 0x97,
  0x02dc: 0x98,
  0x2122: 0x99,
  0x0161: 0x9a,
  0x203a: 0x9b,
  0x0153: 0x9c,
  0x017e: 0x9e,
  0x0178: 0x9f
};

/** Convertit une chaîne en octets Windows-1252 (caractères non représentables -> « ? »). */
export function toWinAnsi(s: string): number[] {
  const out: number[] = [];
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (c === 0x2192) out.push(0x2d, 0x3e);
    else if (c === 0x2514) out.push(0x2b);
    else if (c === 0x2500) out.push(0x2d);
    else if (c === 0x2588) out.push(0x7c);
    else if (c === 0x202f || c === 0x00a0) out.push(0x20);
    else if (c >= 0x20 && c < 0x7f) out.push(c);
    else if (c >= 0xa0 && c <= 0xff) out.push(c);
    else if (CP1252_EXTRA[c] !== undefined) out.push(CP1252_EXTRA[c]!);
    else if (c === 9) out.push(0x20, 0x20);
    else out.push(0x3f);
  }
  return out;
}

function charWidth(b: number, font: Font): number {
  if (font === 'F3') return 600;
  const base = b >= 32 && b <= 126 ? HELV[b - 32]! : b >= 0xc0 ? 600 : 556;
  return font === 'F2' ? base * 1.08 : base;
}

export function textWidth(s: string, font: Font, size: number): number {
  return toWinAnsi(s).reduce((n, b) => n + charWidth(b, font), 0) * (size / 1000);
}

function pdfString(s: string): string {
  let out = '(';
  for (const b of toWinAnsi(s)) {
    if (b === 0x28 || b === 0x29 || b === 0x5c) out += `\\${String.fromCharCode(b)}`;
    else if (b < 0x20 || b > 0x7e) out += `\\${b.toString(8).padStart(3, '0')}`;
    else out += String.fromCharCode(b);
  }
  return `${out})`;
}

/** Découpe un texte en lignes tenant dans `maxW` (césure forcée des mots trop longs). */
export function wrap(text: string, font: Font, size: number, maxW: number): string[] {
  const lines: string[] = [];
  for (const para of text.split('\n')) {
    let cur = '';
    for (const word of para.split(/(\s+)/)) {
      if (word === '') continue;
      const cand = cur + word;
      if (textWidth(cand, font, size) <= maxW) {
        cur = cand;
        continue;
      }
      if (cur.trim() !== '') lines.push(cur.trimEnd());
      cur = word.trimStart();
      while (textWidth(cur, font, size) > maxW) {
        let n = cur.length;
        while (n > 1 && textWidth(cur.slice(0, n), font, size) > maxW) n = Math.floor(n * 0.9);
        lines.push(cur.slice(0, n));
        cur = cur.slice(n);
      }
    }
    lines.push(cur.trimEnd());
  }
  return lines;
}

const rgb = (hex: string): string => {
  const n = parseInt(hex.slice(1), 16);
  return `${((n >> 16) & 255) / 255} ${((n >> 8) & 255) / 255} ${(n & 255) / 255}`;
};

class Layout {
  pages: string[][] = [[]];
  y = TOP;

  private get ops(): string[] {
    return this.pages[this.pages.length - 1]!;
  }

  newPage(): void {
    this.pages.push([]);
    this.y = TOP;
  }

  ensure(h: number): void {
    if (this.y - h < BOTTOM) this.newPage();
  }

  text(s: string, x: number, y: number, font: Font, size: number, color = '#1A202C'): void {
    this.ops.push(
      `BT /${font} ${size} Tf ${rgb(color)} rg ${x.toFixed(2)} ${y.toFixed(2)} Td ${pdfString(s)} Tj ET`
    );
  }

  rect(x: number, y: number, w: number, h: number, fill?: string, stroke?: string): void {
    const parts: string[] = [];
    if (fill) parts.push(`${rgb(fill)} rg`);
    if (stroke) parts.push(`${rgb(stroke)} RG 0.5 w`);
    parts.push(
      `${x.toFixed(2)} ${y.toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re ${fill && stroke ? 'B' : fill ? 'f' : 'S'}`
    );
    this.ops.push(parts.join(' '));
  }

  paragraph(s: string, font: Font, size: number, color?: string, indent = 0, bg?: string): void {
    const lh = size * 1.35;
    const lines = wrap(s, font, size, CONTENT_W - indent - (bg ? 8 : 0));
    for (const l of lines) {
      this.ensure(lh);
      if (bg) this.rect(M + indent, this.y - lh + size * 0.25, CONTENT_W - indent, lh, bg);
      this.text(l, M + indent + (bg ? 4 : 0), this.y - size, font, size, color);
      this.y -= lh;
    }
    this.y -= size * 0.4;
  }

  table(head: readonly string[], rows: readonly (readonly string[])[]): void {
    const size = 8;
    const lh = size * 1.3;
    const natural = head.map(
      (h, i) =>
        Math.max(
          textWidth(h, 'F2', size),
          ...rows.slice(0, 300).map((r) => Math.min(260, textWidth(r[i] ?? '', 'F1', size)))
        ) + 8
    );
    // Largeur minimale : le mot le plus long de la colonne (borné), pour éviter les césures de mots courts.
    const longestWord = head.map((h, i) =>
      Math.min(
        90,
        Math.max(
          ...[h, ...rows.slice(0, 300).map((r) => r[i] ?? '')]
            .flatMap((c) => c.split(/\s+/))
            .map((t) => textWidth(t, 'F2', size))
        ) + 8
      )
    );
    const minSum = longestWord.reduce((a, b) => a + b, 0);
    let widths: number[];
    if (minSum >= CONTENT_W) widths = longestWord.map((w) => (w / minSum) * CONTENT_W);
    else {
      const extra = natural.map((w, i) => Math.max(0, w - longestWord[i]!));
      const extraSum = extra.reduce((a, b) => a + b, 0) || 1;
      const room = CONTENT_W - minSum;
      widths = longestWord.map((w, i) => w + Math.min(extra[i]!, (extra[i]! / extraSum) * room));
      const left = CONTENT_W - widths.reduce((a, b) => a + b, 0);
      widths = widths.map((w) => w + left / widths.length);
    }
    const drawRow = (cells: readonly string[], header: boolean): void => {
      const wrapped = head.map((_, i) =>
        wrap(cells[i] ?? '', header ? 'F2' : 'F1', size, widths[i]! - 6).slice(0, 60)
      );
      const h = Math.max(1, ...wrapped.map((w) => w.length)) * lh + 4;
      if (this.y - h < BOTTOM) {
        this.newPage();
        if (!header) drawRow(head, true);
      }
      let x = M;
      wrapped.forEach((lines, i) => {
        this.rect(x, this.y - h, widths[i]!, h, header ? '#DCE3EC' : undefined, '#8A96A8');
        lines.forEach((l, j) => this.text(l, x + 3, this.y - 3 - size - j * lh, header ? 'F2' : 'F1', size));
        x += widths[i]!;
      });
      this.y -= h;
    };
    drawRow(head, true);
    rows.forEach((r) => drawRow(r, false));
    this.y -= 10;
  }

  chart(title: string, data: readonly (readonly [string, number])[]): void {
    const size = 8;
    const barH = 11;
    const labelW = 150;
    const max = Math.max(1, ...data.map((d) => d[1]));
    this.ensure(20 + Math.min(data.length, 3) * (barH + 3));
    this.paragraph(title, 'F2', 9, '#2E5A88');
    for (const [k, v] of data) {
      this.ensure(barH + 3);
      const label = wrap(k, 'F1', size, labelW - 4)[0] ?? '';
      this.text(label, M, this.y - size, 'F1', size);
      const bw = ((CONTENT_W - labelW - 40) * v) / max;
      this.rect(M + labelW, this.y - barH + 2, Math.max(bw, v > 0 ? 1 : 0), barH - 3, '#2E5A88');
      this.text(String(v), M + labelW + bw + 4, this.y - size, 'F1', size);
      this.y -= barH + 3;
    }
    this.y -= 8;
  }
}

function renderBlock(l: Layout, b: Block): void {
  switch (b.t) {
    case 'h': {
      const size = b.level === 1 ? 15 : b.level === 2 ? 12 : 10.5;
      l.ensure(size * 3);
      l.y -= b.level === 1 ? 8 : 4;
      l.paragraph(b.text, 'F2', size, b.level === 3 ? '#1A202C' : '#1F3A5F');
      return;
    }
    case 'p':
      l.paragraph(
        b.text,
        'F1',
        b.tone === 'muted' ? 8 : 9.5,
        b.tone === 'muted' ? '#5A6474' : b.tone === 'warn' ? '#7A4A00' : undefined,
        0,
        b.tone === 'warn' ? '#FFF4E0' : undefined
      );
      return;
    case 'kv':
      l.table(['Élément', 'Valeur'], b.rows);
      return;
    case 'table':
      if (b.title) l.paragraph(b.title, 'F2', 9, '#4A5568');
      l.table(b.head, b.rows);
      return;
    case 'list':
      for (const i of b.items) l.paragraph(`•  ${i}`, 'F1', 9.5, undefined, 10);
      return;
    case 'code':
      l.paragraph(b.text, 'F3', 7.5, '#1A202C', 0, '#F1F3F6');
      return;
    case 'chart':
      l.chart(b.title, b.data);
      return;
    case 'pagebreak':
      l.newPage();
  }
}

export function renderPdf(doc: ReportDoc): Uint8Array {
  const m = doc.meta;
  const l = new Layout();
  l.y -= 40;
  l.paragraph(m.title, 'F2', 20, '#1F3A5F');
  l.table(
    ['Élément', 'Valeur'],
    [
      ['Classification', m.classification],
      ['Référence', m.reference],
      ['Auteur', m.author],
      ['Date', m.date],
      ['Période', m.period],
      ['Généré le', m.generatedAt],
      ['Application', `Sentinel Incident Analyzer ${m.appVersion}`]
    ]
  );
  for (const b of doc.blocks) renderBlock(l, b);
  const total = l.pages.length;
  const footer = footerText(m);
  const pageStreams = l.pages.map((ops, i) => {
    const deco: string[] = [];
    const hdr = `${m.classification} — ${m.title}`;
    deco.push(
      `BT /F1 7.5 Tf ${rgb('#5A6474')} rg ${M} ${H - M + 4} Td ${pdfString(wrap(hdr, 'F1', 7.5, CONTENT_W)[0] ?? '')} Tj ET`
    );
    deco.push(`${rgb('#B8C2D0')} RG 0.5 w ${M} ${H - M} m ${W - M} ${H - M} l S`);
    deco.push(`${rgb('#B8C2D0')} RG 0.5 w ${M} ${M + 14} m ${W - M} ${M + 14} l S`);
    const pg = `Page ${i + 1} / ${total}`;
    const ft = wrap(footer, 'F1', 7, CONTENT_W - 60)[0] ?? '';
    deco.push(`BT /F1 7 Tf ${rgb('#5A6474')} rg ${M} ${M + 4} Td ${pdfString(ft)} Tj ET`);
    deco.push(
      `BT /F1 7 Tf ${rgb('#5A6474')} rg ${(W - M - textWidth(pg, 'F1', 7)).toFixed(2)} ${M + 4} Td ${pdfString(pg)} Tj ET`
    );
    return [...deco, ...ops].join('\n');
  });

  const objs: string[] = [];
  const add = (s: string): number => {
    objs.push(s);
    return objs.length;
  };
  const catalogId = add('');
  const pagesId = add('');
  const f1 = add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
  const f2 = add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
  const f3 = add('<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>');
  const pageIds: number[] = [];
  for (const s of pageStreams) {
    const contentId = add(`<< /Length ${s.length} >>\nstream\n${s}\nendstream`);
    pageIds.push(
      add(
        `<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 ${W} ${H}] /Resources << /Font << /F1 ${f1} 0 R /F2 ${f2} 0 R /F3 ${f3} 0 R >> >> /Contents ${contentId} 0 R >>`
      )
    );
  }
  objs[catalogId - 1] = `<< /Type /Catalog /Pages ${pagesId} 0 R >>`;
  objs[pagesId - 1] =
    `<< /Type /Pages /Kids [${pageIds.map((p) => `${p} 0 R`).join(' ')}] /Count ${pageIds.length} >>`;
  const info = add(
    `<< /Title ${pdfString(m.title)} /Author ${pdfString(m.author)} /Producer ${pdfString(`Sentinel Incident Analyzer ${m.appVersion}`)} >>`
  );

  // Les flux ne contiennent que de l'ASCII (octets > 127 encodés en octal) : longueur = nombre de caractères.
  let out = '%PDF-1.4\n%âãÏÓ\n';
  const offsets: number[] = [];
  objs.forEach((o, i) => {
    offsets.push(out.length);
    out += `${i + 1} 0 obj\n${o}\nendobj\n`;
  });
  const xref = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n${offsets.map((o) => `${String(o).padStart(10, '0')} 00000 n \n`).join('')}`;
  out += `trailer\n<< /Size ${objs.length + 1} /Root ${catalogId} 0 R /Info ${info} 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return latin1Bytes(out);
}

/** Les chaînes PDF construites ici ne contiennent que des caractères < 256 (latin-1). */
function latin1Bytes(s: string): Uint8Array {
  const u = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i) & 0xff;
  return u;
}

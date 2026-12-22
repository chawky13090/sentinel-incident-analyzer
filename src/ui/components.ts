import type { Certainty, Fact, Provenance, Severity } from '../domain/types';
import { t } from '../i18n/fr';
import { copyText } from '../infrastructure/download';
import { button, clear, el } from './dom';

export function badge(text: string, cls: string): HTMLSpanElement {
  return el('span', { class: `badge ${cls}` }, text);
}

export const sevBadge = (s: Severity): HTMLSpanElement => badge(t.severity[s], `sev-${s}`);
export const certBadge = (c: Certainty): HTMLSpanElement => badge(t.certainty[c], `cert-${c}`);

export const provText = (p: Provenance): string =>
  `${p.fileName} · enregistrement #${p.recordIndex + 1}${p.fieldPath ? ` · ${p.fieldPath}` : ''}`;

/** Valeur inerte + nature + provenance (infobulle). */
export function factView(f: Fact | undefined, mono = false): HTMLElement {
  if (!f) return el('span', { class: 'na' }, 'Information indisponible');
  const v = el(mono ? 'code' : 'span', { class: 'val' }, f.value);
  const wrap = el(
    'span',
    { class: 'fact', title: f.sources.map(provText).join('\n') || 'Aucune source' },
    v,
    ' ',
    certBadge(f.certainty)
  );
  if (f.note) wrap.append(el('small', { class: 'note' }, ` ${f.note}`));
  return wrap;
}

export function kv(rows: [string, Node | string | undefined][]): HTMLDListElement {
  const dl = el('dl', { class: 'kv' });
  for (const [k, v] of rows)
    dl.append(el('dt', {}, k), el('dd', {}, v ?? el('span', { class: 'na' }, 'Information indisponible')));
  return dl;
}

export function card(title: string, ...children: (Node | string)[]): HTMLElement {
  return el('section', { class: 'card' }, el('h3', {}, title), ...children);
}

export function stat(label: string, value: number | string, hint?: string): HTMLElement {
  return el(
    'div',
    { class: 'stat', title: hint ?? '' },
    el('div', { class: 'stat-value' }, String(value)),
    el('div', { class: 'stat-label' }, label)
  );
}

export function copyBtn(text: () => string, label = 'Copier'): HTMLButtonElement {
  const b = button(
    label,
    () => {
      void copyText(text()).then((ok) =>
        toast(
          ok
            ? 'Copié dans le presse-papiers.'
            : 'Copie refusée par le navigateur : sélectionnez le texte manuellement.'
        )
      );
    },
    'btn btn-small'
  );
  return b;
}

let toastHost: HTMLElement | null = null;
export function toast(msg: string): void {
  if (!toastHost) {
    toastHost = el('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' });
    document.body.append(toastHost);
  }
  const n = el('div', { class: 'toast' }, msg);
  toastHost.append(n);
  setTimeout(() => n.remove(), 4000);
}

export interface Column<T> {
  readonly label: string;
  readonly value: (row: T) => string;
  readonly render?: (row: T) => Node | string;
  readonly mono?: boolean;
}

/** Tableau paginé, triable et filtrable (rendu par pages : supporte des volumes importants). */
export function dataTable<T>(
  rows: readonly T[],
  cols: readonly Column<T>[],
  opts: { pageSize?: number; onRow?: (r: T) => void; filter?: boolean; caption?: string } = {}
): HTMLElement {
  const pageSize = opts.pageSize ?? 50;
  let page = 0;
  let sortCol = -1;
  let asc = true;
  let q = '';
  const host = el('div', { class: 'table-wrap' });
  const filterInput = el('input', {
    type: 'search',
    class: 'input',
    placeholder: 'Filtrer ce tableau…',
    'aria-label': 'Filtrer ce tableau'
  });
  const tableHost = el('div', { class: 'table-scroll' });
  const pager = el('div', { class: 'pager' });
  if (opts.filter !== false) host.append(filterInput);
  host.append(tableHost, pager);
  filterInput.addEventListener('input', () => {
    q = filterInput.value.toLowerCase();
    page = 0;
    draw();
  });
  function draw(): void {
    let data = q ? rows.filter((r) => cols.some((c) => c.value(r).toLowerCase().includes(q))) : [...rows];
    if (sortCol >= 0) {
      const c = cols[sortCol]!;
      data = data.sort(
        (a, b) => c.value(a).localeCompare(c.value(b), 'fr', { numeric: true }) * (asc ? 1 : -1)
      );
    }
    const pages = Math.max(1, Math.ceil(data.length / pageSize));
    page = Math.min(page, pages - 1);
    const table = el('table', { class: 'data' });
    if (opts.caption) table.append(el('caption', { class: 'sr-only' }, opts.caption));
    const tr = el('tr', {});
    cols.forEach((c, i) => {
      const th = el('th', {
        scope: 'col',
        'aria-sort': sortCol === i ? (asc ? 'ascending' : 'descending') : 'none'
      });
      th.append(
        button(
          `${c.label}${sortCol === i ? (asc ? ' ▲' : ' ▼') : ''}`,
          () => {
            if (sortCol === i) asc = !asc;
            else {
              sortCol = i;
              asc = true;
            }
            draw();
          },
          'th-btn'
        )
      );
      tr.append(th);
    });
    table.append(el('thead', {}, tr));
    const tbody = el('tbody', {});
    for (const r of data.slice(page * pageSize, (page + 1) * pageSize)) {
      const row = el('tr', opts.onRow ? { tabindex: 0, class: 'clickable' } : {});
      for (const c of cols)
        row.append(el('td', {}, c.render ? c.render(r) : c.mono ? el('code', {}, c.value(r)) : c.value(r)));
      if (opts.onRow) {
        const go = (): void => opts.onRow!(r);
        row.addEventListener('click', go);
        row.addEventListener('keydown', (e) => e.key === 'Enter' && go());
      }
      tbody.append(row);
    }
    if (data.length === 0)
      tbody.append(el('tr', {}, el('td', { colspan: cols.length, class: 'na' }, 'Aucune ligne.')));
    table.append(tbody);
    clear(tableHost);
    tableHost.append(table);
    clear(pager);
    pager.append(
      button(
        '◀',
        () => {
          page = Math.max(0, page - 1);
          draw();
        },
        'btn btn-small',
        { 'aria-label': 'Page précédente', disabled: page === 0 }
      ),
      el('span', {}, ` ${data.length} ligne(s) — page ${page + 1} / ${pages} `),
      button(
        '▶',
        () => {
          page = Math.min(pages - 1, page + 1);
          draw();
        },
        'btn btn-small',
        { 'aria-label': 'Page suivante', disabled: page >= pages - 1 }
      )
    );
  }
  draw();
  return host;
}

export function field(label: string, input: HTMLElement): HTMLLabelElement {
  return el('label', { class: 'field' }, el('span', {}, label), input);
}

export function select(options: readonly (readonly [string, string])[], value: string): HTMLSelectElement {
  const s = el('select', { class: 'input' });
  for (const [v, l] of options) {
    const o = el('option', { value: v }, l);
    if (v === value) o.selected = true;
    s.append(o);
  }
  return s;
}

export function textarea(value: string, rows = 3): HTMLTextAreaElement {
  const ta = el('textarea', { class: 'input', rows });
  ta.value = value;
  return ta;
}

export function input(value: string, type = 'text', attrs: Record<string, string> = {}): HTMLInputElement {
  const i = el('input', { class: 'input', type, ...attrs });
  i.value = value;
  return i;
}

export function checkbox(label: string, checked: boolean): [HTMLLabelElement, HTMLInputElement] {
  const i = el('input', { type: 'checkbox' });
  i.checked = checked;
  return [el('label', { class: 'check' }, i, ` ${label}`), i];
}

export function emptyState(msg: string, ...actions: (Node | string)[]): HTMLElement {
  return el('div', { class: 'empty' }, el('p', {}, msg), ...actions);
}

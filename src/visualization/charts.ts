import { svg } from '../ui/dom';

/** Barres horizontales SVG (couleurs via classes CSS, compatibles thème clair/sombre). */
export function barChart(
  data: readonly (readonly [string, number])[],
  opts: { label: string; max?: number; barClass?: (i: number) => string } = { label: '' }
): SVGSVGElement {
  const rowH = 22;
  const labelW = 190;
  const width = 520;
  const max = Math.max(1, opts.max ?? 0, ...data.map((d) => d[1]));
  const root = svg('svg', {
    class: 'chart',
    viewBox: `0 0 ${width} ${Math.max(rowH, data.length * rowH)}`,
    role: 'img',
    'aria-label': opts.label,
    preserveAspectRatio: 'xMinYMin meet'
  });
  data.forEach(([k, v], i) => {
    const y = i * rowH;
    const w = ((width - labelW - 50) * v) / max;
    const g = svg('g', {});
    const title = svg('title', {}, `${k} : ${v}`);
    g.append(
      title,
      svg('text', { x: 0, y: y + 15, class: 'chart-label' }, k.length > 28 ? `${k.slice(0, 27)}…` : k),
      svg('rect', {
        x: labelW,
        y: y + 4,
        width: Math.max(v ? 2 : 0, w),
        height: 14,
        rx: 2,
        class: opts.barClass ? `chart-bar ${opts.barClass(i)}` : 'chart-bar'
      }),
      svg('text', { x: labelW + w + 6, y: y + 15, class: 'chart-value' }, String(v))
    );
    root.append(g);
  });
  return root;
}

/** Histogramme vertical (répartition temporelle). */
export function columnChart(data: readonly (readonly [string, number])[], label: string): SVGSVGElement {
  const width = 640;
  const height = 160;
  const pad = 24;
  const n = Math.max(1, data.length);
  const bw = (width - pad * 2) / n;
  const max = Math.max(1, ...data.map((d) => d[1]));
  const root = svg('svg', {
    class: 'chart',
    viewBox: `0 0 ${width} ${height + 24}`,
    role: 'img',
    'aria-label': label
  });
  root.append(svg('line', { x1: pad, y1: height, x2: width - pad, y2: height, class: 'chart-axis' }));
  data.forEach(([k, v], i) => {
    const h = ((height - 10) * v) / max;
    const x = pad + i * bw;
    const g = svg('g', {});
    g.append(
      svg('title', {}, `${k} : ${v}`),
      svg('rect', { x: x + 1, y: height - h, width: Math.max(1, bw - 2), height: h, class: 'chart-bar' })
    );
    if (n <= 16 || i % Math.ceil(n / 8) === 0)
      g.append(svg('text', { x, y: height + 16, class: 'chart-tick' }, k.slice(5)));
    root.append(g);
  });
  return root;
}

import type { TreeNode } from '../investigation/process-tree';
import { svg } from '../ui/dom';

const NODE_W = 210;
const NODE_H = 46;
const GAP_X = 50;
const GAP_Y = 14;

interface Placed {
  node: TreeNode;
  x: number;
  y: number;
}

/** Disposition en arbre gauche→droite (profondeur = colonne). */
function layout(roots: readonly TreeNode[]): {
  placed: Placed[];
  links: [Placed, Placed][];
  w: number;
  h: number;
} {
  const placed: Placed[] = [];
  const links: [Placed, Placed][] = [];
  let row = 0;
  let maxDepth = 0;
  const walk = (n: TreeNode, depth: number, parent?: Placed): void => {
    maxDepth = Math.max(maxDepth, depth);
    const p = { node: n, x: depth * (NODE_W + GAP_X), y: row * (NODE_H + GAP_Y) };
    row++;
    placed.push(p);
    if (parent) links.push([parent, p]);
    n.children.forEach((c) => walk(c, depth + 1, p));
  };
  roots.forEach((r) => walk(r, 0));
  return { placed, links, w: (maxDepth + 1) * (NODE_W + GAP_X), h: Math.max(1, row) * (NODE_H + GAP_Y) };
}

export interface TreeHandle {
  readonly element: SVGSVGElement;
  zoom(f: number): void;
  reset(): void;
}

/**
 * Visualisation interactive : zoom (molette / boutons), déplacement (glisser), sélection clavier/souris.
 * Tous les textes sont insérés via des nœuds texte (aucune interprétation).
 */
export function processTreeSvg(roots: readonly TreeNode[], onSelect: (n: TreeNode) => void): TreeHandle {
  const { placed, links, w, h } = layout(roots);
  const root = svg('svg', {
    class: 'tree',
    role: 'tree',
    'aria-label': 'Arbre de processus',
    viewBox: `-10 -10 ${w + 20} ${h + 20}`,
    width: '100%',
    height: Math.min(560, h + 40)
  });
  const world = svg('g', {});
  root.append(world);
  for (const [a, b] of links) {
    const x1 = a.x + NODE_W;
    const y1 = a.y + NODE_H / 2;
    const x2 = b.x;
    const y2 = b.y + NODE_H / 2;
    world.append(
      svg('path', {
        d: `M${x1},${y1} C${x1 + GAP_X / 2},${y1} ${x2 - GAP_X / 2},${y2} ${x2},${y2}`,
        class: `tree-link ${b.node.link === 'pid' ? 'tree-link-pid' : ''}`
      })
    );
  }
  let selected: SVGGElement | null = null;
  for (const p of placed) {
    const pr = p.node.process;
    const cls = [
      'tree-node',
      p.node.flagged ? 'flagged' : '',
      p.node.killed ? 'killed' : '',
      p.node.quarantined ? 'quarantined' : ''
    ].join(' ');
    const name = pr.name?.value ?? pr.path?.value ?? 'Processus sans nom';
    const g = svg('g', {
      class: cls,
      transform: `translate(${p.x},${p.y})`,
      tabindex: 0,
      role: 'treeitem',
      'aria-label': `${name} PID ${pr.pid?.value ?? 'inconnu'}`
    });
    const badges = [p.node.killed ? 'ARRÊTÉ' : '', p.node.quarantined ? 'QUARANTAINE' : '']
      .filter(Boolean)
      .join(' · ');
    g.append(
      svg(
        'title',
        {},
        `${name}\nPID ${pr.pid?.value ?? '?'} / PPID ${pr.ppid?.value ?? '?'}\n${pr.commandLine?.value ?? ''}`
      ),
      svg('rect', { width: NODE_W, height: NODE_H, rx: 6 }),
      svg('text', { x: 8, y: 18, class: 'tree-name' }, name.length > 30 ? `${name.slice(0, 29)}…` : name),
      svg(
        'text',
        { x: 8, y: 35, class: 'tree-meta' },
        `PID ${pr.pid?.value ?? '?'}${pr.ppid ? ` · PPID ${pr.ppid.value}` : ''}${badges ? ` · ${badges}` : ''}`
      )
    );
    const select = (): void => {
      selected?.classList.remove('selected');
      g.classList.add('selected');
      selected = g;
      onSelect(p.node);
    };
    g.addEventListener('click', select);
    g.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        select();
      }
    });
    world.append(g);
  }
  let scale = 1;
  let tx = 0;
  let ty = 0;
  const apply = (): void => world.setAttribute('transform', `translate(${tx},${ty}) scale(${scale})`);
  root.addEventListener(
    'wheel',
    (e) => {
      e.preventDefault();
      scale = Math.min(4, Math.max(0.2, scale * (e.deltaY < 0 ? 1.1 : 0.9)));
      apply();
    },
    { passive: false }
  );
  let drag: { x: number; y: number } | null = null;
  root.addEventListener('pointerdown', (e) => {
    if ((e.target as Element).closest('.tree-node')) return;
    drag = { x: e.clientX - tx, y: e.clientY - ty };
    root.setPointerCapture(e.pointerId);
  });
  root.addEventListener('pointermove', (e) => {
    if (!drag) return;
    tx = e.clientX - drag.x;
    ty = e.clientY - drag.y;
    apply();
  });
  root.addEventListener('pointerup', () => (drag = null));
  return {
    element: root,
    zoom: (f) => {
      scale = Math.min(4, Math.max(0.2, scale * f));
      apply();
    },
    reset: () => {
      scale = 1;
      tx = 0;
      ty = 0;
      apply();
    }
  };
}

/** Sérialise l'arbre en SVG autonome et passif (styles intégrés en attributs, aucun script). */
export function exportableSvg(source: SVGSVGElement, dark: boolean): string {
  const clone = source.cloneNode(true) as SVGSVGElement;
  clone.removeAttribute('class');
  clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
  const fg = dark ? '#e6ebf2' : '#1a202c';
  const bg = dark ? '#1b2330' : '#ffffff';
  clone.querySelectorAll('rect').forEach((r) => {
    const g = r.parentElement;
    const flagged = g?.classList.contains('flagged');
    r.setAttribute('fill', bg);
    r.setAttribute('stroke', g?.classList.contains('killed') ? '#c53030' : flagged ? '#d69e2e' : '#8a96a8');
    r.setAttribute('stroke-width', flagged ? '2' : '1');
  });
  clone.querySelectorAll('path').forEach((p) => {
    p.setAttribute('fill', 'none');
    p.setAttribute('stroke', '#8a96a8');
    if (p.classList.contains('tree-link-pid')) p.setAttribute('stroke-dasharray', '4 3');
  });
  clone.querySelectorAll('text').forEach((t) => {
    t.setAttribute('fill', fg);
    t.setAttribute('font-family', 'Segoe UI, Arial, sans-serif');
    t.setAttribute('font-size', t.classList.contains('tree-name') ? '12' : '10');
  });
  clone.querySelectorAll('*').forEach((n) => {
    n.removeAttribute('tabindex');
    n.removeAttribute('class');
    for (const a of [...n.attributes])
      if (/^on/i.test(a.name) || /href/i.test(a.name)) n.removeAttribute(a.name);
  });
  clone.querySelectorAll('script, foreignObject, a, use, image').forEach((n) => n.remove());
  clone.insertBefore(
    Object.assign(document.createElementNS('http://www.w3.org/2000/svg', 'rect'), {}),
    clone.firstChild
  );
  const bgRect = clone.firstChild as SVGRectElement;
  const vb = clone.getAttribute('viewBox')!.split(' ');
  bgRect.setAttribute('x', vb[0]!);
  bgRect.setAttribute('y', vb[1]!);
  bgRect.setAttribute('width', vb[2]!);
  bgRect.setAttribute('height', vb[3]!);
  bgRect.setAttribute('fill', bg);
  return new XMLSerializer().serializeToString(clone);
}

/** Rendu PNG local via canvas (image chargée depuis une Blob URL, CSP img-src blob:). */
export async function svgToPng(svgText: string, width: number, height: number): Promise<Uint8Array> {
  const url = URL.createObjectURL(new Blob([svgText], { type: 'image/svg+xml' }));
  try {
    const img = new Image();
    img.src = url;
    await img.decode();
    const canvas = document.createElement('canvas');
    const ratio = 2;
    canvas.width = Math.min(8000, width * ratio);
    canvas.height = Math.min(8000, height * ratio);
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('Canvas indisponible');
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    const blob = await new Promise<Blob | null>((r) => canvas.toBlob(r, 'image/png'));
    if (!blob) throw new Error('Conversion PNG impossible');
    return new Uint8Array(await blob.arrayBuffer());
  } finally {
    URL.revokeObjectURL(url);
  }
}

/**
 * Identité visuelle.
 *
 * - Marque par défaut : emblème vectoriel original (pneu stylisé en pistes de circuit autour d'un
 *   bouclier), construit en DOM SVG sûr — aucune reproduction d'un logo protégé.
 * - Marque d'entreprise facultative : injectée au build local (`BRAND_NAME`, `BRAND_LOGO`), jamais
 *   versionnée dans le dépôt public. Le logo est une image `data:` affichée dans <img> (contexte
 *   inerte : aucun script SVG n'y est exécuté), validée au build puis ici.
 */
import { el, svg } from './dom';

declare const __BRAND__: { readonly name: string; readonly logo: string } | undefined;

const LOGO_RE = /^data:image\/(png|webp|svg\+xml);base64,[A-Za-z0-9+/]+=*$/;

export interface Brand {
  readonly name: string | null;
  readonly logo: string | null;
}

export function brand(): Brand {
  const b = typeof __BRAND__ === 'undefined' ? undefined : __BRAND__;
  const name = b?.name && b.name.length <= 40 ? b.name : null;
  const logo = b?.logo && b.logo.length <= 400_000 && LOGO_RE.test(b.logo) ? b.logo : null;
  return { name, logo };
}

/** Emblème original : pneu à crans formés de pistes de circuit, bouclier central. */
export function brandMark(size = 34): SVGSVGElement {
  const g = svg('g', { fill: 'none', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' });
  // Pneu : anneau extérieur + 12 crans (pistes) terminés par une pastille.
  g.append(svg('circle', { cx: 32, cy: 32, r: 26, class: 'mk-ring', 'stroke-width': 3.2 }));
  g.append(svg('circle', { cx: 32, cy: 32, r: 18.5, class: 'mk-ring2', 'stroke-width': 1.4 }));
  for (let i = 0; i < 12; i++) {
    const a = (i * Math.PI) / 6;
    const c = Math.cos(a);
    const s = Math.sin(a);
    const p = (r: number): string => `${(32 + r * c).toFixed(2)} ${(32 + r * s).toFixed(2)}`;
    // Piste en baïonnette : radiale puis légère déviation (motif « circuit imprimé »).
    const a2 = a + 0.16;
    const q = `${(32 + 22.5 * Math.cos(a2)).toFixed(2)} ${(32 + 22.5 * Math.sin(a2)).toFixed(2)}`;
    g.append(svg('path', { d: `M${p(26)} L${p(24)} L${q}`, class: 'mk-trace', 'stroke-width': 1.3 }));
    g.append(
      svg('circle', {
        cx: (32 + 22.5 * Math.cos(a2)).toFixed(2),
        cy: (32 + 22.5 * Math.sin(a2)).toFixed(2),
        r: 1.25,
        class: 'mk-node'
      })
    );
  }
  // Bouclier + coche « protégé ».
  g.append(
    svg('path', {
      d: 'M32 19 L42 23 V31 C42 38 37.5 42.5 32 45 C26.5 42.5 22 38 22 31 V23 Z',
      class: 'mk-shield',
      'stroke-width': 2
    })
  );
  g.append(svg('path', { d: 'M27 31.5 L30.8 35.2 L37.5 28', class: 'mk-check', 'stroke-width': 2.4 }));
  return svg(
    'svg',
    {
      viewBox: '0 0 64 64',
      width: size,
      height: size,
      class: 'brand-mark',
      'aria-hidden': 'true',
      focusable: 'false'
    },
    g
  );
}

/** Bloc de marque de l'en-tête : logo d'entreprise injecté au build, sinon emblème original. */
export function brandBlock(appName: string, version: string): HTMLElement {
  const b = brand();
  const logo = b.logo
    ? el('img', {
        src: b.logo,
        alt: b.name ? `Logo ${b.name}` : 'Logo',
        class: 'brand-logo',
        width: 34,
        height: 34
      })
    : brandMark();
  return el(
    'div',
    { class: 'brand' },
    logo,
    el(
      'span',
      { class: 'brand-text' },
      b.name ? el('span', { class: 'brand-org' }, `${b.name} · Cyber`) : null,
      el('span', { class: 'brand-app' }, appName),
      el('small', { class: 'brand-ver' }, `v${version} · SOC`)
    )
  );
}

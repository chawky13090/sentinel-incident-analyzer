/**
 * Construction sûre du DOM : aucune chaîne n'est interprétée comme du HTML.
 * Les attributs sont filtrés (pas de gestionnaires on*, pas d'URL javascript:, pas de style inline).
 */
type Child = Node | string | number | null | undefined | false;
type Attrs = Record<string, string | number | boolean | undefined | null>;

const ATTR_DENY = /^(on|style$|srcdoc$|formaction$)/i;
const URL_ATTRS = new Set(['href', 'src', 'xlink:href', 'action']);

export function setAttr(node: Element, k: string, v: string | number | boolean): void {
  if (ATTR_DENY.test(k)) throw new Error(`Attribut interdit : ${k}`);
  const s = String(v);
  const lk = k.toLowerCase();
  if (URL_ATTRS.has(lk) && !/^(#|blob:|data:image\/png;base64,)/.test(s)) {
    // Logo de marque : images data: affichées dans <img> (contexte inerte), attribut src uniquement.
    const brandImg =
      lk === 'src' && node.localName === 'img' && /^data:image\/(webp|svg\+xml);base64,/.test(s);
    if (!brandImg) throw new Error(`URL non autorisée pour ${k}`);
  }
  if (v === true) node.setAttribute(k, '');
  else node.setAttribute(k, s);
}

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Attrs = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs))
    if (v !== undefined && v !== null && v !== false) setAttr(node, k, v);
  append(node, children);
  return node;
}

const SVG_NS = 'http://www.w3.org/2000/svg';
export function svg<K extends keyof SVGElementTagNameMap>(
  tag: K,
  attrs: Attrs = {},
  ...children: Child[]
): SVGElementTagNameMap[K] {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs))
    if (v !== undefined && v !== null && v !== false) setAttr(node, k, v);
  append(node, children);
  return node;
}

export function append(node: Node, children: Child[]): void {
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    node.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
  }
}

export function clear(node: Node): void {
  while (node.firstChild) node.removeChild(node.firstChild);
}

export function on<K extends keyof HTMLElementEventMap>(
  node: HTMLElement,
  ev: K,
  fn: (e: HTMLElementEventMap[K]) => void
): HTMLElement {
  node.addEventListener(ev, fn);
  return node;
}

export function button(label: string, fn: () => void, cls = 'btn', extra: Attrs = {}): HTMLButtonElement {
  const b = el('button', { type: 'button', class: cls, ...extra }, label);
  b.addEventListener('click', fn);
  return b;
}

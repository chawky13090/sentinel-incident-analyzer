import { threatsView } from './views/threats';
import { brandBlock } from './brand';
import type { Store } from '../application/store';
import { t } from '../i18n/fr';
import { APP_VERSION } from '../domain/version';
import { button, clear, el } from './dom';
import { toast } from './components';
import type { Ctx, Route } from './context';
import { dashboardView } from './views/dashboard';
import { importView } from './views/import';
import { incidentsView, incidentView } from './views/incidents';
import { aiView, correlationView, iocView, mitreView, rulesView, timelineView } from './views/analysis';
import { reportsView } from './views/reports';
import { sessionView, settingsView } from './views/session';

const NAV: [Route['name'], string][] = [
  ['dashboard', t.nav.dashboard],
  ['import', t.nav.import],
  ['incidents', t.nav.incidents],
  ['threats', t.nav.threats],
  ['timeline', t.nav.timeline],
  ['correlation', t.nav.correlation],
  ['iocs', t.nav.iocs],
  ['mitre', t.nav.mitre],
  ['ai', t.nav.ai],
  ['rules', t.nav.rules],
  ['reports', t.nav.reports],
  ['session', t.nav.session],
  ['settings', t.nav.settings]
];

/** Coquille applicative : navigation latérale, recherche globale, thème, bannières d'état. */
export function mountApp(root: HTMLElement, store: Store): void {
  let route: Route = { name: 'dashboard' };
  const main = el('main', { id: 'main', class: 'main', tabindex: -1 });
  const nav = el('nav', { class: 'sidebar', 'aria-label': 'Navigation principale' });
  const banner = el('div', { class: 'banners' });
  const search = el('input', {
    type: 'search',
    class: 'input search',
    placeholder: t.search,
    'aria-label': t.search
  });
  search.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') go({ name: 'incidents', query: search.value });
  });
  const themeBtn = button(
    'Thème',
    () => {
      // Cycle cyber → sombre → clair → cyber.
      const now = document.documentElement.dataset['theme'];
      const next = now === 'cyber' ? 'dark' : now === 'dark' ? 'light' : 'cyber';
      store.updateSettings({ theme: next });
    },
    'btn btn-icon',
    { 'aria-label': t.theme, title: t.theme }
  );
  const header = el(
    'header',
    { class: 'topbar' },
    el('a', { href: '#main', class: 'skip' }, 'Aller au contenu'),
    brandBlock(t.app, APP_VERSION),
    search,
    themeBtn
  );
  const progress = el('div', { class: 'progress', role: 'status', 'aria-live': 'polite' });
  root.append(
    header,
    el('div', { class: 'layout' }, nav, el('div', { class: 'content' }, banner, progress, main))
  );

  const ctx: Ctx = { store, go };
  function go(r: Route): void {
    route = r;
    render();
    main.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }

  function applyTheme(): void {
    const pref = store.get().settings.theme;
    if (pref === 'cyber') {
      document.documentElement.dataset['theme'] = 'cyber';
      return;
    }
    const dark =
      pref === 'dark' || (pref === 'auto' && window.matchMedia('(prefers-color-scheme: dark)').matches);
    document.documentElement.dataset['theme'] = dark ? 'dark' : 'light';
  }

  function render(): void {
    const s = store.get();
    applyTheme();
    clear(nav);
    for (const [name, label] of NAV) {
      const active = route.name === name || (route.name === 'incident' && name === 'incidents');
      const b = button(
        label,
        () => go({ name } as Route),
        `nav-item ${active ? 'active' : ''}`,
        active ? { 'aria-current': 'page' } : {}
      );
      if (name === 'incidents' && s.analysis)
        b.append(el('span', { class: 'count' }, String(s.analysis.incidents.length)));
      nav.append(b);
    }
    clear(banner);
    if (s.mode === 'demo') banner.append(el('div', { class: 'banner demo', role: 'note' }, t.demoBanner));
    banner.append(
      el(
        'div',
        { class: 'banner offline', role: 'note' },
        'Hors ligne · aucune donnée transmise · session en mémoire uniquement'
      )
    );
    clear(progress);
    if (s.busy)
      progress.append(
        el('div', {}, `${s.busy.label} (${s.busy.done + 1}/${s.busy.total})… `),
        button('Annuler', () => store.cancel(), 'btn btn-small')
      );
    clear(main);
    try {
      main.append(view(route));
    } catch (e) {
      main.append(
        el(
          'p',
          { class: 'warn' },
          `Erreur d’affichage contrôlée : ${e instanceof Error ? e.message : 'inconnue'}`
        )
      );
    }
  }

  function view(r: Route): HTMLElement {
    const title = (x: string): HTMLElement => el('h1', { class: 'page-title' }, x);
    const wrap = (x: string, node: HTMLElement): HTMLElement => el('div', {}, title(x), node);
    switch (r.name) {
      case 'dashboard':
        return wrap(t.nav.dashboard, dashboardView(ctx));
      case 'import':
        return wrap(t.nav.import, importView(ctx));
      case 'incidents':
        return wrap(t.nav.incidents, incidentsView(ctx, r.query));
      case 'incident':
        return incidentView(ctx, r.uid, r.tab);
      case 'threats':
        return wrap(t.nav.threats, threatsView(ctx));
      case 'timeline':
        return wrap(t.nav.timeline, timelineView(ctx));
      case 'correlation':
        return wrap(t.nav.correlation, correlationView(ctx));
      case 'iocs':
        return wrap(t.nav.iocs, iocView(ctx));
      case 'mitre':
        return wrap(t.nav.mitre, mitreView(ctx));
      case 'ai':
        return wrap(t.nav.ai, aiView(ctx));
      case 'rules':
        return wrap('Règles de détection', rulesView());
      case 'reports':
        return wrap(t.nav.reports, reportsView(ctx, r.uid));
      case 'session':
        return wrap(t.nav.session, sessionView(ctx));
      case 'settings':
        return wrap(t.nav.settings, settingsView(ctx));
    }
  }

  // Re-rendu sur changement d'état, sauf pendant une saisie dans un formulaire de qualification/rapport
  // (évite de perdre le texte en cours) : seules la navigation et les actions explicites rafraîchissent.
  let lastFiles = store.get().files;
  let lastMode = store.get().mode;
  store.subscribe((s) => {
    const structural =
      s.files !== lastFiles ||
      s.mode !== lastMode ||
      s.busy !== null ||
      route.name === 'dashboard' ||
      route.name === 'import' ||
      route.name === 'session' ||
      route.name === 'settings';
    lastFiles = s.files;
    lastMode = s.mode;
    if (structural || !(route.name === 'reports')) render();
    else applyTheme();
  });
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', render);
  window.addEventListener('error', () =>
    toast('Une erreur inattendue a été interceptée ; les données ne sont pas modifiées.')
  );
  render();
}

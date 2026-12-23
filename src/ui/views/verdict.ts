import type { Incident } from '../../domain/types';
import { download, MIME } from '../../infrastructure/download';
import { buildVerdict, techniquesOf, verdictReport, type Verdict } from '../../verdict/verdict';
import { button, el } from '../dom';
import { card, copyBtn } from '../components';
import type { Ctx } from '../context';

const fmt = (iso: string): string => iso.replace('T', ' ').replace(/\.\d+Z$|Z$/, ' UTC');

function argList(items: Verdict['forMalicious'], empty: string): HTMLElement {
  if (!items.length) return el('p', { class: 'muted' }, empty);
  return el(
    'ul',
    { class: 'verdict-args' },
    ...items.map((a) =>
      el('li', {}, el('span', { class: 'w' }, '●'.repeat(Math.min(4, a.weight))), ' ', a.text)
    )
  );
}

/** Onglet « Verdict & rapport » : la réponse à « que s'est-il passé, est-ce grave, que faire ». */
export function verdictPanel(ctx: Ctx, inc: Incident): HTMLElement {
  const a = ctx.store.get().analysis!;
  const t = a.threats.get(inc.uid)!;
  const findings = a.findings.filter((f) => f.incidentUid === inc.uid);
  const v = buildVerdict(inc, t, findings, a.incidents);
  const techs = techniquesOf(inc, a.mitre);
  const jira = (): string => verdictReport(inc, v, techs, 'jira');
  const mail = (): string => verdictReport(inc, v, techs, 'mail');

  return el(
    'div',
    { class: 'verdict' },
    el(
      'div',
      { class: `verdict-head verdict-${v.level}` },
      el('div', { class: 'verdict-label' }, v.label),
      el('p', {}, v.headline),
      el(
        'div',
        { class: 'verdict-actions' },
        copyBtn(jira, 'Copier le ticket Jira'),
        copyBtn(mail, 'Copier le mail'),
        button(
          'Télécharger (.txt)',
          () => download(`verdict_${inc.uid}.txt`, mail(), MIME.txt),
          'btn btn-small'
        )
      ),
      el(
        'p',
        { class: 'muted' },
        'Proposition argumentée à partir des exports : à valider par l’analyste. Les noms de poste et d’utilisateur figurent en clair dans le texte copié.'
      )
    ),
    el(
      'div',
      { class: 'grid2' },
      card('Pour une menace réelle', argList(v.forMalicious, 'Aucun argument.')),
      card('Pour un faux positif', argList(v.againstMalicious, 'Aucun argument.'))
    ),
    el(
      'div',
      { class: 'grid2' },
      card(
        'Ce qui s’est passé',
        v.timeline.length
          ? el(
              'ol',
              { class: 'verdict-timeline' },
              ...v.timeline.map((x) => el('li', {}, el('span', { class: 'mono' }, fmt(x.at)), ' — ', x.text))
            )
          : el('p', { class: 'na' }, 'Aucun événement horodaté.')
      ),
      card(
        'Confinement',
        el('p', { class: `contain-${v.containment.state}` }, v.containment.label),
        el('ul', {}, ...v.containment.details.map((d) => el('li', {}, d)))
      )
    ),
    v.related.length
      ? card(
          'Incidents liés',
          el(
            'ul',
            {},
            ...v.related.map((r) =>
              el(
                'li',
                {},
                button(r, () => ctx.go({ name: 'incident', uid: r.split(' ')[0]! }), 'btn btn-link')
              )
            )
          )
        )
      : el('span', {}),
    card(
      'Actions recommandées',
      el(
        'ol',
        { class: 'verdict-todo' },
        ...v.actions.map((x) => el('li', {}, el('strong', {}, `${x.when} — `), x.text))
      )
    ),
    el(
      'div',
      { class: 'grid2' },
      card('Questions à poser à l’utilisateur', el('ul', {}, ...v.questions.map((q) => el('li', {}, q)))),
      card(
        'Recherche sur le parc (Event Search / Deep Visibility)',
        v.huntQueries.length
          ? el(
              'div',
              {},
              ...v.huntQueries.map((q) =>
                el(
                  'div',
                  { class: 'hunt' },
                  el('code', { class: 'mono' }, q),
                  ' ',
                  copyBtn(() => q)
                )
              )
            )
          : el('p', { class: 'na' }, 'Pas assez d’éléments pour proposer une requête.'),
        v.missing.length
          ? el(
              'p',
              { class: 'warn' },
              `Absent des exports : ${v.missing.join(', ')}. Importez l’export « Threats » de la console pour les obtenir.`
            )
          : el('span', {})
      )
    )
  );
}

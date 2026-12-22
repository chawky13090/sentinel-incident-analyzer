import type { Theme } from '../../application/store';
import { APP_VERSION, CASE_SCHEMA, ENGINE_VERSION, PARSER_VERSION } from '../../domain/version';
import { download, MIME } from '../../infrastructure/download';
import { sha256Hex } from '../../infrastructure/sha256';
import { decryptText, encryptText, isEnvelope, KDF_ITERATIONS } from '../../security/crypto';
import { clampLimits, HARD_LIMITS } from '../../security/limits';
import { makeCaseFile, parseCaseFile } from '../../session/case-file';
import { button, el } from '../dom';
import { card, checkbox, field, input, kv, select, toast } from '../components';
import type { Ctx } from '../context';

export function sessionView(ctx: Ctx): HTMLElement {
  const s = ctx.store.get();
  const pass = input('', 'password', { autocomplete: 'new-password', 'aria-label': 'Phrase de passe' });
  const [encLbl, enc] = checkbox('Chiffrer le dossier (AES-256-GCM, PBKDF2-SHA-256)', true);
  const exportCase = async (): Promise<void> => {
    try {
      const json = JSON.stringify(makeCaseFile(ctx.store.toCase()));
      const payload = enc.checked ? JSON.stringify(await encryptText(json, pass.value)) : json;
      const bytes = new TextEncoder().encode(payload);
      const hash = await sha256Hex(bytes);
      const name = `dossier_${s.sessionId}${enc.checked ? '.sia-enc' : ''}.json`;
      download(name, bytes, MIME.json);
      download(`${name}.sha256`, `${hash}  ${name}\n`, MIME.txt);
      toast(`Dossier exporté. SHA-256 : ${hash.slice(0, 16)}…`);
    } catch (e) {
      toast(e instanceof Error ? e.message : 'Export impossible.');
    }
  };
  const picker = el('input', {
    type: 'file',
    accept: '.json',
    class: 'input',
    'aria-label': 'Dossier à réimporter'
  });
  const pass2 = input('', 'password', { autocomplete: 'off', 'aria-label': 'Phrase de passe du dossier' });
  const importCase = async (): Promise<void> => {
    const f = picker.files?.[0];
    if (!f) return toast('Choisissez un fichier.');
    if (f.size > HARD_LIMITS.maxFileBytes) return toast('Fichier trop volumineux.');
    try {
      let text = await f.text();
      const head = text.trimStart().slice(0, 200);
      if (head.includes('"SIA-ENC1"')) {
        const env: unknown = JSON.parse(text);
        if (!isEnvelope(env)) throw new Error('Enveloppe chiffrée invalide.');
        text = await decryptText(env, pass2.value);
      }
      ctx.store.loadCase(parseCaseFile(text));
      toast('Dossier réimporté : analyse recalculée à partir des données brutes.');
      ctx.go({ name: 'dashboard' });
    } catch (e) {
      toast(e instanceof Error ? e.message : 'Réimport impossible.');
    }
  };
  return el(
    'div',
    { class: 'grid2' },
    card(
      'Session courante',
      kv([
        ['Identifiant de session', s.sessionId],
        [
          'Mode',
          s.mode === 'demo'
            ? 'Démonstration (synthétique)'
            : s.mode === 'investigation'
              ? 'Investigation'
              : 'Vide'
        ],
        ['Fichiers importés', String(s.files.length)],
        ['Enregistrements bruts', String(s.records.length)],
        ['Application', APP_VERSION],
        ['Parseurs', PARSER_VERSION],
        ['Moteur d’analyse', ENGINE_VERSION],
        ['Schéma de dossier', CASE_SCHEMA],
        ['Stockage', 'Mémoire vive uniquement (aucun stockage persistant automatique)']
      ]),
      el(
        'p',
        { class: 'muted' },
        'La réinitialisation libère les références aux données ; elle ne garantit pas l’effacement physique de la mémoire ni l’absence de traces du navigateur ou du système (fichiers téléchargés, mémoire d’échange).'
      ),
      button(
        'Effacer la session (réinitialisation complète)',
        () => {
          ctx.store.reset();
          toast('Session effacée.');
          ctx.go({ name: 'dashboard' });
        },
        'btn btn-danger'
      )
    ),
    card(
      'Exporter le dossier d’investigation',
      el(
        'p',
        {},
        'Contient les données brutes, la provenance, les associations et les qualifications. L’analyse est recalculée à la réimportation.'
      ),
      encLbl,
      field('Phrase de passe (≥ 12 caractères)', pass),
      el(
        'p',
        { class: 'muted' },
        `Dérivation PBKDF2-SHA-256, ${KDF_ITERATIONS.toLocaleString('fr-FR')} itérations, sel aléatoire 128 bits ; chiffrement authentifié AES-256-GCM (Web Crypto). Sans Web Crypto, le chiffrement est refusé. Une phrase de passe perdue rend le dossier irrécupérable.`
      ),
      button('Exporter', () => void exportCase(), 'btn btn-primary'),
      el('h4', {}, 'Réimporter un dossier'),
      picker,
      field('Phrase de passe (si chiffré)', pass2),
      button('Réimporter', () => void importCase(), 'btn')
    )
  );
}

export function settingsView(ctx: Ctx): HTMLElement {
  const st = ctx.store.get().settings;
  const analyst = input(st.analyst, 'text', { maxlength: '120' });
  const offset = select(
    Array.from({ length: 27 }, (_, i) => (i - 12) * 60).map(
      (m) =>
        [String(m), `UTC${m >= 0 ? '+' : '−'}${String(Math.abs(m / 60)).padStart(2, '0')}:00`] as [
          string,
          string
        ]
    ),
    String(st.assumedOffsetMinutes)
  );
  const dayFirst = select(
    [
      ['1', 'JJ/MM/AAAA (français)'],
      ['0', 'MM/JJ/AAAA (américain)']
    ],
    st.dayFirst ? '1' : '0'
  );
  const theme = select(
    [
      ['cyber', 'Cyber (par défaut)'],
      ['auto', 'Automatique (système)'],
      ['light', 'Clair'],
      ['dark', 'Sombre']
    ],
    st.theme
  );
  const lim = st.limits;
  const maxMb = input(String(Math.round(lim.maxFileBytes / 1048576)), 'number', {
    min: '1',
    max: String(HARD_LIMITS.maxFileBytes / 1048576)
  });
  const maxRec = input(String(lim.maxRecords), 'number', { min: '1', max: String(HARD_LIMITS.maxRecords) });
  const maxDepth = input(String(lim.maxJsonDepth), 'number', {
    min: '4',
    max: String(HARD_LIMITS.maxJsonDepth)
  });
  const maxField = input(String(lim.maxFieldChars), 'number', {
    min: '256',
    max: String(HARD_LIMITS.maxFieldChars)
  });
  const maxFiles = input(String(lim.maxFiles), 'number', { min: '1', max: String(HARD_LIMITS.maxFiles) });
  const save = (): void => {
    ctx.store.updateSettings({
      analyst: analyst.value.trim(),
      assumedOffsetMinutes: Number(offset.value),
      dayFirst: dayFirst.value === '1',
      theme: theme.value as Theme,
      limits: clampLimits({
        ...lim,
        maxFileBytes: Number(maxMb.value) * 1048576,
        maxRecords: Number(maxRec.value),
        maxJsonDepth: Number(maxDepth.value),
        maxFieldChars: Number(maxField.value),
        maxFiles: Number(maxFiles.value)
      })
    });
    toast('Paramètres appliqués pour cette session (non mémorisés).');
  };
  return el(
    'div',
    { class: 'grid2' },
    card(
      'Analyste et affichage',
      field('Nom de l’analyste (journal des qualifications)', analyst),
      field('Thème', theme)
    ),
    card(
      'Horodatages',
      field('Fuseau appliqué aux horodatages SANS fuseau', offset),
      field('Format des dates numériques', dayFirst),
      el(
        'p',
        { class: 'muted' },
        'Les horodatages interprétés avec ce fuseau sont signalés « déduits » ; l’horodatage source est toujours conservé.'
      )
    ),
    card(
      'Limites de sécurité (bornées)',
      field('Taille max. par fichier (Mo)', maxMb),
      field('Enregistrements max.', maxRec),
      field('Profondeur JSON max.', maxDepth),
      field('Caractères max. par champ', maxField),
      field('Fichiers max.', maxFiles)
    ),
    el(
      'div',
      {},
      button('Appliquer', save, 'btn btn-primary'),
      el(
        'p',
        { class: 'muted' },
        'Les paramètres ne sont pas enregistrés : ils sont perdus à la fermeture de la page (aucun stockage persistant).'
      )
    )
  );
}

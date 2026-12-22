// Génère docs/DETECTION_RULES.md à partir des définitions de règles (documentation toujours synchronisée).
import { build } from 'esbuild';
import { writeFileSync } from 'node:fs';

const res = await build({
  entryPoints: ['src/detection-rules/rules.ts'],
  bundle: true,
  format: 'esm',
  write: false,
  platform: 'neutral'
});
const { RULES } = await import(
  `data:text/javascript;base64,${Buffer.from(res.outputFiles[0].text).toString('base64')}`
);
const out = [
  '# Règles de détection comportementales',
  '',
  '> Document généré par `scripts/gen-docs.mjs` depuis `src/detection-rules/rules.ts`. Ne pas modifier à la main.',
  '',
  'Toutes les règles sont **passives** : elles lisent le texte des données importées et n’exécutent jamais leur contenu. Un déclenchement produit une **information déduite**, jamais une preuve de compromission. Les règles ne recommandent jamais de désactiver l’EDR, de créer une exclusion ou de lever une quarantaine.',
  '',
  '| ID | Version | Titre | Confiance | MITRE |',
  '|---|---|---|---|---|'
];
for (const r of RULES)
  out.push(`| ${r.id} | ${r.version} | ${r.title} | ${r.confidence} | ${r.mitre.join(', ') || '—'} |`);
for (const r of RULES) {
  out.push(
    '',
    `## ${r.id} — ${r.title}`,
    '',
    `- **Version** : ${r.version}`,
    `- **Description** : ${r.description}`,
    `- **Conditions de déclenchement** : ${r.conditions}`,
    `- **Justification** : ${r.rationale}`,
    `- **Données nécessaires** : ${r.requiredData.join(', ')}`,
    `- **Niveau de confiance** : ${r.confidence}`,
    `- **Limitations** : ${r.limitations}`,
    `- **MITRE ATT&CK** : ${r.mitre.join(', ') || '—'}`,
    `- **Références** : ${r.references.join(' ') || '—'}`
  );
}
out.push(
  '',
  '## Ajouter une règle',
  '',
  '1. Ajouter un objet `DetectionRule` dans `src/detection-rules/rules.ts` (identifiant `SIA-Rnnn` unique, tous les champs documentaires renseignés).',
  '2. N’utiliser que des expressions régulières sans quantificateurs imbriqués ; les champs sont tronqués à 8 192 caractères (`MAX_SCAN`).',
  '3. Ajouter un test positif et un test négatif, puis exécuter `npm test` (le test anti-ReDoS et le test de métadonnées s’appliquent automatiquement).',
  '4. Régénérer ce document : `node scripts/gen-docs.mjs`.',
  ''
);
writeFileSync('docs/DETECTION_RULES.md', out.join('\n'));
console.log('docs/DETECTION_RULES.md généré');

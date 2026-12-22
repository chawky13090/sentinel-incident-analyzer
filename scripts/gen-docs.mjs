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

// ───────── Catalogue des familles de menaces ─────────
const tx = await build({
  stdin: {
    contents:
      "export { FAMILIES, RULE_SIGNALS, SOURCE_KEYWORDS, GENERIC_RULE_CAP } from './src/threats/taxonomy';\nexport { TECHNIQUES, ATTACK_VERSION } from './src/mitre/attack-subset';\nexport { RULES } from './src/detection-rules/rules';",
    resolveDir: '.',
    loader: 'ts'
  },
  bundle: true,
  format: 'esm',
  write: false,
  platform: 'neutral'
});
const T = await import(
  `data:text/javascript;base64,${Buffer.from(tx.outputFiles[0].text).toString('base64')}`
);
const SEV = { critical: 'critique', high: 'élevée', medium: 'moyenne', low: 'faible' };
const f = [
  '# Familles de menaces, qualification et récapitulatif',
  '',
  '> Document généré par `scripts/gen-docs.mjs` depuis `src/threats/taxonomy.ts`. Ne pas modifier à la main.',
  '',
  'Chaque incident reçoit une **qualification déduite** : famille principale et secondaires, confiance, gravité de référence de la famille, priorité de traitement (P1 à P4), justification et **récapitulatif rédigé**. Elle combine la classification et le nom de détection fournis par SentinelOne (indices observés) et les constats des règles locales (indices déduits). Elle ne remplace ni la sévérité de la source ni la qualification de l’analyste, et ne conclut jamais à un faux positif. Sans indice suffisant, l’incident est « non classé ».',
  '',
  '## Méthode',
  '',
  '- Indices de la source (classification, nom de détection) : poids 5 (3 pour les termes génériques de type « trojan »). Les libellés génériques « malware » / « malicious » ne désignent aucune famille.',
  '- Indices des règles : poids par règle et par famille (tableau ci-dessous).',
  `- Plafonds des familles génériques (indices présents dans presque toutes les chaînes d’attaque) : ${Object.entries(
    T.GENERIC_RULE_CAP
  )
    .map(([k, v]) => `${k} ≤ ${v}`)
    .join(', ')}.`,
  '- Famille principale : score le plus élevé (≥ 2) ; à égalité, la famille la plus grave.',
  '- Confiance : élevée si score ≥ 6 et écart ≥ 2 avec la suivante ; moyenne si score ≥ 3 ou indice de la source ; faible sinon.',
  '- Priorité : la plus forte entre la sévérité SentinelOne (observée) et la gravité de référence des familles retenues. P1 critique, P2 élevée, P3 moyenne, P4 faible ou informative.',
  '',
  '## Familles',
  '',
  '| Famille | Gravité de référence | Tactiques ATT&CK |',
  '|---|---|---|'
];
for (const x of T.FAMILIES)
  f.push(`| ${x.label} (\`${x.id}\`) | ${SEV[x.baseSeverity]} | ${x.mitreTactics.join(', ') || '—'} |`);
for (const x of T.FAMILIES)
  f.push(
    '',
    `### ${x.label}`,
    '',
    `**Définition.** ${x.definition}`,
    '',
    `**Fonctionnement.** ${x.howItWorks}`,
    '',
    '**Impacts possibles**',
    ...x.impacts.map((i) => `- ${i}`),
    '',
    '**Artefacts caractéristiques**',
    ...x.artefacts.map((i) => `- ${i}`),
    '',
    '**Éléments à vérifier**',
    ...x.toVerify.map((i) => `- ${i}`),
    '',
    '**Questions d’investigation**',
    ...x.questions.map((i) => `- ${i}`),
    '',
    `**Traitement.** ${x.handling}`
  );
const label = Object.fromEntries(T.FAMILIES.map((x) => [x.id, x.label]));
f.push(
  '',
  '## Contribution des règles aux familles',
  '',
  '| Règle | Titre | Familles (poids) |',
  '|---|---|---|'
);
for (const r of T.RULES)
  f.push(
    `| ${r.id} | ${r.title} | ${(T.RULE_SIGNALS[r.id] ?? []).map(([k, w]) => `${label[k]} (${w})`).join(', ')} |`
  );
const tactics = new Map();
for (const r of T.RULES)
  for (const m of r.mitre) {
    const tech = T.TECHNIQUES.find((t) => t.id === m);
    for (const ta of tech?.tactics ?? []) {
      if (!tactics.has(ta)) tactics.set(ta, new Set());
      tactics.get(ta).add(m);
    }
  }
f.push(
  '',
  `## Couverture ATT&CK par tactique (${T.ATTACK_VERSION})`,
  '',
  '| Tactique | Techniques couvertes par les règles |',
  '|---|---|'
);
const ORDER = [
  'Resource Development',
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Defense Evasion',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
  'Collection',
  'Command and Control',
  'Exfiltration',
  'Impact'
];
for (const ta of ORDER) f.push(`| ${ta} | ${[...(tactics.get(ta) ?? [])].sort().join(', ') || '—'} |`);
f.push(
  '',
  '## Limites',
  '',
  '- Aucune liste ne couvre toutes les menaces : de nouvelles techniques apparaissent en permanence. Un incident sans indice reconnu reste « non classé » plutôt que d’être rattaché arbitrairement.',
  '- Les règles reposent sur le texte disponible dans les exports (noms, chemins, lignes de commande, classification). Une donnée absente de l’export ne peut pas être analysée.',
  '- La tactique « Reconnaissance » (activité externe préalable à l’intrusion) est hors du périmètre d’un EDR de poste.',
  ''
);
writeFileSync('docs/THREAT_FAMILIES.md', f.join('\n'));
console.log(`docs/THREAT_FAMILIES.md : ${T.FAMILIES.length} familles, ${T.RULES.length} règles.`);

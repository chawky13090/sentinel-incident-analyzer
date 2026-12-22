# Rapport de tests

Exécution : 2026-12-22, poste de développement Linux (Parrot 7), Node.js 20.19.2, Chrome (système), Firefox (Playwright), LibreOffice, poppler-utils, python3-docx, python3-openpyxl. Commande : `npm run ci` — **code de sortie 0**.

Artefact testé : `dist/Sentinel_Incident_Analyzer.html` — SHA-256 `3146b6a6f8a8f0d16c7cef7d2d954929958e1a38b5bd731604f505f653ecc11c` (≈ 188 Kio). Build reproductible vérifié (deux builds → empreinte identique).

## Synthèse

| Étape | Outil | Résultat |
|---|---|---|
| Vérification de types (src + tests) | `tsc --noEmit` (strict) | OK, 0 erreur |
| Lint + SAST | ESLint + typescript-eslint + eslint-plugin-security | 0 erreur, 12 avertissements revus (heuristique regex, cf. SECURITY.md) |
| Formatage | Prettier | OK |
| Détection de secrets | `scripts/scan-secrets.mjs` | Aucun secret |
| Tests unitaires / intégration / sécurité / performance | Vitest | **88 / 88 réussis** (8 fichiers, dont 16 tests par propriétés) |
| Build | esbuild + `scripts/build.mjs` | OK |
| Vérification de l’artefact | `scripts/verify-dist.mjs` | **24 / 24 contrôles** (dont Trusted Types et balises script/style insensibles à la casse) |
| Licences | `scripts/check-licenses.mjs` | 180 paquets, toutes autorisées |
| SBOM | CycloneDX 1.5 | `dist/sbom.json`, `docs/sbom-dev.json` (175 composants dev) |
| Vulnérabilités des dépendances | `npm audit --audit-level=high` | 0 vulnérabilité |
| E2E | Playwright — Chrome + Firefox, ouverture `file://` | **18 / 18 réussis** (9 scénarios × 2 navigateurs, dont l’audit axe-core des thèmes cyber, sombre et clair) |
| Validation des exports | `scripts/validate-exports.py` | **45 / 45 contrôles** |

Couverture (hors `ui/` et `main.ts`, couverts par l’E2E) : instructions 86,4 %, branches 75,8 %, fonctions 88,7 %, lignes 88,0 % (seuils bloquants : 85 / 74 / 87 / 86). Composants critiques : parseurs 96 %, formats d’export 97 %, corrélation 99 %, sécurité 92 %.

## Détail des suites

| Fichier | Tests | Couvre |
|---|---|---|
| `tests/unit/parsers.test.ts` | 18 | CSV (séparateurs, guillemets, multilignes, limites), JSON/NDJSON, profondeur, encodages, classification, SHA-256, erreurs isolées |
| `tests/unit/normalization.test.ts` | 13 | Horodatages/fuseaux, validateurs IP/domaine/hash, aplatissement, association manuelle, doublons, fusion par Threat ID, PID ambigus, cycles, absence d’invention |
| `tests/integration/pipeline.test.ts` | 8 | Import multiple, rattachements, règles, récurrences, corrélations, MITRE, IOC, arbre, statistiques |
| `tests/integration/exports.test.ts` | 2 | Génération de tous les formats, absence de contenu actif, structure ZIP/CRC, neutralisation CSV |
| `tests/integration/store.test.ts` | 4 | Parcours de session : qualification, journal, sauvegarde, réimport, réinitialisation, isolement démo, limites, filtres chronologie |
| `tests/security/security.test.ts` | 23 | Pollution de prototype, fixtures malformées, injections CSV/XLSX/HTML/XML, anti-ReDoS, métadonnées des règles, pseudonymisation, AES-GCM, validation des dossiers |
| `tests/property/properties.test.ts` | 16 | Propriétés fast-check (400 cas par propriété, graine 20261222) : aller-retour CSV, absence d’exception, neutralisation CSV, pollution de prototype, profondeur JSON, SHA-256/CRC-32 vs références Node, ZIP, XML, caractères de contrôle et bidi, horodatages, IPv4, URL neutralisées |
| `tests/e2e/a11y.spec.ts` | 2 × 2 | axe-core WCAG 2.0/2.1/2.2 A et AA sur les 12 vues, thèmes clair et sombre |
| `tests/performance/volume.test.ts` | 4 | 1 000 / 10 000 / 25 000 incidents (cf. PERFORMANCE.md) |
| `tests/e2e/app.spec.ts` | 6 × 2 | Ouverture locale sans réseau ; CSP effective (fetch et script injecté bloqués) ; parcours complet import → recherche → chronologie → arbre (SVG/PNG) → qualification → PDF/DOCX/JSON/XLSX → export dossier → réinitialisation → réimport ; dossier chiffré (mauvaise/bonne phrase) ; données hostiles inertes ; clavier et thème |

## Validation des exports (outils tiers)

PDF (4 rapports) : ouverture `pdfinfo`, pas d’erreur de syntaxe, pagination présente, accents extraits, aucun contenu actif. DOCX (4) : CRC, aucune macro, aucune relation externe, ouverture python-docx, conversion LibreOffice. XLSX : CRC, aucune formule (XML et openpyxl), ouverture openpyxl (6 feuilles), conversion LibreOffice. Contrôle visuel des PDF rendus (mise en page des tableaux, arbre).

## Non testé

- **Microsoft Edge** (non disponible sous Linux dans cet environnement) — moteur Chromium identique à Chrome testé.
- **Microsoft Word / Excel** (non disponibles) — validé avec LibreOffice, python-docx, openpyxl.
- Exports SentinelOne **réels** (aucune donnée d’entreprise utilisée, par exigence).
- Lecteurs d’écran (NVDA, JAWS, Orca) : non testés. L’audit automatique axe-core et la navigation clavier le sont ; axe-core ne détecte qu’une partie des problèmes d’accessibilité.
- Vérification `eval` bloqué par la CSP : non testable via le protocole DevTools (qui contourne la CSP) ; couverte par l’absence de `unsafe-eval` et l’analyse statique du bundle.

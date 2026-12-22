# Composants tiers

## Embarqués dans l’artefact `Sentinel_Incident_Analyzer.html`

| Composant | Version | Licence | Usage |
|---|---|---|---|
| MITRE ATT&CK® Enterprise — sous-ensemble (39 techniques : ID, nom, tactiques) | v15 | [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) — reproduction et distribution autorisées avec mention de copyright | Référentiel local `src/mitre/attack-subset.ts` |

> © 2024 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

**Aucune bibliothèque JavaScript tierce n’est embarquée.** Les générateurs PDF, DOCX (WordprocessingML), XLSX (SpreadsheetML), ZIP (CRC-32, DEFLATE via l’API native `CompressionStream`) et SHA-256 sont implémentés dans le projet (`src/reporting/formats/`, `src/infrastructure/sha256.ts`) afin d’éliminer le risque de chaîne d’approvisionnement à l’exécution. Les polices PDF utilisées sont les 14 polices standard PDF (non embarquées). Le chiffrement repose uniquement sur Web Crypto (navigateur).

## Outils de développement (non distribués)

Inventaire complet et versions exactes : `package-lock.json` et `docs/sbom-dev.json` (CycloneDX). Principaux outils :

| Outil | Licence | Rôle |
|---|---|---|
| TypeScript | Apache-2.0 | Compilation, vérification de types |
| esbuild | MIT | Bundler (artefact unique) |
| Vitest, @vitest/coverage-v8 | MIT | Tests unitaires/intégration/sécurité/performance |
| Playwright | Apache-2.0 | Tests E2E Chrome/Firefox |
| ESLint, typescript-eslint, eslint-plugin-security | MIT / Apache-2.0 | Lint et SAST |
| Prettier | MIT | Formatage |
| @cyclonedx/cyclonedx-npm | Apache-2.0 | SBOM |

Licences transitives hors MIT/Apache/BSD/ISC acceptées après analyse : **MPL-2.0** (`lightningcss`, dépendance de Vite via Vitest — copyleft faible au niveau fichier, outil non modifié et non distribué), **CC-BY-3.0** (`spdx-exceptions`, données). `scripts/check-licenses.mjs` bloque toute autre licence.

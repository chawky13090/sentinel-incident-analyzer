# Architecture

## 1. Principes

- **Hexagonal / Clean Architecture allégée** : le domaine (`src/domain`) et les traitements métier sont des **fonctions pures** sans dépendance au DOM ; l’interface (`src/ui`) et les adaptateurs navigateur (`src/infrastructure`) sont en périphérie.
- **Pipeline déterministe** : `fichiers bruts → import (parsing + validation) → normalisation → incidents → règles / corrélation / IOC / MITRE / chronologie / statistiques`. Toute modification (qualification, association de champs, fuseau) **recalcule** l’analyse à partir des données brutes conservées ; les observations ne sont jamais modifiées.
- **Validation aux frontières de confiance** : fichiers importés, dossiers réimportés, paramètres utilisateur.
- **Séparation observation / annotation** : `Incident` (observé/déduit, avec provenance) et `Triage` (qualification manuelle, journalisée) sont deux structures distinctes.
- **KISS / YAGNI** : pas de framework UI ; un helper DOM sûr (`ui/dom.ts`) et des vues fonctionnelles suffisent et réduisent la surface d’attaque.

## 2. Modules

| Dossier | Responsabilité | Dépend de |
|---|---|---|
| `domain/` | Types métier immuables (`Fact`, `Incident`, `Triage`, `Ioc`…), versions | — |
| `security/` | Limites défensives, objets sans prototype, chiffrement Web Crypto, pseudonymisation | domain |
| `parsers/` | Décodage, CSV RFC 4180, JSON/NDJSON borné, classification de format, import (SHA-256) | security |
| `validators/` | Validation IP/domaines/hashes/PID sans regex coûteuse | — |
| `normalization/` | Aplatissement borné, table d’alias + association manuelle, horodatages, construction des incidents | parsers, validators |
| `detection-rules/` | Règles comportementales déclaratives documentées | domain |
| `correlation/` | Index inversés, proximité temporelle, récurrences | domain |
| `indicators/` | Extraction / déduplication des IOC, neutralisation des URL | validators |
| `mitre/` | Référentiel ATT&CK local versionné, correspondances | detection-rules |
| `investigation/` | Arbre de processus, chronologie, statistiques | domain |
| `reporting/` | Modèle documentaire neutre + rendus PDF/DOCX/XLSX/HTML/MD/TXT/CSV ; générateurs de rapports | tout le métier |
| `session/` | Qualification journalisée, dossier exportable (schéma `sia-case/1`) | security |
| `application/` | Orchestration (`analyze`), magasin d’état en mémoire (`Store`), données de démonstration | métier |
| `visualization/` | Graphiques SVG, arbre interactif, export SVG/PNG passif | ui/dom |
| `ui/` | Coquille, navigation, composants, vues | application |
| `infrastructure/` | SHA-256 (Web Crypto + repli JS), téléchargement Blob, presse-papiers | — |
| `i18n/` | Dictionnaire français (structure prête pour d’autres langues) | — |

Graphe de dépendances orienté vers le domaine ; aucune dépendance du métier vers `ui/`.

## 3. Flux de données

```text
[Fichiers utilisateur] --File API--> importFile() --(SourceFile, RawRecord[] sans prototype)--> Store (mémoire)
      Store --analyze()--> Analysis { incidents, findings, correlations, recurrences, iocs, mitre, timeline, stats }
      Analysis + Triage --buildReport()--> ReportDoc --render*()--> Blob --> téléchargement volontaire
      Store --makeCaseFile()--> JSON [--encryptText()--> AES-256-GCM] --> téléchargement volontaire
```

Aucun flux réseau. Aucun stockage persistant en clair : la sauvegarde automatique facultative (`session/autosave.ts`) n’écrit dans IndexedDB qu’une enveloppe AES-256-GCM, la clé non extractible restant en mémoire. Les seules sorties sont des téléchargements déclenchés par l’utilisateur et le presse-papiers (action explicite).

## 4. Choix techniques justifiés

| Choix | Justification | Alternatives écartées |
|---|---|---|
| TypeScript strict (`noUncheckedIndexedAccess`, `noImplicitAny`) | Typage rigoureux des modèles, détection statique | JavaScript non typé |
| esbuild (bundle IIFE) | Maintenu, rapide, déterministe, zéro configuration de plugins | Webpack/Vite (plus de dépendances) |
| Pas de framework UI | Surface d’attaque minimale, aucune dépendance runtime, CSP stricte simple | React/Vue (dépendances, risques `dangerouslySetInnerHTML`) |
| Générateurs PDF/DOCX/XLSX internes | Zéro dépendance runtime, auditabilité totale (~600 lignes), contenu passif garanti | jsPDF, docx, SheetJS (taille, historique CVE, licences, audit) |
| DEFLATE via `CompressionStream` | API native du navigateur ; repli « stored » valide | pako/fflate (dépendance) |
| Web Crypto (PBKDF2 + AES-GCM) | Primitives natives auditées ; aucun algorithme propriétaire | Bibliothèques crypto JS |
| Pas de Web Worker | Un worker en `file://` exigerait `worker-src blob:` et se heurte aux politiques d’origine `null` selon les navigateurs ; traitement par lots avec cession de la main (`setTimeout`) et annulation | Worker blob (CSP élargie) |
| CSP par empreintes générée au build | Interdit tout script non prévu sans `unsafe-inline` | Nonces (impossibles sans serveur) |

## 5. Build et artefact

`scripts/build.mjs` : bundle → échappement `</script` → calcul des empreintes SHA-256 (script, style) → injection dans `scripts/template.html` avec la CSP → `dist/Sentinel_Incident_Analyzer.html` + `SHA256SUMS.txt`. Build reproductible (pas d’horodatage, versions verrouillées) : deux builds successifs produisent la même empreinte.

## 6. Extensibilité

- **Nouveau format** : ajouter une classification dans `parsers/importer.ts` et, si besoin, des alias dans `normalization/field-map.ts`. Les champs inconnus restent consultables (onglet « Données brutes »).
- **Nouvelle règle** : objet `DetectionRule` dans `detection-rules/rules.ts` (cf. `docs/DETECTION_RULES.md`).
- **Nouvelle langue** : dictionnaire de même forme que `i18n/fr.ts`.
- **Nouveau rapport** : fonction produisant un `ReportDoc` ; tous les formats de rendu sont alors disponibles.

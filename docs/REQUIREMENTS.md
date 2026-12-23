# Exigences et feuille de route

## Environnement de développement constaté

Linux (Parrot 7), Node.js 20.19, npm 9 (Debian), Chrome et Firefox installés, LibreOffice et poppler disponibles, accès réseau pour l’installation des outils de développement uniquement. Microsoft Edge non disponible (non testé).

## Feuille de route (jalons vérifiables)

| Phase | Jalon | Vérification | État |
|---|---|---|---|
| 0 | Environnement, exigences, modèle de menace, architecture | `THREAT_MODEL.md`, `ARCHITECTURE.md` | Fait |
| 1 | Dépôt, TypeScript strict, ESLint sécurité, Prettier, Vitest | `npm run typecheck && npm run lint` | Fait |
| 2 | Parsing sécurisé (CSV, JSON, encodages, limites) | `tests/unit/parsers` | Fait |
| 3 | Normalisation, incidents, provenance, doublons | `tests/unit/normalization` | Fait |
| 4 | Règles, corrélation, IOC, MITRE, chronologie, statistiques | `tests/integration/pipeline` | Fait |
| 5 | Générateurs PDF/DOCX/XLSX/HTML/MD/TXT/CSV | `tests/integration/exports`, `validate-exports.py` | Fait |
| 6 | Interface, session, chiffrement | E2E Playwright | Fait |
| 7 | Build HTML unique, CSP par empreintes, vérification | `verify-dist` | Fait |
| 8 | Revue sécurité, performances, documentation, SBOM | `docs/SECURITY_VALIDATION.md` | Fait |
| Évolutions envisagées | Worker de traitement si la politique navigateur le permet ; nouveaux adaptateurs de format validés sur exports réels ; langue anglaise ; extension du référentiel ATT&CK | — | À planifier |

## Exigences fonctionnelles (EF)

| ID | Exigence | Implémentation |
|---|---|---|
| EF-01 | Import multi-fichiers JSON/CSV/TXT/Indicators/Kill/Quarantine | `parsers/importer.ts`, vue Importation |
| EF-02 | Détection format, encodage, séparateur ; multilignes, guillemets, JSON imbriqué | `parsers/` |
| EF-03 | Horodatages normalisés UTC, fuseau configurable, source conservée | `normalization/time.ts` |
| EF-04 | Doublons signalés, données incomplètes signalées | `build-incidents.ts` |
| EF-05 | Association manuelle des champs | vue Importation |
| EF-06 | Données brutes et provenance préservées, SHA-256 des sources | `RawRecord`, `Provenance` |
| EF-07 | Erreurs d’import isolées par fichier | `importFile` |
| EF-08 | Tableau de bord calculé sur données réelles ; démonstration isolée et signalée | `investigation/stats.ts`, bannière démo, mélange interdit |
| EF-09 | Investigation détaillée (tous champs listés au cahier des charges, si présents) | vue Incident |
| EF-10 | Nature de l’information (observé, déduit, hypothèse, corrélation, indisponible, manuel) | `Fact.certainty`, badges |
| EF-11 | Analyse comportementale à règles documentées | `detection-rules/` |
| EF-12 | Module Agents IA | onglet Agent IA, vue Agents IA |
| EF-13 | Arbre de processus interactif sans reconstruction artificielle, export SVG/PNG | `investigation/process-tree.ts`, `visualization/tree-view.ts` |
| EF-14 | Chronologie filtrable (période, utilisateur, poste, sévérité, incident) | vue Chronologie |
| EF-15 | Corrélation justifiée, récurrences, pas de fusion | `correlation/engine.ts` |
| EF-16 | IOC : recherche, filtre, déduplication, comptage, provenance, copie, export CSV/JSON, URL inactives | vue IOC |
| EF-17 | MITRE local versionné, origine distinguée, validation manuelle | `mitre/` |
| EF-18 | Qualification (7 statuts), commentaires, notes, impact, conclusion, actions, recommandations, Jira, date ; filtre/recherche | onglet Qualification, liste |
| EF-19 | Rapports technique/managérial/récurrence/périodique, Jira, communication, synthèse infra | `reporting/builders.ts` |
| EF-20 | Exports PDF, DOCX, XLSX, CSV, JSON, TXT, MD, HTML, PNG, SVG | `reporting/formats/`, vues |
| EF-21 | Personnalisation et aperçu modifiable | vue Rapports |
| EF-22 | Session : effacement, export/réimport volontaire, chiffrement facultatif | vue Session |
| EF-23 | Thème clair/sombre, recherche globale, navigation clavier | `ui/app.ts` |

## Exigences non fonctionnelles (ENF)

| ID | Exigence | Vérification |
|---|---|---|
| ENF-01 | Fichier HTML unique autonome, ouverture `file://` sans serveur | E2E |
| ENF-02 | Aucune installation, aucun privilège, aucun runtime | conception |
| ENF-03 | Aucune connexion réseau / télémétrie / CDN | E2E, `verify-dist` |
| ENF-04 | Aucun stockage persistant en clair ; sauvegarde automatique uniquement chiffrée, sur activation explicite | `verify-dist`, `tests/integration/autosave.test.ts` |
| ENF-05 | CSP restrictive testée | E2E, `verify-dist` |
| ENF-06 | Données importées traitées comme non fiables | tests sécurité |
| ENF-07 | Accessibilité clavier, contrastes, responsive | E2E clavier, CSS (thèmes, ≤ 900 px) |
| ENF-08 | Performances mesurées et documentées | `docs/PERFORMANCE.md` |
| ENF-09 | Maintenabilité (modules, TS strict, lint, tests) | CI |
| ENF-10 | Chaîne d’approvisionnement maîtrisée (SBOM, licences, audit) | CI |

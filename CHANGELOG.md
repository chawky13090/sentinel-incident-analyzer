# Journal des versions

Format inspiré de *Keep a Changelog* ; versionnage sémantique.

## [Non publié]

### Sécurité
- Trusted Types imposés par la CSP (`require-trusted-types-for 'script'`, aucune politique autorisée) : les puits DOM dangereux sont refusés par le navigateur.

## [1.0.0] — 2026-12-22

### Ajouté
- Artefact unique `Sentinel_Incident_Analyzer.html` (≈ 188 Kio), hors ligne, CSP par empreintes.
- Import multi-fichiers JSON/NDJSON/CSV/TXT, Indicators, Kill Report, Quarantine Report ; détection d’encodage et de séparateur ; SHA-256 des sources ; association manuelle des champs.
- Investigation détaillée avec nature et provenance de chaque information ; arbre de processus interactif (zoom, déplacement, sélection, export SVG/PNG) ; chronologie filtrable.
- 13 règles comportementales passives documentées ; module Agents IA.
- Corrélation (8 critères) et détection des récurrences sans fusion.
- Gestion des IOC (export CSV/JSON) ; MITRE ATT&CK local (sous-ensemble v15) avec validation manuelle.
- Qualification manuelle journalisée.
- Rapports technique, managérial, récurrence, périodique ; contenus Jira, message collaborateur, synthèse infrastructure ; exports PDF, DOCX, XLSX, CSV, JSON, TXT, Markdown, HTML imprimable.
- Dossier d’investigation exportable/réimportable, chiffrement AES-256-GCM facultatif.
- Mode démonstration synthétique, thèmes clair/sombre, interface en français.
- Chaîne DevSecOps : typecheck, ESLint + plugin sécurité, Prettier, Vitest (72 tests), Playwright (Chrome, Firefox), vérification d’artefact, licences, secrets, `npm audit`, SBOM CycloneDX, validation des exports par LibreOffice/poppler/python-docx/openpyxl.

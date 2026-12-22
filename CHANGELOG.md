# Journal des versions

Format inspiré de *Keep a Changelog* ; versionnage sémantique.

## [Non publié]

### Ajouté — Classification des menaces
- 35 nouvelles règles (SIA-R014 à SIA-R048) : reconnaissance, AD, Kerberos, SAM/NTDS, vol de navigateurs, élévation de privilèges, persistance Windows/Unix, neutralisation des défenses, effacement de journaux, injection/AMSI, LOLBins, shell inversé, web shell, mouvement latéral, RMM, tunnels, C2, exfiltration, collecte, rançongiciel, wiper, mineur, PUP, outils offensifs, ver.
- Référentiel MITRE ATT&CK local étendu à 135 techniques ; 13 tactiques couvertes.
- Taxonomie de 21 familles de menaces, chacune avec définition, fonctionnement, impacts, artefacts, vérifications, questions et traitement.
- Qualification déduite par incident (famille, confiance, gravité estimée, priorité P1–P4, justification) et récapitulatif rédigé.
- Vue « Menaces », onglet « Menace », colonnes Priorité/Menace, section dédiée dans les rapports, feuille XLSX « Menaces ».
- 10 scénarios de démonstration synthétiques supplémentaires ; docs/THREAT_FAMILIES.md généré.

### Sécurité
- Trusted Types imposés par la CSP (`require-trusted-types-for 'script'`, aucune politique autorisée) : les puits DOM dangereux sont refusés par le navigateur.

### Qualité et tests
- Tests par propriétés (fast-check, graine fixe) : aller-retour CSV RFC 4180, neutralisation des formules, pollution de prototype, profondeur JSON, SHA-256 et CRC-32 comparés aux implémentations de référence, ZIP, échappement XML, horodatages, extraction d’IOC.
- Audit d’accessibilité axe-core (WCAG 2.2 AA) des 12 vues, thèmes clair et sombre, Chrome et Firefox ; corrections des noms accessibles, du contraste et du défilement clavier.
- Seuils de couverture bloquants dans la CI.

### Chaîne d’approvisionnement
- CI durcie : actions épinglées par SHA, permissions minimales par job, identifiants non persistés, délai maximal, contrôle du build reproductible.
- Attestation de provenance SLSA (Sigstore) et analyse CodeQL `security-extended` (actives si le dépôt est public ou avec l’offre GitHub adéquate).
- Dependabot (npm et actions GitHub), sans fusion automatique.

### Interface
- Thème **Cyber** par défaut (grille, néons, coins biseautés « HUD », typographie technique), en CSS seul ; thèmes sombre et clair conservés.
- Emblème vectoriel original (pneu en pistes de circuit et bouclier) ; marque d’entreprise facultative injectée au build local (`BRAND_NAME`, `BRAND_LOGO`), validée et jamais versionnée.
- Barres de sévérité colorées par niveau ; arbre de processus aux couleurs du thème ; menu latéral fixe au défilement.

### Performances
- Analyse de 25 000 incidents ≈ 30 % plus rapide (construction des incidents 2,2 s → 0,95 s) ; export XLSX 3,7 s → 2,9 s. Mesures et méthode : `docs/PERFORMANCE.md`.

### Corrigé
- Suppression des marques bidirectionnelles implicites U+061C, U+200E, U+200F (liste « Trojan Source ») dans les noms de fichiers affichés, détectée par fuzzing.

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

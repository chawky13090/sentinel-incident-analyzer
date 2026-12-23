# Rapport de validation sécurité

Date : 2026-12-22 — version 1.0.0 — artefact SHA-256 `3146b6a6f8a8f0d16c7cef7d2d954929958e1a38b5bd731604f505f653ecc11c`.

> Revue interne réalisée par l’équipe projet. **Ne constitue ni une certification, ni un audit indépendant, ni une autorisation de déploiement.**

## Périmètre analysé

Code source `src/` (≈ 8 800 lignes TypeScript après formatage ; ≈ 1 100 lignes de tests), scripts de build, artefact HTML, dépendances de développement, documents exportés.

## Résultats

| Contrôle | Méthode | Résultat |
|---|---|---|
| Connexions réseau | Analyse statique du bundle (`verify-dist`) + observation des requêtes (Playwright, Chrome et Firefox) sur un parcours complet | Aucune requête hors `file://`/`blob:` |
| CSP | Contrôle des directives et empreintes ; test d’efficacité (fetch, script injecté) | Effective ; pas d’`unsafe-*` |
| XSS / HTML / SVG | Fixtures `xss_payloads.json`, `remote_resources.json` ; recherche de `innerHTML`/`insertAdjacentHTML`/`document.write` | Contenu inerte ; aucun puits dangereux dans le bundle |
| Pollution de prototype | Fixtures et tests unitaires | Sans effet |
| DoS (taille, profondeur, regex) | Fixtures `deep.json` (5 000 niveaux), entrées adverses 50 000 caractères, volumes 25 000 incidents | Erreurs contrôlées ; coûts bornés |
| Encodages invalides / binaires / fichiers tronqués | Fixtures | Erreurs contrôlées, autres fichiers non affectés |
| Injection CSV/XLSX | Tests + openpyxl | Neutralisée (CSV), absente (XLSX) |
| Contenu actif dans PDF/DOCX/HTML | Recherche de marqueurs, analyse des relations OOXML | Aucun |
| Stockage persistant | Analyse statique | IndexedDB limité au module de sauvegarde chiffrée ; aucun autre |
| Cryptographie | Revue de conception, tests (aller-retour, mauvaise clé, altération, paramètres hostiles) | Conforme à la conception documentée |
| Dépendances | `npm audit`, licences, SBOM | 0 vulnérabilité ; licences autorisées ; 0 dépendance runtime |
| Secrets | Scan | Aucun |

## Vulnérabilités

**Aucune vulnérabilité critique ou élevée connue non traitée** dans le périmètre analysé.

Constats corrigés pendant le développement :
- Validation : la règle d’accès aux identifiants ne détectait pas `comsvcs.dll MiniDump` sans mention de LSASS → règle corrigée et testée.
- Supply chain : Vitest 3.x embarquait des dépendances vulnérables (`tinypool` critique) → mise à jour en 4.1.12, 0 vulnérabilité.
- Intégrité : le formateur de code modifiait le gabarit HTML et invalidait les empreintes CSP → gabarit exclu du formatage ; `verify-dist` détecte toute divergence.
- DoS de sortie : export XLSX non compressé (160 Mo pour 25 000 incidents) → compression DEFLATE native (7,8 Mo).

## Risques résiduels (acceptation requise par la DSI)

Voir `THREAT_MODEL.md` : T6 (diffusion de données personnelles — dépend de l’analyste), T8 (blocage temporaire de l’interface au-delà de ~25 000 incidents), T11 (auteur déclaratif du journal), T12 (distribution du fichier — signature recommandée), T15 (correspondances de champs à valider sur exports réels), et `LIMITATIONS.md`.

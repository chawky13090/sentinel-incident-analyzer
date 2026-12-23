# Guide de validation DSI

Ce guide permet à la DSI / RSSI de vérifier indépendamment l’outil avant toute décision de déploiement. **La validation interne du projet ne constitue pas une autorisation de déploiement.**

## 1. Intégrité et provenance
- [ ] Recalculer l’empreinte SHA-256 de `Sentinel_Incident_Analyzer.html` et la comparer à `SHA256SUMS.txt`.
- [ ] Reconstruire depuis les sources (`npm ci --legacy-peer-deps && npm run build`) et vérifier l’**égalité d’empreinte** (build reproductible).
- [ ] Examiner `dist/sbom.json` (aucune dépendance d’exécution) et `docs/sbom-dev.json`.

## 2. Contrôle statique de l’artefact
- [ ] `node scripts/verify-dist.mjs` : 24 contrôles (CSP, empreintes, absence de réseau, stockage, eval, ressources distantes).
- [ ] Inspection manuelle : la balise `<meta http-equiv="Content-Security-Policy">` est la première du `<head>` ; `default-src 'none'`, `connect-src 'none'`, pas de `unsafe-*`.

## 3. Comportement dynamique (poste de test isolé)
- [ ] Ouvrir le fichier dans Edge, Chrome, Firefox **avec les politiques de l’entreprise** ; F12 → onglet Réseau : seule la ressource `file://` initiale doit apparaître, y compris après import, rapports et exports.
- [ ] Console : aucune violation CSP en usage normal.
- [ ] Application → Stockage : LocalStorage, SessionStorage, Cookies, Cache, Service Workers **vides** après usage. IndexedDB : vide si la sauvegarde automatique n’est pas activée ; sinon, une seule entrée `sentinel-incident-analyzer/autosave` contenant uniquement une enveloppe chiffrée `SIA-ENC1` (aucune donnée en clair). « Effacer la session et sa sauvegarde » la supprime.
- [ ] Vérifier que l’EDR ne signale pas l’ouverture du fichier (aucun processus enfant, aucun accès hors du navigateur).
- [ ] Importer `fixtures/malformed/*` : erreurs contrôlées, aucune exécution (`xss_payloads.json` affiché comme texte).

## 4. Tests automatisés
- [ ] `npm run ci` : typecheck, lint, format, secrets, 88 tests dont 16 par propriétés, seuils de couverture, build, vérification, licences, SBOM, `npm audit`, 16 tests E2E (Chrome + Firefox, dont audit d’accessibilité axe-core), validation des exports par LibreOffice/poppler/python-docx/openpyxl.

## 5. Exports
- [ ] Ouvrir les documents de `docs/examples/` (ou régénérés) dans Microsoft Word / Excel / lecteur PDF de l’entreprise (non disponibles dans l’environnement de développement : validés avec LibreOffice, python-docx, openpyxl, poppler).
- [ ] Vérifier l’absence de macros, de liens externes et de contenu actif (les analyseurs de contenu de l’entreprise peuvent être utilisés).

## 6. Conformité et organisation
- [ ] Revue `THREAT_MODEL.md` et `docs/COMPLIANCE_MATRIX.md` ; risques résiduels acceptés formellement.
- [ ] Analyse d’impact RGPD si nécessaire (données personnelles des collaborateurs traitées localement ; exports pseudonymisés par défaut).
- [ ] Définir : canal de distribution, signature du fichier, règles de conservation des rapports et dossiers, procédure de mise à jour/rollback (`BUILD_RELEASE.md`).
- [ ] Valider les correspondances de champs sur un export réel anonymisé (`LIMITATIONS.md` L1).

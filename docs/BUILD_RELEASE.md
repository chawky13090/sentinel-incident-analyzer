# Compilation, publication, vérification, mise à jour et rollback

## Compilation (poste de développement)

```bash
npm ci --legacy-peer-deps
npx playwright install firefox
npm run ci            # échoue au premier contrôle en erreur
```

Produit : `dist/Sentinel_Incident_Analyzer.html`, `dist/SHA256SUMS.txt`, `dist/sbom.json` (+ `docs/sbom-dev.json`).

Reproductibilité : versions exactes (`package.json`, `package-lock.json`), aucun horodatage dans l’artefact ; deux builds successifs donnent la même empreinte (vérifié). Variable `SOURCE_DATE_EPOCH` prise en compte pour l’horodatage de la SBOM.

## Publication d’une version

1. Incrémenter `version` (`package.json`) et `APP_VERSION` (`src/domain/version.ts`) ; compléter `CHANGELOG.md`.
2. `npm run ci` sans erreur ; consigner la sortie dans `docs/TEST_REPORT.md`.
3. Archiver `dist/` sous `releases/<version>/` (dépôt interne de la DSI) avec la SBOM.
4. Recommandé : signer `SHA256SUMS.txt` avec l’outil de signature de l’entreprise (une empreinte n’est pas une signature).
5. Aucune publication vers un service externe sans décision explicite.

## Vérification d’intégrité (poste utilisateur ou DSI)

PowerShell :
```powershell
(Get-FileHash .\Sentinel_Incident_Analyzer.html -Algorithm SHA256).Hash.ToLower()
```
Linux/macOS : `sha256sum Sentinel_Incident_Analyzer.html` — comparer à la ligne correspondante de `SHA256SUMS.txt` obtenu par un canal de confiance.

Provenance SLSA (artefact produit par la CI GitHub) : chaque build de `main` est attesté (Sigstore, format SLSA provenance v1) pour le fichier HTML et la SBOM. Vérification :
```bash
gh attestation verify Sentinel_Incident_Analyzer.html -R chawky13090/sentinel-incident-analyzer
```
(GitHub CLI ≥ 2.49 ; à défaut : `gh api repos/chawky13090/sentinel-incident-analyzer/attestations/sha256:<empreinte>`). L’attestation prouve que le fichier a été produit par le workflow `ci.yml` de ce dépôt à partir d’un commit donné ; elle ne remplace pas la revue du code. Le build étant reproductible, l’empreinte attestée est identique à celle d’un build local.

Vérification approfondie (DSI) : `node scripts/verify-dist.mjs` contrôle la CSP, les empreintes des scripts/styles inline, l’absence d’API réseau, de stockage, d’`eval` et de ressources distantes.

## Mise à jour

Remplacer le fichier HTML par la nouvelle version vérifiée. Aucune donnée n’étant persistée, aucune migration n’est nécessaire. Les dossiers `sia-case/1` restent réimportables ; un changement de schéma sera annoncé dans le CHANGELOG avec un convertisseur.

## Rollback

Redéployer le fichier HTML de la version précédente archivée (et vérifier son empreinte). Les dossiers exportés par une version plus récente restent lisibles tant que le schéma est identique ; sinon, la réimportation est refusée explicitement (« Schéma de dossier non reconnu »).

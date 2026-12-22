# Contribuer

## Environnement

- Node.js ≥ 20 ; `npm ci --legacy-peer-deps` (le fichier `.npmrc` active l’option : le npm 9 fourni par Debian échoue sinon sur la résolution des pairs — `Cannot read properties of null (reading 'edgesOut')`).
- `npx playwright install firefox` pour les tests E2E Firefox ; Chrome système utilisé pour le projet `chrome`.
- Validation des exports : LibreOffice, poppler-utils, python3-docx, python3-openpyxl.

## Règles

1. **Aucune dépendance d’exécution** ne doit être ajoutée sans revue sécurité, mise à jour de `THIRD_PARTY_NOTICES.md` et de la SBOM.
2. **Jamais** d’`innerHTML`, `eval`, `Function`, stockage persistant, API réseau (bloqués par ESLint et `verify-dist`).
3. Toute donnée importée est non fiable : valider, borner, conserver la provenance, ne rien inventer.
4. Distinguer observé / déduit / corrélation / hypothèse / manuel / indisponible.
5. Toute règle ou correspondance de champ ajoutée doit être documentée et testée (cas positif + négatif).
6. Données de test **exclusivement synthétiques** (domaines `.test`/`.example`, IP RFC 5737/3849).
7. Avant toute fusion : `npm run ci` doit réussir.

## Style

TypeScript strict, Prettier (`npm run format`), fonctions courtes et pures pour le métier, commentaires utiles uniquement, messages et interface en français.

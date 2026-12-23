# Sécurité

## Signalement

Signaler toute vulnérabilité **en privé** via l’onglet *Security → Report a vulnerability* du dépôt GitHub (signalement privé activé), ou par le canal interne prévu par la DSI. Ne pas ouvrir de ticket public. Joindre : version (`v` dans l’en-tête), navigateur, fichier de reproduction **synthétique** (jamais de données réelles).

## Contrôles en place

| Domaine | Contrôle | Implémentation | Test |
|---|---|---|---|
| Réseau | Aucune API réseau dans le bundle ; CSP `connect-src 'none'`, `default-src 'none'` | `scripts/build.mjs`, `scripts/verify-dist.mjs` | E2E « ouverture locale », « CSP bloque » (Chrome, Firefox) |
| Exécution de code | Pas d’`eval`/`Function` ; scripts autorisés uniquement par empreinte SHA-256 ; pas d’`unsafe-inline`/`unsafe-eval` | build + lint (`no-eval`, `no-new-func`) | `verify-dist`, E2E injection de script bloquée |
| XSS / injection DOM | Aucune écriture `innerHTML` ; `textContent` via `ui/dom.ts` ; attributs `on*`, `style`, URL non autorisées rejetés | `ui/dom.ts`, règle ESLint `no-restricted-properties` | E2E « données hostiles inertes », `verify-dist` |
| Trusted Types | `require-trusted-types-for 'script'` + `trusted-types 'none'` : toute affectation à un puits DOM dangereux (`innerHTML`, `script.textContent`, `insertAdjacentHTML`…) est refusée par le navigateur, même si une régression de code l’introduisait (Chromium/Edge ; Firefox applique la CSP seule) | `scripts/build.mjs` | E2E « CSP bloque », `verify-dist` |
| SVG | Construit par `createElementNS` ; export nettoyé (scripts, `foreignObject`, `href`, `on*` retirés) | `visualization/tree-view.ts` | E2E export SVG |
| Pollution de prototype | Objets `Object.create(null)` ; clés `__proto__`/`constructor`/`prototype` écartées (JSON, CSV, dossiers) | `security/safe-object.ts`, `parsers/json.ts` | `tests/security` |
| Déni de service | Limites taille fichier / nombre de fichiers / enregistrements / colonnes / profondeur JSON (pré-balayage avant `JSON.parse`) / longueur de champ / champs aplatis ; regex bornées sur 8 192 caractères | `security/limits.ts` | tests anti-ReDoS, fixture `deep.json`, performances |
| Entrées non fiables | Décodage strict UTF-8 avec repli signalé ; caractères de contrôle et bidi neutralisés dans les noms de fichiers ; contenu binaire refusé | `parsers/` | `tests/unit/parsers`, fixtures malformées |
| Dossiers réimportés | Validation de schéma champ par champ, listes fermées (statuts, types, champs canoniques) | `session/case-file.ts` | `tests/security` |
| Export CSV | Neutralisation des formules (`= + - @ \t \r \| %` → préfixe `'`) | `reporting/formats/text.ts` | `tests/security` |
| Export XLSX | Toutes les chaînes en `inlineStr`, aucune formule, XML échappé | `reporting/formats/xlsx.ts` | `tests/security`, `validate-exports.py` (openpyxl) |
| Export PDF/DOCX/HTML | Aucun JavaScript, action, lien, relation externe, macro ; HTML exporté avec CSP `default-src 'none'` et sans script | `reporting/formats/` | `tests/integration/exports`, `validate-exports.py` |
| Confidentialité | Mémoire uniquement par défaut ; sauvegarde automatique **facultative et chiffrée** (AES-256-GCM, PBKDF2-SHA-256 600 000 it.) dans IndexedDB, seule exception ; aucun Storage/cookie/Service Worker ; pseudonymisation des exports ; noms de fichiers neutres | `application/store.ts`, `session/autosave.ts`, `security/privacy.ts` | `verify-dist`, tests confidentialité |
| Chiffrement des dossiers | PBKDF2-HMAC-SHA-256 600 000 itérations, sel 128 bits, AES-256-GCM, IV 96 bits aléatoire ; refus si Web Crypto absent ; bornes sur les paramètres lus | `security/crypto.ts` | `tests/security`, E2E dossier chiffré |
| Intégrité | SHA-256 des fichiers sources, des dossiers exportés (fichier `.sha256`) et de l’artefact (`SHA256SUMS.txt`) | `infrastructure/sha256.ts` | tests import |
| Chaîne CI | Actions épinglées par SHA, permissions minimales, CodeQL `security-extended` (0 alerte ouverte), détection et blocage des secrets à l’envoi (GitHub), Dependabot, attestation de provenance SLSA, branche `main` protégée contre la réécriture et la suppression | `.github/` | runs CI |
| Chaîne d’approvisionnement | Zéro dépendance runtime ; versions exactes ; lockfile ; `npm audit` ; licences ; SBOM CycloneDX ; détection de secrets | `scripts/` | `npm run ci` |

## Limites de la CSP en balise `<meta>`

La CSP est délivrée par `<meta http-equiv>` (pas de serveur). Les directives `frame-ancestors`, `report-uri`/`report-to` et `sandbox` **ne sont pas prises en compte** dans une balise meta : elles ne sont donc pas revendiquées. Le risque d’intégration dans un cadre est sans objet en `file://`. La CSP s’applique après l’analyse de la balise meta : elle est placée en tête du `<head>`, avant tout script et style.

## Ce que l’outil ne garantit pas

- L’effacement physique de la mémoire ou l’absence de traces laissées par le navigateur/OS (fichiers téléchargés, mémoire d’échange, vidages de plantage).
- L’authenticité des données importées : une empreinte SHA-256 prouve l’identité d’un contenu, pas son origine (ce n’est pas une signature).
- La protection contre un poste compromis ou une extension de navigateur malveillante ayant accès à la page.
- L’exhaustivité de la neutralisation CSV : la valeur affichée est modifiée (préfixe `'`) ; utiliser l’export JSON pour les preuves exactes.

## Revue des avertissements ESLint de sécurité

`security/detect-unsafe-regex` signale 11 expressions (heuristique). Chacune a été revue : aucune ne comporte de quantificateurs imbriqués sur un même motif ambigu ; toutes opèrent sur des entrées tronquées (≤ 64 caractères pour les horodatages, ≤ 8 192 ou 16 384 ailleurs). Les tests `tests/security` « coût borné » mesurent le temps sur des entrées adverses (bornes de test : 5 s et 3 s, larges car un ReDoS est exponentiel ; mesures réelles ≪ 1 s).

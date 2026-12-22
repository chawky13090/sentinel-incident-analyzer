# Matrice de traçabilité (exigences → contrôles → tests)

Référentiels : OWASP ASVS 5.0 (chapitres applicables à une application cliente sans serveur), OWASP Top 10 2021, NIST SP 800-218 (SSDF), recommandations ANSSI (développement sécurisé, minimisation). **Il s’agit d’une auto-évaluation : aucune certification ni conformité complète n’est revendiquée.** Les exigences ASVS relatives à l’authentification, aux sessions serveur, aux API et au stockage serveur sont **non applicables** (application locale sans serveur ni compte).

| Exigence | Référence | Contrôle | Test / preuve |
|---|---|---|---|
| Validation de toutes les entrées | ASVS V1 (encodage/assainissement), V2 (validation) ; Top10 A03 | Parseurs bornés, validation de schéma des dossiers, validateurs dédiés | `tests/unit/parsers`, `tests/security` |
| Encodage de sortie contextuel, pas d’injection DOM | ASVS V1 / V3 (sécurité frontend) ; A03 | `textContent`, `ui/dom.ts`, ESLint, XML/HTML/Markdown échappés | E2E données hostiles, `tests/security` |
| CSP restrictive | ASVS V3 (en-têtes et CSP navigateur) | CSP par empreintes, `default-src 'none'` | `verify-dist`, E2E CSP |
| Pas d’évaluation dynamique | ASVS V1/V15 (code sûr) | Aucun `eval`/`Function` | ESLint, `verify-dist` |
| Désérialisation sûre / pollution de prototype | ASVS V1/V15 ; A08 | Objets sans prototype, clés interdites | `tests/security` |
| Protection contre le DoS applicatif | ASVS V2 (logique métier, limites) | Limites, regex bornées | anti-ReDoS, fixtures, performances |
| Fichiers non fiables | ASVS V5 (fichiers) | Taille, binaire refusé, nom neutralisé, aucun stockage | `tests/unit/parsers` |
| Exports sans injection de formules | ASVS V1/V5 ; OWASP CSV Injection | Préfixe `'`, `inlineStr` | `tests/security`, openpyxl |
| Cryptographie standard | ASVS V11 ; ANSSI (mécanismes cryptographiques) | PBKDF2-SHA-256 600k, AES-256-GCM, aléa Web Crypto, pas de repli | `tests/security`, E2E |
| Protection des données | ASVS V14 ; RGPD (minimisation) | Mémoire seule, pseudonymisation par défaut, noms neutres | `verify-dist`, tests confidentialité |
| Absence de communications | ASVS V12/V14 | Aucune API réseau, `connect-src 'none'` | E2E réseau |
| Journalisation des décisions | ASVS V16 (journalisation) | Historique de qualification horodaté | `tests/integration/store` |
| Gestion d’erreurs contrôlée | ASVS V16 | Erreurs par fichier, messages sans pile, interception globale | tests import |
| Dépendances maîtrisées | ASVS V15 ; A06 ; SSDF PW.4, PS.3 | Zéro dépendance runtime, lockfile, audit, licences, SBOM | `npm run ci` |
| Intégrité de l’artefact | SSDF PS.2, PS.3 ; A08 | SHA256SUMS, build reproductible | `verify-dist`, double build |
| Modélisation des menaces | SSDF PW.1 | `THREAT_MODEL.md` (STRIDE) | revue |
| Revue et analyse du code | SSDF PW.7 | ESLint + plugin sécurité, TypeScript strict | CI |
| Tests de sécurité | SSDF PW.8 | Tests sécurité + E2E | `docs/TEST_REPORT.md` |
| Configuration sûre par défaut | SSDF PW.9 | Données personnelles exclues des rapports, chiffrement coché par défaut | revue |
| Protection des secrets | SSDF PS.1 | Aucun secret ; scan | `npm run secrets` |
| Gestion des vulnérabilités | SSDF RV.1–RV.3 | `SECURITY.md` (signalement), `npm audit` | CI |
| Qualité des conclusions | Exigence métier | Nature de l’information, pas de conclusion automatique | revue, tests |

# Sentinel Incident Analyzer

Outil SOC **autonome, hors ligne et passif** d’aide à l’investigation des incidents issus d’exports **SentinelOne**.
Il se présente sous la forme d’un **unique fichier HTML** (`dist/Sentinel_Incident_Analyzer.html`) ouvert localement dans un navigateur : aucune installation, aucun droit administrateur, aucun serveur, aucune connexion réseau, aucune télémétrie. Rien n’est stocké sans action de l’analyste : la sauvegarde automatique est facultative, activée par une phrase de passe, et n’écrit que des données chiffrées (AES-256-GCM) dans le navigateur.

> Outil complémentaire : il ne remplace pas la console SentinelOne, n’interagit jamais avec l’EDR et ne modifie aucun poste. La validation interne décrite ici **ne vaut pas autorisation de déploiement** : celle-ci relève de la DSI (voir `docs/DSI_VALIDATION_GUIDE.md`).

## Utilisation (poste analyste)

1. Vérifier l’intégrité du fichier reçu (`docs/BUILD_RELEASE.md` § Vérification) :
   `Get-FileHash .\Sentinel_Incident_Analyzer.html -Algorithm SHA256` et comparer à `SHA256SUMS.txt`.
2. Ouvrir `Sentinel_Incident_Analyzer.html` par double-clic (Edge, Chrome ou Firefox récents).
3. **Importation** → déposer un ou plusieurs exports (JSON, CSV, TXT, Indicators, Kill Report, Quarantine Report), ou **Mode démonstration** (données synthétiques).
4. Investiguer : tableau de bord, incidents, chronologie, arbre de processus, comportements, corrélations, IOC, MITRE ATT&CK, module Agents IA.
5. Qualifier, puis produire les rapports (PDF, DOCX, XLSX, CSV, JSON, TXT, Markdown, HTML imprimable, PNG/SVG).
6. Exporter volontairement le dossier (chiffrement AES-256-GCM facultatif) ; **Session → Effacer** en fin de travail.

Guide complet : [`docs/GUIDE_UTILISATEUR.md`](docs/GUIDE_UTILISATEUR.md).

## Fonctionnalités principales

| Domaine | Contenu |
|---|---|
| Import | Multi-fichiers, détection de format/encodage (UTF-8, UTF-16, Windows-1252)/séparateur CSV, champs multilignes, NDJSON, SHA-256 des sources, erreurs isolées par fichier, association manuelle des champs, données brutes préservées |
| Investigation | Faits observés / déduits / corrélations / qualifications manuelles / informations indisponibles distingués, provenance de chaque valeur (fichier, enregistrement, champ) |
| Analyse | 13 règles comportementales passives documentées (`docs/DETECTION_RULES.md`), arbre de processus sans reconstruction artificielle, chronologie filtrable |
| Corrélation | Storyline, Incident ID, hash, chemin, détection+poste, ligne de commande, utilisateur, proximité temporelle ; récurrences ; aucune fusion automatique |
| IOC | IPv4/IPv6, domaines, URL (neutralisées), hashes, fichiers, chemins, processus ; provenance, déduplication, export CSV/JSON |
| MITRE | Référentiel local versionné (sous-ensemble ATT&CK v15) ; origine SentinelOne vs moteur local ; validation manuelle |
| Agents IA | Claude Desktop/Code/Cowork, ChatGPT, Copilot, Cursor, autres ; contexte, réponses collaborateur, actions équipe ; jamais de conclusion automatique |
| Rapports | Technique, managérial, récurrence, périodique ; ticket et mise à jour Jira, message collaborateur, synthèse infrastructure ; aperçu modifiable ; pseudonymisation |
| Session | Mémoire uniquement ; export/réimport de dossier, chiffrement PBKDF2-SHA-256 + AES-256-GCM ; réinitialisation |

## Développement

Prérequis (poste de développement uniquement) : Node.js ≥ 20, npm ; optionnel : LibreOffice, poppler-utils, python3-docx, python3-openpyxl pour la validation des exports.

```bash
npm ci --legacy-peer-deps     # contournement d’un bug du npm 9 Debian (voir CONTRIBUTING.md)
npx playwright install firefox
npm run ci                    # chaîne complète : typecheck, lint, format, secrets, tests, build, vérifications, SBOM, audit, E2E, exports
```

Commandes unitaires : `npm run build`, `npm test`, `npm run test:e2e`, `npm run verify:dist`, `npm run sbom`, `npm run fixtures`, `npm run docs:rules`, `npm run validate:exports`.

## Documentation

| Document | Objet |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Architecture, choix techniques et justification |
| [SECURITY.md](SECURITY.md) | Contrôles de sécurité, CSP, signalement |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Modèle de menace STRIDE |
| [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) | Exigences fonctionnelles et non fonctionnelles, feuille de route |
| [docs/COMPLIANCE_MATRIX.md](docs/COMPLIANCE_MATRIX.md) | Traçabilité exigences → contrôles → tests (ASVS 5.0, SSDF) |
| [docs/FORMATS.md](docs/FORMATS.md) | Formats pris en charge et correspondances de champs |
| [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md) | Règles comportementales (généré) |
| [docs/CORRELATION.md](docs/CORRELATION.md) | Moteur de corrélation |
| [docs/REPORTS.md](docs/REPORTS.md) | Rapports et formats d’export |
| [docs/TEST_REPORT.md](docs/TEST_REPORT.md) | Rapport de tests |
| [docs/SECURITY_VALIDATION.md](docs/SECURITY_VALIDATION.md) | Rapport de validation sécurité |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | Mesures de performance et limites |
| [docs/BUILD_RELEASE.md](docs/BUILD_RELEASE.md) | Compilation, vérification d’intégrité, mise à jour, rollback |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md) | Limitations connues |
| [docs/DSI_VALIDATION_GUIDE.md](docs/DSI_VALIDATION_GUIDE.md) | Guide de validation DSI |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Composants tiers et licences |
| [CHANGELOG.md](CHANGELOG.md) | Journal des versions |

Exemples de rapports générés à partir des données synthétiques : `docs/examples/`.

## Licence

MIT — voir [LICENSE](LICENSE). Les données MITRE ATT&CK® sont © The MITRE Corporation (voir THIRD_PARTY_NOTICES.md). SentinelOne est une marque de son propriétaire ; ce projet n’est ni affilié ni approuvé par SentinelOne.

## Thèmes et marque d’entreprise

Trois thèmes : **Cyber** (par défaut), **Sombre**, **Clair** (bouton « Thème » ou Paramètres). Le décor cyber est entièrement en CSS : aucune image, police ni ressource externe, CSP inchangée ; animations désactivées si le système demande la réduction des mouvements ; contrastes contrôlés par axe-core (WCAG 2.2 AA).

Une marque d’entreprise (nom et logo) peut être intégrée **dans un build local**, sans jamais être versionnée :

```bash
BRAND_NAME="Mon entreprise" BRAND_LOGO=chemin/logo.png npm run build
# → dist-local/Sentinel_Incident_Analyzer.html (+ SHA256SUMS.txt), dossier ignoré par git
```

Formats PNG, WebP ou SVG (≤ 256 Kio) ; le contenu doit correspondre à l’extension ; un SVG contenant script, gestionnaire d’événement, `foreignObject` ou référence externe est refusé. Le logo est affiché dans une balise `<img>` (contexte inerte). Utiliser uniquement un logo officiel fourni par l’entreprise et dont l’usage interne est autorisé. Le build de marque n’est pas l’artefact attesté par la CI : son empreinte diffère et doit être consignée séparément.

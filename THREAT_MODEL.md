# Modèle de menace (STRIDE)

Version 1.0 — établi avant le développement des fonctions sensibles (import, rendu, export, session), mis à jour à la livraison.

## 1. Périmètre et actifs

| Actif | Sensibilité |
|---|---|
| A1 Données d’investigation importées (noms d’utilisateurs, postes, IP, lignes de commande, chemins) | Élevée — données personnelles et techniques |
| A2 Qualifications et conclusions de l’analyste | Élevée — impact décisionnel |
| A3 Rapports et dossiers exportés | Élevée |
| A4 Intégrité de l’artefact HTML | Critique — exécuté sur des postes administrés |
| A5 Disponibilité du poste de l’analyste (navigateur) | Moyenne |

## 2. Flux et frontières de confiance

```text
 [Export SentinelOne (non fiable)] ──TB1──▶ File API ─▶ parseurs ─▶ mémoire (onglet) ─▶ rendu DOM
 [Dossier réimporté (non fiable)]  ──TB1──▶ validation de schéma ─▶ mémoire
 mémoire ──TB2──▶ téléchargements volontaires (rapports, dossiers)  ──▶ destinataires
 [Artefact HTML] ──TB3──▶ navigateur de l’analyste (distribution par la DSI)
 [Dépendances npm] ──TB4──▶ poste de build (jamais à l’exécution)
```

Points d’entrée : sélection/dépôt de fichiers, champs de formulaire, réimport de dossier. Aucun point d’entrée réseau.

## 3. Menaces

| ID | STRIDE | Menace | Impact | Vraisemblance | Mesures | Tests | Risque résiduel |
|---|---|---|---|---|---|---|---|
| T1 | Tampering / Elevation | XSS via champ importé (nom de menace, ligne de commande contenant du HTML/JS) | Exécution de code dans la page, exfiltration | Moyenne (données attaquant-contrôlables : noms de fichiers malveillants) | `textContent` exclusif, `ui/dom.ts` filtre attributs, CSP par empreintes, ESLint interdit `innerHTML` | E2E données hostiles ; CSP bloque script injecté ; `verify-dist` | Faible |
| T2 | Tampering | Injection SVG (export d’arbre) | Script dans un fichier SVG ouvert ailleurs | Faible | SVG construit par DOM, export nettoyé | E2E export SVG | Faible |
| T3 | Tampering | Pollution de prototype via clés JSON/CSV/dossier | Altération de logique, contournement | Moyenne | Objets sans prototype, clés interdites filtrées | tests sécurité | Faible |
| T4 | Information disclosure | Exfiltration réseau (code ou ressource distante dans les données) | Fuite de données d’investigation | Faible | Aucune API réseau, CSP `default-src 'none'`/`connect-src 'none'`/`img-src blob: data:`, URL affichées neutralisées et non cliquables | E2E aucune requête ; `remote_resources.json` | Très faible |
| T5 | Information disclosure | Persistance involontaire (storage, cache) ; vol de la sauvegarde automatique | Données récupérables sur le poste | Moyenne | Aucun stockage en clair, vérifié dans le bundle. Sauvegarde automatique : désactivée par défaut, activée par phrase de passe (≥ 12 car.), enveloppe AES-256-GCM (PBKDF2-SHA-256 600 k, IV neuf à chaque écriture), clé non extractible en mémoire, phrase jamais stockée ; jamais en mode démonstration ; suppression explicite | `verify-dist`, `autosave.test.ts` | Faible (attaque hors ligne de la phrase de passe si faible ; traces OS/navigateur hors périmètre) |
| T6 | Information disclosure | Données personnelles dans les rapports diffusés | Non-conformité RGPD | Élevée | Exclusion par défaut des données personnelles, pseudonymisation, noms de fichiers neutres, aperçu | tests confidentialité | Moyen — dépend de l’analyste |
| T7 | Information disclosure | Dossier exporté intercepté | Fuite | Moyenne | Chiffrement AES-256-GCM par défaut (case cochée), PBKDF2 600 k | tests crypto, E2E | Faible si phrase de passe robuste |
| T8 | Denial of service | Fichier énorme, JSON très profond, CSV pathologique, ReDoS | Blocage du navigateur | Moyenne | Limites configurables bornées, pré-balayage de profondeur, regex bornées, traitement par fichier avec annulation | fixtures malformées, anti-ReDoS, performances | Moyen : l’analyse d’un très grand volume (> 25 000 incidents) bloque l’interface 2 à 3 secondes (pas de Worker) |
| T9 | Tampering | Formules dans les exports CSV/XLSX (CSV injection) | Exécution dans le tableur du destinataire | Moyenne | Préfixe `'` CSV ; XLSX `inlineStr` sans formule | tests sécurité, openpyxl | Faible (CSV : dépend du tableur) |
| T10 | Tampering | Dossier réimporté falsifié | Qualification altérée, objets malformés | Moyenne | Validation stricte, listes fermées, recalcul depuis les données brutes ; GCM authentifie les dossiers chiffrés | tests sécurité | Faible (un dossier non chiffré peut être modifié : l’empreinte `.sha256` permet de le détecter) |
| T11 | Repudiation | Qualification sans traçabilité | Litige sur une décision | Moyenne | Journal horodaté par changement avec auteur déclaré | tests store | Moyen : auteur déclaratif, non authentifié |
| T12 | Spoofing / Tampering | Artefact HTML modifié avant distribution | Code malveillant sur postes | Faible | SHA256SUMS, build reproductible, procédure de vérification | `verify-dist` | Dépend de la chaîne de distribution DSI (signature recommandée) |
| T13 | Tampering (supply chain) | Dépendance npm compromise au build | Code malveillant dans l’artefact | Faible | Zéro dépendance runtime, versions exactes, lockfile, audit, SBOM, revue du bundle par `verify-dist` | `npm run ci` | Faible |
| T14 | Mauvaise qualification | Hypothèse présentée comme fait ; faux positif conclu automatiquement ; recommandation dangereuse (exclusion, levée de quarantaine) | Décision erronée, affaiblissement de la sécurité | Moyenne | Nature de chaque information affichée, règles « déduites », aucune conclusion automatique, avertissements explicites, aucune recommandation d’exclusion | revue, tests règles | Faible |
| T15 | Information disclosure | Correspondance de champs erronée (alias heuristiques) | Mauvaise attribution (utilisateur/poste) | Moyenne | Provenance affichée, champs non interprétés consultables, association manuelle, documentation | tests mapping | Moyen — vérifier les correspondances sur les exports réels |

## 4. Hypothèses

- Le poste et le navigateur de l’analyste sont maîtrisés par la DSI (pas d’extension malveillante).
- La distribution de l’artefact est assurée par un canal de confiance de la DSI.
- Les exports SentinelOne sont obtenus par des moyens légitimes.

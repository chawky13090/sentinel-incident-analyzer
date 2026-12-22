# Guide utilisateur

## 1. Démarrer

1. Vérifiez l’empreinte du fichier (voir `BUILD_RELEASE.md`).
2. Ouvrez `Sentinel_Incident_Analyzer.html` (double-clic). Le bandeau « Hors ligne · aucune donnée transmise » confirme le fonctionnement local.
3. Renseignez votre nom dans **Paramètres** (il signe le journal de qualification) et, si vos exports contiennent des dates sans fuseau, le fuseau à appliquer.

## 2. Importer

**Importation** → glissez-déposez ou cliquez dans la zone. Plusieurs fichiers à la fois. Pour chaque fichier : type détecté, encodage, séparateur, nombre d’enregistrements, **SHA-256**, anomalies (une erreur sur un fichier n’empêche pas les autres).

- **Indicateurs non rattachés** : saisissez le Threat ID concerné.
- **Association manuelle des champs** : si une colonne n’est pas reconnue (ex. « Machine » au lieu de « Endpoint »), associez-la au champ canonique ; la valeur apparaîtra marquée « Qualification manuelle ».
- **Mode démonstration** : données synthétiques, bannière violette ; impossible de mélanger avec des données réelles (réinitialisez d’abord).

## 3. Lire les informations

Chaque valeur porte un badge : **Fait observé** (lu dans la source), **Déduit** (calcul, interprétation, fuseau supposé), **Corrélation**, **Hypothèse**, **Qualification manuelle**, **Indisponible**. Survolez une valeur pour voir sa provenance (fichier, enregistrement, champ).

## 4. Investiguer

- **Tableau de bord** : indicateurs calculés sur les données importées.
- **Incidents** : filtres (sévérité, statut, incomplets, doublons) et recherche multi-mots (identifiants, poste, utilisateur, hash, commande, notes, référence Jira). La recherche globale en haut de page ouvre cette liste.
- **Fiche incident** : Synthèse · Processus & arbre (molette = zoom, glisser = déplacer, Entrée = sélectionner ; export SVG/PNG) · Chronologie · Comportements · IOC · MITRE (bouton Valider) · Corrélations · Qualification · Agent IA · Données brutes.
- **Chronologie** globale : filtres période / utilisateur / poste / sévérité / incident.
- **Corrélations** et **récurrences** : justification, confiance, limites ; cliquez pour ouvrir l’incident.
- **IOC** : valeurs neutralisées (`hxxp`, `[.]`), bouton Copier (valeur exacte), exports CSV/JSON. Aucune vérification externe n’est faite : utilisez vos outils autorisés.
- **Agents IA** : incidents impliquant Claude, ChatGPT, Copilot, Cursor ou autres ; documentez le contexte dans l’onglet Agent IA de l’incident.

## 5. Qualifier

Onglet **Qualification** : statut (Nouveau → Clos), notes, impact métier, conclusion, actions, recommandations, référence Jira, date ; commentaires horodatés. Chaque modification est journalisée. L’outil ne conclut jamais automatiquement à un faux positif et ne recommande jamais d’exclusion, de levée de quarantaine ou de désactivation de l’EDR : ces décisions relèvent des procédures de l’entreprise.

## 6. Rapports

**Rapports** → paramètres, sections, confidentialité → **Générer l’aperçu** → modifiez si besoin → PDF / DOCX / HTML / Markdown / TXT / JSON / Imprimer. Exports de données : XLSX, CSV, JSON. Contenus courts : ticket Jira, mise à jour Jira, message collaborateur, synthèse infrastructure (modifiables, copiables).

Par défaut les données personnelles sont **exclues** (pseudonymisation). Vérifiez toujours l’aperçu avant diffusion.

## 7. Session

- **Exporter le dossier** : chiffré par défaut (phrase de passe ≥ 12 caractères ; perdue = dossier irrécupérable). Un fichier `.sha256` accompagne l’export.
- **Réimporter** : l’analyse est recalculée depuis les données brutes ; qualifications restaurées.
- **Effacer la session** en fin de travail. Fermez l’onglet. Supprimez les fichiers téléchargés devenus inutiles selon la politique de l’entreprise.

## 8. Dépannage

| Symptôme | Cause / action |
|---|---|
| Accents incorrects | Fichier ni UTF-8 ni Windows-1252 : réexporter en UTF-8 |
| Champs vides alors que la colonne existe | Associer la colonne manuellement |
| Sévérité « non renseignée » | L’export ne contient pas de champ de sévérité interprétable (l’outil n’en invente pas) |
| Interface figée quelques secondes | Volume important (voir `PERFORMANCE.md`) ; utiliser « Annuler » pendant l’import |
| « Limite de sécurité atteinte » | Ajuster les limites dans Paramètres (bornées) ou découper le fichier |
| Copie refusée | Le navigateur refuse le presse-papiers : sélectionnez le texte manuellement |

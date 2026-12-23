# Guide utilisateur

## 1. Démarrer

1. Vérifiez l’empreinte du fichier (voir `BUILD_RELEASE.md`).
2. Ouvrez `Sentinel_Incident_Analyzer.html` (double-clic). Le bandeau « Hors ligne · aucune donnée transmise » confirme le fonctionnement local.
3. Renseignez votre nom dans **Paramètres** (il signe le journal de qualification) et, si vos exports contiennent des dates sans fuseau, le fuseau à appliquer.

## 2. Importer

**Importation** → glissez-déposez ou cliquez dans la zone. Plusieurs fichiers à la fois. Pour chaque fichier : type détecté, encodage, séparateur, nombre d’enregistrements, **SHA-256**, anomalies (une erreur sur un fichier n’empêche pas les autres).

- **Indicateurs non rattachés** : un fichier d’indicateurs sans Threat ID est rattaché automatiquement s’il n’y a qu’un incident ou si ses processus observés désignent un seul incident (avertissement affiché) ; sinon, saisissez le Threat ID concerné.
- **Rapports Kill/Quarantine réels** : le préambule (`Threat name`, `Threat ID`, `Mitigation name`, `Mitigation Status`) est appliqué à chaque ligne et la classification est lue dans le nom du fichier.
- **Nom du poste et utilisateur** : absents des rapports Kill/Quarantine et de l’export « indicators ». Importez aussi l’export **Threats** (liste des menaces → Export, CSV ou JSON) ou le JSON de détail de la menace. À défaut, l’application affiche l’UUID de l’agent et un utilisateur déduit d’un chemin `\Users\<profil>\`, marqués « Déduit ».
- **Association manuelle des champs** : si une colonne n’est pas reconnue (ex. « Machine » au lieu de « Endpoint »), associez-la au champ canonique ; la valeur apparaîtra marquée « Qualification manuelle ».
- **Mode démonstration** : données synthétiques, bannière violette ; impossible de mélanger avec des données réelles (réinitialisez d’abord).

## 2 bis. Verdict & rapport (onglet d’ouverture de chaque incident)

Il répond à trois questions : que s’est-il passé, est-ce grave, que faire.

- **Verdict proposé** : *Malveillant probable*, *Suspect — à confirmer* ou *Faux positif probable*, avec une phrase de synthèse. Un manque de données ne conduit jamais à « faux positif ».
- **Arguments pour / contre**, pondérés (●) et rattachés aux faits : sévérité et classification SentinelOne, comportements forts (effacement de journaux, ClickFix, persistance, injection…), tactiques MITRE, règles locales, incidents liés ; côté contraire, outil de développement ou agent IA à l’origine, verdict déjà posé dans la console.
- **Ce qui s’est passé** (chronologie condensée), **Confinement** (processus arrêtés, fichiers en quarantaine, échecs), **Actions recommandées** (Immédiat / Investigation / Clôture), **Questions à poser à l’utilisateur**, **Requêtes Event Search** prêtes à copier.
- **Copier le ticket Jira** (balisage wiki) / **Copier le mail** / **Télécharger (.txt)** : rapport complet prêt à coller. Il contient le poste et l’utilisateur en clair : pour un envoi hors de l’équipe sécurité, utilisez les rapports pseudonymisés de la vue Rapports.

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
- **Sauvegarde automatique chiffrée** (recommandée pour une investigation réelle) : Session → saisissez deux fois une phrase de passe → « Activer ». Chaque modification est chiffrée et enregistrée dans ce navigateur ; la bannière indique l’heure de la dernière sauvegarde. À la réouverture, une bannière propose de **reprendre** la session (phrase de passe) ou de la **supprimer**. Le mode démonstration n’écrase jamais une sauvegarde.
- **Effacer la session et sa sauvegarde** en fin de travail. Fermez l’onglet. Supprimez les fichiers téléchargés devenus inutiles selon la politique de l’entreprise.

## 8. Dépannage

| Symptôme | Cause / action |
|---|---|
| Accents incorrects | Fichier ni UTF-8 ni Windows-1252 : réexporter en UTF-8 |
| Champs vides alors que la colonne existe | Associer la colonne manuellement |
| Sévérité « non renseignée » | L’export ne contient pas de champ de sévérité interprétable (l’outil n’en invente pas) |
| Interface figée quelques secondes | Volume important (voir `PERFORMANCE.md`) ; utiliser « Annuler » pendant l’import |
| « Limite de sécurité atteinte » | Ajuster les limites dans Paramètres (bornées) ou découper le fichier |
| Copie refusée | Le navigateur refuse le presse-papiers : sélectionnez le texte manuellement |

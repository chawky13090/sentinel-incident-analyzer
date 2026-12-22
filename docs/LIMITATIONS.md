# Limitations connues

| # | Limitation | Conséquence | Alternative / atténuation |
|---|---|---|---|
| L1 | Les formats d’export SentinelOne n’ont pas pu être validés sur des exports réels (aucune donnée d’entreprise utilisée, comme exigé). Les correspondances de champs sont heuristiques. | Champs possiblement non reconnus ou mal attribués | Provenance affichée, données brutes consultables, association manuelle ; valider sur un export réel anonymisé avant usage |
| L2 | Pas de Web Worker (contrainte `file://` + CSP `worker-src 'none'`). | L’analyse de ~25 000 incidents bloque l’interface ~2,5 s | Import par fichier avec progression et annulation ; limites configurables |
| L3 | La sévérité n’est affichée que si la source fournit un champ interprétable. | « Non renseignée » fréquente sur certains exports | Volontaire : aucune sévérité inventée |
| L4 | Identification des agents IA par correspondance textuelle. | Faux positifs/négatifs possibles | Information « déduite », vérification humaine |
| L5 | Référentiel MITRE local réduit à 39 techniques. | Techniques fournies par la source hors sous-ensemble affichées « Hors référentiel local » (identifiant conservé) | Extension du fichier `attack-subset.ts` |
| L6 | PDF : polices standard WinAnsi. | Caractères hors Windows-1252 remplacés par « ? » | DOCX/HTML/JSON conservent l’Unicode |
| L7 | DOCX : graphiques sous forme de tableau. | Pas de graphique image dans Word | PDF et HTML contiennent les graphiques |
| L8 | CSV : neutralisation des formules par préfixe `'`. | Valeur affichée modifiée | Export JSON pour les preuves exactes |
| L9 | CSP en `<meta>` : `frame-ancestors`, `report-uri`, `sandbox` sans effet. | Aucune remontée de violation | Sans objet en `file://` ; contrôles `verify-dist` |
| L10 | Effacement de session = libération des références. | Pas de garantie d’effacement physique ni d’absence de traces OS/navigateur | Fermer l’onglet ; politique de chiffrement disque du poste |
| L11 | Journal de qualification : auteur déclaratif. | Non-répudiation limitée | Référence Jira, dossiers chiffrés et empreintes |
| L12 | Microsoft Edge non testé (non disponible dans l’environnement de développement Linux). | — | Edge partage le moteur de Chrome (testé) ; test Edge à réaliser par la DSI (`DSI_VALIDATION_GUIDE.md`) |
| L13 | Presse-papiers : peut être refusé par le navigateur en `file://`. | Bouton Copier inopérant | Sélection manuelle du texte |
| L14 | Paramètres et thème non mémorisés (aucun stockage persistant, par conception). | À ressaisir à chaque ouverture | — |
| L15 | Les liens PID/PPID ne sont établis que si le PID parent est unique dans l’incident. | Arbre parfois fragmenté | Volontaire : aucune relation reconstruite artificiellement |
| L16 | Pas de Content-Security-Policy pour les fenêtres d’impression du navigateur au-delà de la page elle-même. | — | Aucune ressource externe n’est référencée |

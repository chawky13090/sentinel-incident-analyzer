# Moteur de corrélation

Implémentation : `src/correlation/engine.ts`. Index inversé par clé (coût linéaire), puis groupes de ≥ 2 incidents. **Aucune fusion** : chaque lien est présenté avec sa justification, les données utilisées, un niveau de confiance et ses limites.

| Type | Clé | Confiance | Limites |
|---|---|---|---|
| storyline | Storyline ID | élevée | portée dépendante de la console |
| incident-id | Incident ID | élevée | regroupement déjà fait par la source |
| hash | SHA-256 / SHA-1 / MD5 de processus | élevée | un outil légitime commun apparaît partout |
| path | chemin de fichier ou d’exécutable (insensible à la casse) | moyenne | même chemin ≠ même contenu |
| detection-endpoint | nom de détection + poste | moyenne | récurrence de faux positif possible |
| process-cmd | ligne de commande identique (≥ 12 caractères) | moyenne | scripts de déploiement |
| indicator | même description d’indicateur comportemental fourni par la source | moyenne | indicateur générique |
| similar-detection | nom de détection normalisé (sans chiffres ni ponctuation, ≥ 6 lettres) | faible | similarité lexicale seulement |
| user | utilisateur | faible | incidents sans lien possibles |
| time-proximity | même poste, écart ≤ 15 min entre détections successives | moyenne | pas de causalité démontrée |

Groupes tronqués à 500 incidents (signalé dans les limites).

## Récurrences

Même nom de détection **ou** même empreinte observés sur **au moins deux jours distincts** (UTC). Restitution : incidents, jours, postes, utilisateurs ; rapport dédié avec évolution temporelle et impacts cumulés qualifiés.


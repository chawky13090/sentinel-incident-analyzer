# Performances

Mesures automatisées par `tests/performance/volume.test.ts` sur des jeux **synthétiques** (enregistrements de type menace avec 2 processus, ligne de commande contenant une URL ; 300 détections, 700 postes, 400 utilisateurs, 500 hashes distincts). Relevé brut : `docs/perf-results.md` (régénéré à chaque `npm test`).

Dernier relevé (Node.js 20.19, V8, poste de développement) :

| Incidents | Taille JSON | Import + parsing + SHA-256 | Analyse complète | Export XLSX (6 feuilles, DEFLATE) |
|---|---|---|---|---|
| 1 000 | 0,5 Mo | ~20–30 ms | ~0,2–0,3 s | ~0,2 s (0,4 Mo) |
| 10 000 | 5,3 Mo | ~75 ms | ~1,2 s | ~1,4 s (3,3 Mo) |
| 25 000 | 13,3 Mo | ~0,2 s | ~3,3–3,7 s | ~4,2 s (7,8 Mo) |

Anti-ReDoS : 7 entrées adverses de 30 000 à 50 000 caractères analysées par toutes les règles sous les bornes de test (5 s règles, 3 s IOC ; un ReDoS est exponentiel).

## Interprétation

- Les mesures Node/V8 sont indicatives pour Chrome/Edge (même moteur) ; Firefox (SpiderMonkey) peut différer. Le rendu DOM est paginé (50–100 lignes par page) et ne dépend pas du volume total.
- **Capacité non revendiquée au-delà de 25 000 incidents** : au-delà, l’interface se bloque plusieurs secondes à chaque recalcul (qualification, association de champs).
- Limites par défaut : 100 Mo par fichier, 50 fichiers, 200 000 enregistrements, profondeur JSON 64, 32 768 caractères par champ, 2 000 champs aplatis par enregistrement (bornes maximales : 500 Mo, 200, 1 000 000, 256, 262 144, 10 000).

## Optimisations en place

Index inversés (corrélation linéaire), aplatissement itératif borné, tableaux paginés, traitement fichier par fichier avec cession de la main au navigateur et annulation, regex sur entrées tronquées, compression DEFLATE native.

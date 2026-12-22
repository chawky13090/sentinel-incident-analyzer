| Incidents | Taille JSON | Import + parsing + SHA-256 | Analyse complète | Export XLSX | Corrélations | IOC |
|---|---|---|---|---|---|---|
| 1 000 | 0.5 Mo | 42 ms | 377 ms | 240 ms (0.4 Mo) | 551 | 2152 |
| 10 000 | 5.3 Mo | 83 ms | 1387 ms | 1360 ms (3.3 Mo) | 7651 | 2152 |
| 25 000 | 13.3 Mo | 201 ms | 3276 ms | 3777 ms (7.8 Mo) | 7651 | 2152 |

Mesuré sous Node.js v20.19.2 (moteur V8, proche de Chrome/Edge) — 2026-12-22.

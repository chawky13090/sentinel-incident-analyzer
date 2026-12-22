| Incidents | Taille JSON | Import + parsing + SHA-256 | Analyse complète | Export XLSX | Corrélations | IOC |
|---|---|---|---|---|---|---|
| 1 000 | 0.5 Mo | 43 ms | 497 ms | 270 ms (0.4 Mo) | 551 | 2152 |
| 10 000 | 5.3 Mo | 184 ms | 2251 ms | 2263 ms (3.3 Mo) | 7651 | 2152 |
| 25 000 | 13.3 Mo | 472 ms | 3950 ms | 4807 ms (7.8 Mo) | 7651 | 2152 |

Mesuré sous Node.js v20.19.2 (moteur V8, proche de Chrome/Edge) — 2026-12-22.

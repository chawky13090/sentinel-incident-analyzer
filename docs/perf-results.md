| Incidents | Taille JSON | Import + parsing + SHA-256 | Analyse complète | Export XLSX | Corrélations | IOC |
|---|---|---|---|---|---|---|
| 1 000 | 0.5 Mo | 78 ms | 600 ms | 437 ms (0.4 Mo) | 551 | 2152 |
| 10 000 | 5.3 Mo | 206 ms | 1231 ms | 1369 ms (3.3 Mo) | 7651 | 2152 |
| 25 000 | 13.3 Mo | 431 ms | 2620 ms | 3265 ms (7.8 Mo) | 7651 | 2152 |

Mesuré sous Node.js v20.19.2 (moteur V8, proche de Chrome/Edge) — 2026-12-22.

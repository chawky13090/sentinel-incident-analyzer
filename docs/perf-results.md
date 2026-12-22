| Incidents | Taille JSON | Import + parsing + SHA-256 | Analyse complète | Export XLSX | Corrélations | IOC |
|---|---|---|---|---|---|---|
| 1 000 | 0.5 Mo | 41 ms | 313 ms | 233 ms (0.4 Mo) | 551 | 2152 |
| 10 000 | 5.3 Mo | 133 ms | 1317 ms | 1348 ms (3.3 Mo) | 7651 | 2152 |
| 25 000 | 13.3 Mo | 303 ms | 3166 ms | 3835 ms (7.8 Mo) | 7651 | 2152 |

Mesuré sous Node.js v20.19.2 (moteur V8, proche de Chrome/Edge) — 2026-12-22.

| Incidents | Taille JSON | Import + parsing + SHA-256 | Analyse complète | Export XLSX | Corrélations | IOC |
|---|---|---|---|---|---|---|
| 1 000 | 0.5 Mo | 102 ms | 569 ms | 558 ms (0.4 Mo) | 551 | 2152 |
| 10 000 | 5.3 Mo | 222 ms | 1356 ms | 1377 ms (3.3 Mo) | 7651 | 2152 |
| 25 000 | 13.3 Mo | 434 ms | 2986 ms | 3557 ms (7.8 Mo) | 7651 | 2152 |

Mesuré sous Node.js v20.19.2 (moteur V8, proche de Chrome/Edge) — 2026-12-22.

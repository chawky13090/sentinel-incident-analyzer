| Incidents | Taille JSON | Import + parsing + SHA-256 | Analyse complète | Export XLSX | Corrélations | IOC |
|---|---|---|---|---|---|---|
| 1 000 | 0.5 Mo | 53 ms | 504 ms | 359 ms (0.4 Mo) | 551 | 2152 |
| 10 000 | 5.3 Mo | 100 ms | 1588 ms | 1518 ms (3.3 Mo) | 7651 | 2152 |
| 25 000 | 13.3 Mo | 210 ms | 3477 ms | 3969 ms (7.8 Mo) | 7651 | 2152 |

Mesuré sous Node.js v20.19.2 (moteur V8, proche de Chrome/Edge) — 2026-12-22.

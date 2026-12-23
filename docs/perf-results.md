| Incidents | Taille JSON | Import + parsing + SHA-256 | Analyse complète | Export XLSX | Corrélations | IOC |
|---|---|---|---|---|---|---|
| 1 000 | 0.5 Mo | 64 ms | 1281 ms | 971 ms (0.5 Mo) | 551 | 2152 |
| 10 000 | 5.3 Mo | 261 ms | 2464 ms | 2209 ms (4.0 Mo) | 7651 | 2152 |
| 25 000 | 13.3 Mo | 312 ms | 4093 ms | 4617 ms (9.5 Mo) | 7651 | 2152 |

Mesuré sous Node.js v20.19.2 (moteur V8, proche de Chrome/Edge) — 2026-12-23.

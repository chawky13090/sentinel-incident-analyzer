| Incidents | Taille JSON | Import + parsing + SHA-256 | Analyse complète | Export XLSX | Corrélations | IOC |
|---|---|---|---|---|---|---|
| 1 000 | 0.5 Mo | 40 ms | 521 ms | 301 ms (0.5 Mo) | 551 | 2152 |
| 10 000 | 5.3 Mo | 89 ms | 1499 ms | 1402 ms (4.0 Mo) | 7651 | 2152 |
| 25 000 | 13.3 Mo | 197 ms | 3060 ms | 4143 ms (9.5 Mo) | 7651 | 2152 |

Mesuré sous Node.js v20.19.2 (moteur V8, proche de Chrome/Edge) — 2026-12-22.

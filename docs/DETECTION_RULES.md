# Règles de détection comportementales

> Document généré par `scripts/gen-docs.mjs` depuis `src/detection-rules/rules.ts`. Ne pas modifier à la main.

Toutes les règles sont **passives** : elles lisent le texte des données importées et n’exécutent jamais leur contenu. Un déclenchement produit une **information déduite**, jamais une preuve de compromission. Les règles ne recommandent jamais de désactiver l’EDR, de créer une exclusion ou de lever une quarantaine.

| ID | Version | Titre | Confiance | MITRE |
|---|---|---|---|---|
| SIA-R001 | 1.0 | Exécution PowerShell observée | low | T1059.001 |
| SIA-R002 | 1.0 | Arguments encodés ou obfusqués | medium | T1027, T1140 |
| SIA-R003 | 1.0 | Hôte de scripts ou fichier script exécuté | low | T1059.005, T1059.007 |
| SIA-R004 | 1.0 | Exécution depuis un répertoire temporaire ou de téléchargement | medium | T1204.002 |
| SIA-R005 | 1.0 | Exécutable non signé (documenté par la source) | low | — |
| SIA-R006 | 1.0 | Application bureautique lançant un interpréteur | high | T1566.001, T1059 |
| SIA-R007 | 1.0 | Indicateurs de persistance | medium | T1547.001, T1053.005, T1543.003 |
| SIA-R008 | 1.0 | Téléchargement ou communication réseau en ligne de commande | medium | T1105, T1071.001 |
| SIA-R009 | 1.0 | Implication d’un assistant ou agent IA | low | — |
| SIA-R010 | 1.0 | Agent IA lançant un interpréteur de commandes | medium | T1059 |
| SIA-R011 | 1.0 | Binaire système détourné (LOLBin) | low | T1218 |
| SIA-R012 | 1.0 | Indices d’accès aux identifiants | high | T1003.001 |
| SIA-R013 | 1.0 | Altération des sauvegardes ou des protections | high | T1490, T1562.001 |

## SIA-R001 — Exécution PowerShell observée

- **Version** : 1.0
- **Description** : Un processus PowerShell (powershell.exe / pwsh) figure dans les données de l’incident.
- **Conditions de déclenchement** : Nom ou chemin de processus = powershell.exe, pwsh.exe ou pwsh.
- **Justification** : PowerShell est un interpréteur légitime fréquemment détourné ; sa présence oriente l’analyse des arguments.
- **Données nécessaires** : Nom ou chemin de processus
- **Niveau de confiance** : low
- **Limitations** : Usage administratif légitime très fréquent. Aucune conclusion sans examen de la ligne de commande.
- **MITRE ATT&CK** : T1059.001
- **Références** : https://attack.mitre.org/techniques/T1059/001/

## SIA-R002 — Arguments encodés ou obfusqués

- **Version** : 1.0
- **Description** : Ligne de commande contenant un paramètre d’encodage ou une fonction de décodage.
- **Conditions de déclenchement** : Ligne de commande contenant -enc / -encodedcommand / -e <base64 ≥ 40 car.>, FromBase64String, ou une longue suite Base64 (≥ 200 car.).
- **Justification** : L’encodage des commandes est une technique courante de dissimulation.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : medium
- **Limitations** : Certains outils d’administration et d’installation encodent légitimement leurs commandes.
- **MITRE ATT&CK** : T1027, T1140
- **Références** : https://attack.mitre.org/techniques/T1027/

## SIA-R003 — Hôte de scripts ou fichier script exécuté

- **Version** : 1.0
- **Description** : Exécution via wscript, cscript, mshta ou d’un fichier .vbs/.js/.jse/.hta/.ps1/.bat/.cmd.
- **Conditions de déclenchement** : Nom de processus parmi wscript.exe, cscript.exe, mshta.exe, ou ligne de commande référençant une extension de script.
- **Justification** : Les scripts sont un vecteur courant de premier stade d’exécution.
- **Données nécessaires** : Nom de processus, Ligne de commande
- **Niveau de confiance** : low
- **Limitations** : Scripts de connexion et outils internes légitimes.
- **MITRE ATT&CK** : T1059.005, T1059.007
- **Références** : https://attack.mitre.org/techniques/T1059/

## SIA-R004 — Exécution depuis un répertoire temporaire ou de téléchargement

- **Version** : 1.0
- **Description** : Le chemin de l’exécutable ou du fichier se situe dans un répertoire temporaire, de téléchargement ou public.
- **Conditions de déclenchement** : Chemin contenant \temp\, \appdata\local\temp\, \downloads\, \users\public\, /tmp/ ou /var/tmp/.
- **Justification** : Ces emplacements sont inscriptibles par l’utilisateur et souvent utilisés pour déposer des charges.
- **Données nécessaires** : Chemin de l’exécutable ou du fichier
- **Niveau de confiance** : medium
- **Limitations** : Les installateurs et mises à jour s’exécutent légitimement depuis ces emplacements.
- **MITRE ATT&CK** : T1204.002
- **Références** : https://attack.mitre.org/techniques/T1204/002/

## SIA-R005 — Exécutable non signé (documenté par la source)

- **Version** : 1.0
- **Description** : La source indique explicitement une signature absente ou invalide.
- **Conditions de déclenchement** : Champ de signature présent et interprété comme non signé / certificat invalide.
- **Justification** : Un binaire non signé dans un environnement maîtrisé mérite une vérification de provenance.
- **Données nécessaires** : Statut de signature
- **Niveau de confiance** : low
- **Limitations** : De nombreux outils internes ou open source ne sont pas signés. Absence de champ = non évalué.
- **MITRE ATT&CK** : —
- **Références** : https://attack.mitre.org/techniques/T1553/002/

## SIA-R006 — Application bureautique lançant un interpréteur

- **Version** : 1.0
- **Description** : Un processus Office est parent d’un interpréteur de commandes ou de scripts.
- **Conditions de déclenchement** : Parent (relation observée) ∈ {winword, excel, powerpnt, outlook, onenote, msaccess} et enfant ∈ interpréteurs.
- **Justification** : Schéma classique d’exploitation par document piégé.
- **Données nécessaires** : Relation parent/enfant observée
- **Niveau de confiance** : high
- **Limitations** : Quelques compléments Office légitimes lancent des interpréteurs. Nécessite une relation parent explicite.
- **MITRE ATT&CK** : T1566.001, T1059
- **Références** : https://attack.mitre.org/techniques/T1566/001/

## SIA-R007 — Indicateurs de persistance

- **Version** : 1.0
- **Description** : Commandes créant une clé Run, une tâche planifiée, un service, une entrée cron ou un LaunchAgent.
- **Conditions de déclenchement** : Ligne de commande contenant : reg add …\run, schtasks /create, sc create, new-service, crontab, launchagents, startup\.
- **Justification** : La persistance indique une volonté de survivre au redémarrage.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : medium
- **Limitations** : Les déploiements logiciels légitimes créent aussi tâches et services.
- **MITRE ATT&CK** : T1547.001, T1053.005, T1543.003
- **Références** : https://attack.mitre.org/tactics/TA0003/

## SIA-R008 — Téléchargement ou communication réseau en ligne de commande

- **Version** : 1.0
- **Description** : Ligne de commande contenant une URL ou un outil de transfert.
- **Conditions de déclenchement** : Présence de http(s)://, invoke-webrequest, iwr, downloadstring, downloadfile, curl, wget, bitsadmin /transfer, certutil -urlcache.
- **Justification** : Le transfert d’outils depuis l’extérieur est une étape fréquente d’une compromission.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : medium
- **Limitations** : Scripts de mise à jour et gestionnaires de paquets légitimes.
- **MITRE ATT&CK** : T1105, T1071.001
- **Références** : https://attack.mitre.org/techniques/T1105/

## SIA-R009 — Implication d’un assistant ou agent IA

- **Version** : 1.0
- **Description** : Un processus de l’incident correspond à une application IA connue (nom, chemin ou ligne de commande).
- **Conditions de déclenchement** : Correspondance avec les marqueurs Claude, ChatGPT, Copilot, Cursor, Codex, Windsurf, Ollama…
- **Justification** : Les agents IA exécutent des commandes au nom de l’utilisateur ; le contexte d’usage doit être documenté.
- **Données nécessaires** : Nom, chemin ou ligne de commande
- **Niveau de confiance** : low
- **Limitations** : Correspondance textuelle : un nom d’éditeur ne garantit ni la légitimité ni l’authenticité du binaire.
- **MITRE ATT&CK** : —
- **Références** : —

## SIA-R010 — Agent IA lançant un interpréteur de commandes

- **Version** : 1.0
- **Description** : Un processus d’application IA est parent observé d’un shell ou d’un interpréteur.
- **Conditions de déclenchement** : Relation parent/enfant observée : parent identifié comme application IA, enfant ∈ interpréteurs.
- **Justification** : Comportement attendu pour un agent de développement, mais qui doit être rapproché de la demande utilisateur.
- **Données nécessaires** : Relation parent/enfant observée
- **Niveau de confiance** : medium
- **Limitations** : Ne permet pas de distinguer une action demandée par l’utilisateur d’une action induite (injection de prompt).
- **MITRE ATT&CK** : T1059
- **Références** : https://attack.mitre.org/techniques/T1059/

## SIA-R011 — Binaire système détourné (LOLBin)

- **Version** : 1.0
- **Description** : Utilisation de certutil, regsvr32, rundll32, mshta, msbuild, installutil avec arguments.
- **Conditions de déclenchement** : Nom de processus parmi la liste ET ligne de commande non vide.
- **Justification** : Ces binaires signés Microsoft permettent l’exécution indirecte de code.
- **Données nécessaires** : Nom de processus, Ligne de commande
- **Niveau de confiance** : low
- **Limitations** : Usages légitimes nombreux (rundll32 en particulier).
- **MITRE ATT&CK** : T1218
- **Références** : https://attack.mitre.org/techniques/T1218/

## SIA-R012 — Indices d’accès aux identifiants

- **Version** : 1.0
- **Description** : Références à LSASS, mimikatz, sekurlsa ou à un vidage mémoire via comsvcs.
- **Conditions de déclenchement** : Ligne de commande ou nom contenant mimikatz, sekurlsa, comsvcs + minidump, ou lsass + (minidump | procdump).
- **Justification** : Le vol d’identifiants précède souvent un mouvement latéral.
- **Données nécessaires** : Ligne de commande ou nom de processus
- **Niveau de confiance** : high
- **Limitations** : Des outils de diagnostic peuvent référencer LSASS (rare).
- **MITRE ATT&CK** : T1003.001
- **Références** : https://attack.mitre.org/techniques/T1003/001/

## SIA-R013 — Altération des sauvegardes ou des protections

- **Version** : 1.0
- **Description** : Suppression de clichés instantanés, désactivation de la restauration ou des outils de sécurité.
- **Conditions de déclenchement** : vssadmin delete shadows, wbadmin delete, bcdedit … recoveryenabled no, set-mppreference -disable…
- **Justification** : Comportements typiques de préparation d’un rançongiciel.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : high
- **Limitations** : Opérations de maintenance exceptionnelles possibles.
- **MITRE ATT&CK** : T1490, T1562.001
- **Références** : https://attack.mitre.org/techniques/T1490/

## Ajouter une règle

1. Ajouter un objet `DetectionRule` dans `src/detection-rules/rules.ts` (identifiant `SIA-Rnnn` unique, tous les champs documentaires renseignés).
2. N’utiliser que des expressions régulières sans quantificateurs imbriqués ; les champs sont tronqués à 8 192 caractères (`MAX_SCAN`).
3. Ajouter un test positif et un test négatif, puis exécuter `npm test` (le test anti-ReDoS et le test de métadonnées s’appliquent automatiquement).
4. Régénérer ce document : `node scripts/gen-docs.mjs`.

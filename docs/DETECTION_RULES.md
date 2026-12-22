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
| SIA-R014 | 1.0 | Rafale de commandes de reconnaissance | medium | T1033, T1087, T1016, T1082, T1057, T1018 |
| SIA-R015 | 1.0 | Énumération Active Directory | high | T1087.002, T1069.002, T1482 |
| SIA-R016 | 1.0 | Outil de balayage réseau | medium | T1046 |
| SIA-R017 | 1.0 | Extraction de bases d’identifiants (SAM, NTDS, LSA) | high | T1003.002, T1003.003, T1003.004 |
| SIA-R018 | 1.0 | Vol d’identifiants navigateur, coffre ou fichiers | high | T1555.003, T1555.004, T1552.001, T1539 |
| SIA-R019 | 1.0 | Attaque Kerberos | high | T1558.003, T1558.004, T1550.003, T1558.001 |
| SIA-R020 | 1.0 | Contournement de l’UAC ou exploitation de privilèges | high | T1548.002, T1134.001, T1068 |
| SIA-R021 | 1.0 | Élévation ou persistance Linux / macOS | medium | T1548.003, T1548.001, T1574.006, T1098.004, T1136.001 |
| SIA-R022 | 1.0 | Persistance avancée Windows | high | T1546.003, T1546.012, T1547.004, T1546.008, T1546.010, T1546.015 |
| SIA-R023 | 1.0 | Persistance Linux / macOS | medium | T1543.002, T1546.004, T1543.004, T1053.003, T1037.004 |
| SIA-R024 | 1.0 | Création ou modification de compte | medium | T1136.001, T1136.002, T1098 |
| SIA-R025 | 1.0 | Neutralisation de l’antivirus, du pare-feu ou de l’EDR | high | T1562.001, T1562.004 |
| SIA-R026 | 1.0 | Effacement de traces | high | T1070.001, T1070.003, T1070.004, T1070.006 |
| SIA-R027 | 1.0 | Injection de code ou exécution en mémoire | high | T1055, T1620, T1562.001 |
| SIA-R028 | 1.0 | Usurpation d’identité de fichier ou de processus | high | T1036.005, T1036.007, T1036.002 |
| SIA-R029 | 1.0 | Exécution via binaire système détourné (étendue) | medium | T1218.003, T1218.007, T1218.008, T1218.009, T1220, T1197 |
| SIA-R030 | 1.0 | Interpréteur de commandes inversé (reverse shell) | high | T1059.004, T1059.006, T1059.001, T1095 |
| SIA-R031 | 1.0 | Exécution distante WMI / service | medium | T1047, T1569.002 |
| SIA-R032 | 1.0 | Processus web lançant un interpréteur (web shell) | high | T1505.003, T1190 |
| SIA-R033 | 1.0 | Navigateur ou lecteur de documents lançant un interpréteur | high | T1203, T1189 |
| SIA-R034 | 1.0 | Charge utile d’hameçonnage | medium | T1566.001, T1204.002, T1553.005 |
| SIA-R035 | 1.0 | Mouvement latéral | high | T1021.002, T1021.006, T1021.001, T1021.004, T1570 |
| SIA-R036 | 1.0 | Logiciel d’accès à distance (RMM) | low | T1219 |
| SIA-R037 | 1.0 | Tunnel ou proxy vers l’extérieur | high | T1572, T1090, T1071.004 |
| SIA-R038 | 1.0 | Cadriciel offensif ou balise C2 connu | high | T1071.001, T1587.001, T1105 |
| SIA-R039 | 1.0 | Archivage ou exfiltration de données | medium | T1560.001, T1567.002, T1048, T1041 |
| SIA-R040 | 1.0 | Collecte d’informations utilisateur | medium | T1113, T1115, T1056.001 |
| SIA-R041 | 1.0 | Indices de chiffrement par rançongiciel | high | T1486 |
| SIA-R042 | 1.0 | Arrêt massif de services ou de processus | medium | T1489 |
| SIA-R043 | 1.0 | Minage de cryptomonnaie | high | T1496 |
| SIA-R044 | 1.0 | Destruction ou effacement de données | high | T1485, T1561.001, T1561.002 |
| SIA-R045 | 1.0 | Altération du démarrage ou de la récupération | high | T1490, T1562.009, T1542.003 |
| SIA-R046 | 1.0 | Logiciel potentiellement indésirable (PUP / adware) | medium | — |
| SIA-R047 | 1.0 | Outil d’attaque ou de piratage (hacktool) | high | T1588.002, T1557.001, T1110, T1649 |
| SIA-R048 | 1.0 | Ver ou propagation par support amovible | medium | T1091, T1080 |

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

## SIA-R014 — Rafale de commandes de reconnaissance

- **Version** : 1.0
- **Description** : Au moins trois commandes de découverte distinctes dans un même incident.
- **Conditions de déclenchement** : Au moins 3 parmi : whoami, net user/group/localgroup/view, nltest, ipconfig /all, systeminfo, quser, arp -a, route print, netstat -ano, tasklist, id, uname -a, hostname, ifconfig.
- **Justification** : Un attaquant prend connaissance de son environnement juste après l’accès initial.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : medium
- **Limitations** : Scripts d’inventaire et support informatique produisent les mêmes commandes.
- **MITRE ATT&CK** : T1033, T1087, T1016, T1082, T1057, T1018
- **Références** : https://attack.mitre.org/techniques/T1087/

## SIA-R015 — Énumération Active Directory

- **Version** : 1.0
- **Description** : Outils ou cmdlets d’énumération du domaine.
- **Conditions de déclenchement** : sharphound, bloodhound, adfind, dsquery, powerview (get-domain*, get-netuser, find-localadminaccess), ldapsearch, get-aduser -filter *.
- **Justification** : La cartographie du domaine prépare l’élévation de privilèges et le mouvement latéral.
- **Données nécessaires** : Nom de processus ou ligne de commande
- **Niveau de confiance** : high
- **Limitations** : Audits AD légitimes (à rapprocher d’une mission planifiée).
- **MITRE ATT&CK** : T1087.002, T1069.002, T1482
- **Références** : https://attack.mitre.org/techniques/T1087/002/

## SIA-R016 — Outil de balayage réseau

- **Version** : 1.0
- **Description** : Scanner de ports ou d’adresses exécuté sur le poste.
- **Conditions de déclenchement** : nmap, masscan, zmap, advanced_ip_scanner, angry ip scanner, netscan, rustscan.
- **Justification** : Le balayage interne précède la propagation.
- **Données nécessaires** : Nom de processus ou ligne de commande
- **Niveau de confiance** : medium
- **Limitations** : Usage par les équipes réseau ou sécurité.
- **MITRE ATT&CK** : T1046
- **Références** : https://attack.mitre.org/techniques/T1046/

## SIA-R017 — Extraction de bases d’identifiants (SAM, NTDS, LSA)

- **Version** : 1.0
- **Description** : Sauvegarde des ruches SAM/SYSTEM/SECURITY ou copie de NTDS.dit.
- **Conditions de déclenchement** : reg save hklm\sam|system|security, ntdsutil … ifm, copie de ntds.dit, secretsdump, esentutl /y … ntds.
- **Justification** : Permet le craquage hors ligne de tous les comptes locaux ou du domaine.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : high
- **Limitations** : Sauvegardes système exceptionnelles (rares).
- **MITRE ATT&CK** : T1003.002, T1003.003, T1003.004
- **Références** : https://attack.mitre.org/techniques/T1003/002/ https://attack.mitre.org/techniques/T1003/003/

## SIA-R018 — Vol d’identifiants navigateur, coffre ou fichiers

- **Version** : 1.0
- **Description** : Accès aux magasins d’identifiants des navigateurs ou recherche de mots de passe.
- **Conditions de déclenchement** : lazagne, « login data », key4.db, logins.json, cookies.sqlite, cmdkey /list, vaultcmd, findstr|grep -i password, unattend.xml, .kdbx.
- **Justification** : Les voleurs d’informations (infostealers) ciblent ces fichiers en priorité.
- **Données nécessaires** : Ligne de commande ou chemin de fichier
- **Niveau de confiance** : high
- **Limitations** : Outils de sauvegarde de profils navigateur.
- **MITRE ATT&CK** : T1555.003, T1555.004, T1552.001, T1539
- **Références** : https://attack.mitre.org/techniques/T1555/003/

## SIA-R019 — Attaque Kerberos

- **Version** : 1.0
- **Description** : Kerberoasting, AS-REP roasting, pass-the-ticket ou forge de tickets.
- **Conditions de déclenchement** : rubeus, kerberoast, asreproast, asktgt, golden/silver ticket, kerberos::, getuserspns.
- **Justification** : Les tickets volés ou forgés donnent un accès durable au domaine.
- **Données nécessaires** : Ligne de commande ou nom de processus
- **Niveau de confiance** : high
- **Limitations** : Exercices Red Team autorisés.
- **MITRE ATT&CK** : T1558.003, T1558.004, T1550.003, T1558.001
- **Références** : https://attack.mitre.org/techniques/T1558/

## SIA-R020 — Contournement de l’UAC ou exploitation de privilèges

- **Version** : 1.0
- **Description** : Techniques connues de contournement UAC et outils « potato » / impression.
- **Conditions de déclenchement** : ms-settings\shell\open\command, mscfile\shell\open\command, fodhelper, computerdefaults, eventvwr + registre, juicypotato, printspoofer, godpotato, roguepotato, sweetpotato.
- **Justification** : Ces techniques donnent les droits administrateur ou SYSTEM sans authentification.
- **Données nécessaires** : Ligne de commande ou nom de processus
- **Niveau de confiance** : high
- **Limitations** : Les noms seuls ne suffisent pas : fodhelper est légitime sans modification du registre.
- **MITRE ATT&CK** : T1548.002, T1134.001, T1068
- **Références** : https://attack.mitre.org/techniques/T1548/002/

## SIA-R021 — Élévation ou persistance Linux / macOS

- **Version** : 1.0
- **Description** : Modification de sudoers, bit SUID, préchargement de bibliothèque, clés SSH autorisées.
- **Conditions de déclenchement** : /etc/sudoers, chmod u+s / chmod 4755, ld_preload, /etc/ld.so.preload, authorized_keys, useradd/usermod -ag sudo|wheel, /etc/passwd.
- **Justification** : Mécanismes classiques d’obtention ou de maintien d’un accès root.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : medium
- **Limitations** : Administration système légitime.
- **MITRE ATT&CK** : T1548.003, T1548.001, T1574.006, T1098.004, T1136.001
- **Références** : https://attack.mitre.org/techniques/T1548/

## SIA-R022 — Persistance avancée Windows

- **Version** : 1.0
- **Description** : Abonnement WMI, IFEO, Winlogon, fonctions d’accessibilité, COM, AppInit.
- **Conditions de déclenchement** : __eventfilter / commandlineeventconsumer, image file execution options + debugger, winlogon\(userinit|shell), sethc.exe/utilman.exe remplacé, appinit_dlls, inprocserver32.
- **Justification** : Persistances discrètes, rarement utilisées par des logiciels légitimes.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : high
- **Limitations** : Certains logiciels de sécurité ou d’accessibilité utilisent IFEO.
- **MITRE ATT&CK** : T1546.003, T1546.012, T1547.004, T1546.008, T1546.010, T1546.015
- **Références** : https://attack.mitre.org/techniques/T1546/

## SIA-R023 — Persistance Linux / macOS

- **Version** : 1.0
- **Description** : Unité systemd, profil de shell, LaunchDaemon, élément de connexion ou rc.local.
- **Conditions de déclenchement** : /etc/systemd/system/*.service, systemctl enable, .bashrc/.profile/.zshrc modifié, /library/launchdaemons, launchctl load, rc.local, /etc/cron.*, at.
- **Justification** : Maintien d’accès après redémarrage sur les systèmes Unix.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : medium
- **Limitations** : Installation de services légitimes.
- **MITRE ATT&CK** : T1543.002, T1546.004, T1543.004, T1053.003, T1037.004
- **Références** : https://attack.mitre.org/techniques/T1543/002/

## SIA-R024 — Création ou modification de compte

- **Version** : 1.0
- **Description** : Ajout d’utilisateur ou ajout à un groupe privilégié.
- **Conditions de déclenchement** : net user … /add, net localgroup administrat… /add, new-localuser, add-localgroupmember, add-adgroupmember, useradd, dscl . -create.
- **Justification** : Un compte créé par l’attaquant garantit un accès de secours.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : medium
- **Limitations** : Provisionnement de comptes par l’équipe informatique.
- **MITRE ATT&CK** : T1136.001, T1136.002, T1098
- **Références** : https://attack.mitre.org/techniques/T1136/

## SIA-R025 — Neutralisation de l’antivirus, du pare-feu ou de l’EDR

- **Version** : 1.0
- **Description** : Arrêt, désinstallation ou affaiblissement des protections du poste.
- **Conditions de déclenchement** : netsh advfirewall … state off, add-mppreference -exclusion*, sc stop|config windefend|sense, uninstall-windowsfeature defender, sentinelctl unload|unprotect, taskkill /im de produits de sécurité, setenforce 0, ufw disable, spctl --master-disable.
- **Justification** : L’attaquant désactive les protections avant d’agir.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : high
- **Limitations** : Une opération de maintenance autorisée peut produire la même commande : la vérifier auprès du responsable du poste. L’outil ne recommande jamais de désactiver une protection.
- **MITRE ATT&CK** : T1562.001, T1562.004
- **Références** : https://attack.mitre.org/techniques/T1562/001/

## SIA-R026 — Effacement de traces

- **Version** : 1.0
- **Description** : Suppression de journaux, de l’historique ou du journal USN.
- **Conditions de déclenchement** : wevtutil cl, clear-eventlog, remove-eventlog, fsutil usn deletejournal, history -c, rm …bash_history, unset histfile, shred, sdelete, timestomp.
- **Justification** : L’effacement des journaux gêne l’investigation et signale une intention malveillante.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : high
- **Limitations** : Rotation de journaux paramétrée par l’administrateur (rare en ligne de commande interactive).
- **MITRE ATT&CK** : T1070.001, T1070.003, T1070.004, T1070.006
- **Références** : https://attack.mitre.org/techniques/T1070/

## SIA-R027 — Injection de code ou exécution en mémoire

- **Version** : 1.0
- **Description** : Chargement réflexif, injection dans un autre processus, contournement AMSI ou ETW.
- **Conditions de déclenchement** : invoke-reflectivepeinjection, [reflection.assembly]::load, virtualalloc + createremotethread, amsiutils / amsiinitfailed, etweventwrite, invoke-shellcode, donut, sharpinjector.
- **Justification** : L’exécution en mémoire évite l’écriture sur disque et la détection par signature.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : high
- **Limitations** : Certains outils d’administration chargent des assemblys en mémoire.
- **MITRE ATT&CK** : T1055, T1620, T1562.001
- **Références** : https://attack.mitre.org/techniques/T1055/ https://attack.mitre.org/techniques/T1620/

## SIA-R028 — Usurpation d’identité de fichier ou de processus

- **Version** : 1.0
- **Description** : Binaire système hors de son emplacement, double extension ou caractère d’inversion.
- **Conditions de déclenchement** : svchost.exe, lsass.exe, csrss.exe, smss.exe, winlogon.exe, services.exe, explorer.exe exécutés hors de C:\Windows ; extensions .pdf.exe, .docx.exe, .jpg.scr… ; caractère U+202E dans un nom.
- **Justification** : Les maliciels empruntent le nom de processus de confiance pour passer inaperçus.
- **Données nécessaires** : Nom et chemin de processus, ou chemin de fichier
- **Niveau de confiance** : high
- **Limitations** : Chemins tronqués ou normalisés différemment par la source.
- **MITRE ATT&CK** : T1036.005, T1036.007, T1036.002
- **Références** : https://attack.mitre.org/techniques/T1036/

## SIA-R029 — Exécution via binaire système détourné (étendue)

- **Version** : 1.0
- **Description** : LOLBins de téléchargement ou d’exécution indirecte non couverts par SIA-R011.
- **Conditions de déclenchement** : bitsadmin /transfer, esentutl /y … http, expand + url, odbcconf /a regsvr, cmstp /s, forfiles /c, pcalua -a, wmic … xsl, msiexec /q … http, mavinject, regasm/regsvcs, presentationhost, control.exe .cpl.
- **Justification** : Ces binaires signés exécutent du code tiers sans éveiller l’attention.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : medium
- **Limitations** : Usages d’administration (msiexec en particulier).
- **MITRE ATT&CK** : T1218.003, T1218.007, T1218.008, T1218.009, T1220, T1197
- **Références** : https://attack.mitre.org/techniques/T1218/

## SIA-R030 — Interpréteur de commandes inversé (reverse shell)

- **Version** : 1.0
- **Description** : Ouverture d’un shell connecté à une machine distante.
- **Conditions de déclenchement** : /dev/tcp/, nc|ncat -e, socat … exec:, python -c … socket + subprocess, powershell net.sockets.tcpclient, mkfifo + nc, php -r fsockopen, perl -e socket.
- **Justification** : Donne à l’attaquant un contrôle interactif du poste.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : high
- **Limitations** : Tests d’intrusion autorisés.
- **MITRE ATT&CK** : T1059.004, T1059.006, T1059.001, T1095
- **Références** : https://attack.mitre.org/techniques/T1059/

## SIA-R031 — Exécution distante WMI / service

- **Version** : 1.0
- **Description** : Création de processus par WMI ou service à des fins d’exécution.
- **Conditions de déclenchement** : wmic … process call create, invoke-wmimethod … win32_process, invoke-cimmethod … create, sc … binpath= cmd.
- **Justification** : Méthodes répandues d’exécution distante et furtive.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : medium
- **Limitations** : Outils d’administration à distance.
- **MITRE ATT&CK** : T1047, T1569.002
- **Références** : https://attack.mitre.org/techniques/T1047/

## SIA-R032 — Processus web lançant un interpréteur (web shell)

- **Version** : 1.0
- **Description** : Un serveur web ou applicatif est parent observé d’un shell.
- **Conditions de déclenchement** : Parent ∈ w3wp, httpd, apache2, nginx, php-cgi, php-fpm, tomcat, java, node, iisexpress ; enfant ∈ interpréteurs.
- **Justification** : Signature classique d’un web shell ou d’une exploitation applicative.
- **Données nécessaires** : Relation parent/enfant observée
- **Niveau de confiance** : high
- **Limitations** : Applications web qui exécutent volontairement des scripts système.
- **MITRE ATT&CK** : T1505.003, T1190
- **Références** : https://attack.mitre.org/techniques/T1505/003/

## SIA-R033 — Navigateur ou lecteur de documents lançant un interpréteur

- **Version** : 1.0
- **Description** : Navigateur, lecteur PDF ou client de messagerie autre qu’Office parent d’un shell.
- **Conditions de déclenchement** : Parent ∈ chrome, msedge, firefox, iexplore, acrord32, acrobat, foxitreader, thunderbird ; enfant ∈ interpréteurs.
- **Justification** : Indice d’exploitation côté client ou d’exécution d’une charge téléchargée.
- **Données nécessaires** : Relation parent/enfant observée
- **Niveau de confiance** : high
- **Limitations** : Extensions ou gestionnaires de protocole légitimes.
- **MITRE ATT&CK** : T1203, T1189
- **Références** : https://attack.mitre.org/techniques/T1203/

## SIA-R034 — Charge utile d’hameçonnage

- **Version** : 1.0
- **Description** : Exécution depuis le cache de pièces jointes, une image disque, un raccourci ou une archive.
- **Conditions de déclenchement** : Chemin contenant content.outlook, inetcache, \temp\*.zip\, ou extension .iso/.img/.vhd(x)/.lnk/.hta/.one/.wsf/.js/.vbs/.chm exécutée.
- **Justification** : Vecteurs les plus courants d’accès initial par courriel.
- **Données nécessaires** : Chemin de processus, ligne de commande ou fichier
- **Niveau de confiance** : medium
- **Limitations** : Images disque d’installation et raccourcis légitimes.
- **MITRE ATT&CK** : T1566.001, T1204.002, T1553.005
- **Références** : https://attack.mitre.org/techniques/T1566/001/

## SIA-R035 — Mouvement latéral

- **Version** : 1.0
- **Description** : Exécution ou connexion vers une autre machine (PsExec, WinRM, partages admin, RDP, SSH).
- **Conditions de déclenchement** : psexec/psexesvc/paexec, wmic /node:, winrs -r:, invoke-command -computername, enter-pssession, \\hôte\admin$ ou c$, mstsc /v:, smbexec/wmiexec/atexec, ssh user@hôte avec commande.
- **Justification** : La propagation vers d’autres postes étend fortement l’impact.
- **Données nécessaires** : Ligne de commande ou nom de processus
- **Niveau de confiance** : high
- **Limitations** : Administration à distance courante en entreprise.
- **MITRE ATT&CK** : T1021.002, T1021.006, T1021.001, T1021.004, T1570
- **Références** : https://attack.mitre.org/techniques/T1021/

## SIA-R036 — Logiciel d’accès à distance (RMM)

- **Version** : 1.0
- **Description** : Outil de prise en main à distance présent dans l’incident.
- **Conditions de déclenchement** : anydesk, teamviewer, screenconnect/connectwise, atera, splashtop, rustdesk, remote utilities, netsupport, meshagent, tacticalrmm, ultravnc, tightvnc, logmein, zoho assist, dwservice.
- **Justification** : Les attaquants installent des outils légitimes de prise en main pour garder un accès.
- **Données nécessaires** : Nom, chemin ou ligne de commande
- **Niveau de confiance** : low
- **Limitations** : Outils souvent autorisés par l’entreprise : vérifier la liste des outils approuvés.
- **MITRE ATT&CK** : T1219
- **Références** : https://attack.mitre.org/techniques/T1219/

## SIA-R037 — Tunnel ou proxy vers l’extérieur

- **Version** : 1.0
- **Description** : Création d’un tunnel exposant le poste ou relayant le trafic.
- **Conditions de déclenchement** : ngrok, cloudflared tunnel, chisel, frpc, plink -r, ssh -r|-d|-l, ligolo, iodine, dnscat, socks.
- **Justification** : Permet de contourner le pare-feu et de maintenir un canal de contrôle.
- **Données nécessaires** : Ligne de commande ou nom de processus
- **Niveau de confiance** : high
- **Limitations** : Développeurs exposant un service local pour des tests.
- **MITRE ATT&CK** : T1572, T1090, T1071.004
- **Références** : https://attack.mitre.org/techniques/T1572/

## SIA-R038 — Cadriciel offensif ou balise C2 connu

- **Version** : 1.0
- **Description** : Noms ou artefacts d’outils de commande et contrôle et de post-exploitation.
- **Conditions de déclenchement** : cobaltstrike/beacon, sliver, metasploit/meterpreter, empire, covenant, brute ratel, havoc, mythic, poshc2, nighthawk, impacket, \\.\pipe\msagent_ / postex_.
- **Justification** : Ces outils sont la base des intrusions humaines et des rançongiciels.
- **Données nécessaires** : Nom, ligne de commande, détection ou fichier
- **Niveau de confiance** : high
- **Limitations** : Exercices Red Team autorisés ; noms génériques (beacon) possibles dans d’autres contextes.
- **MITRE ATT&CK** : T1071.001, T1587.001, T1105
- **Références** : https://attack.mitre.org/techniques/T1071/

## SIA-R039 — Archivage ou exfiltration de données

- **Version** : 1.0
- **Description** : Archive protégée, synchronisation vers un stockage externe ou téléversement.
- **Conditions de déclenchement** : rar a -hp, 7z a -p, zip -e, rclone, megacmd/megasync, curl -t|--upload-file|-f @, invoke-restmethod -method put|post -infile, scp vers externe, pastebin, transfer.sh, file.io, anonfiles.
- **Justification** : Double extorsion : les données sont volées avant le chiffrement.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : medium
- **Limitations** : Sauvegardes vers le cloud et partages légitimes.
- **MITRE ATT&CK** : T1560.001, T1567.002, T1048, T1041
- **Références** : https://attack.mitre.org/techniques/T1567/

## SIA-R040 — Collecte d’informations utilisateur

- **Version** : 1.0
- **Description** : Capture d’écran, presse-papiers, frappe clavier ou micro.
- **Conditions de déclenchement** : get-clipboard, screenshot, copyfromscreen, keylogger, getasynckeystate, setwindowshookex, screencapture (macOS), xclip, xinput.
- **Justification** : Comportements typiques d’espiogiciels et de chevaux de Troie d’accès distant.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : medium
- **Limitations** : Outils de capture d’écran légitimes.
- **MITRE ATT&CK** : T1113, T1115, T1056.001
- **Références** : https://attack.mitre.org/techniques/T1056/001/

## SIA-R041 — Indices de chiffrement par rançongiciel

- **Version** : 1.0
- **Description** : Note de rançon, extension de chiffrement ou classification « ransomware » par la source.
- **Conditions de déclenchement** : Fichiers how_to_decrypt / readme…locked / restore_files / !!!_read_me, extensions .locked .encrypted .crypt .enc .lockbit .akira .blackcat ; classification ou nom de détection contenant ransom.
- **Justification** : Phase d’impact d’un rançongiciel : priorité maximale.
- **Données nécessaires** : Fichiers, nom de détection ou classification
- **Niveau de confiance** : high
- **Limitations** : Une classification de la source peut être erronée : la confirmer sur les fichiers.
- **MITRE ATT&CK** : T1486
- **Références** : https://attack.mitre.org/techniques/T1486/

## SIA-R042 — Arrêt massif de services ou de processus

- **Version** : 1.0
- **Description** : Arrêt de bases de données, sauvegardes ou services métier avant chiffrement.
- **Conditions de déclenchement** : net stop, sc stop, stop-service, taskkill /f /im ou systemctl stop visant sql, oracle, veeam, backup, exchange, vss, mysql, postgres, sophos… ; ou au moins 3 arrêts dans l’incident.
- **Justification** : Les rançongiciels libèrent les fichiers verrouillés et empêchent la restauration.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : medium
- **Limitations** : Fenêtres de maintenance planifiées.
- **MITRE ATT&CK** : T1489
- **Références** : https://attack.mitre.org/techniques/T1489/

## SIA-R043 — Minage de cryptomonnaie

- **Version** : 1.0
- **Description** : Mineur ou paramètres de connexion à un pool de minage.
- **Conditions de déclenchement** : xmrig, minerd, cpuminer, nbminer, t-rex, lolminer, stratum+tcp://, --donate-level, cryptonight, randomx, nicehash, moneroocean.
- **Justification** : Détournement de ressources ; souvent associé à une compromission de serveur.
- **Données nécessaires** : Nom, ligne de commande ou détection
- **Niveau de confiance** : high
- **Limitations** : Usage de minage autorisé (rare en entreprise).
- **MITRE ATT&CK** : T1496
- **Références** : https://attack.mitre.org/techniques/T1496/

## SIA-R044 — Destruction ou effacement de données

- **Version** : 1.0
- **Description** : Commandes d’effacement de disque, de partition ou de suppression massive.
- **Conditions de déclenchement** : format c:, diskpart clean, cipher /w, dd if=/dev/zero|urandom of=/dev/sd, rm -rf /, del /s /q c:\, mkfs sur un disque, wipefs.
- **Justification** : Effaceurs (wipers) et sabotage : impact irréversible.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : high
- **Limitations** : Réinstallation volontaire d’un poste.
- **MITRE ATT&CK** : T1485, T1561.001, T1561.002
- **Références** : https://attack.mitre.org/techniques/T1485/

## SIA-R045 — Altération du démarrage ou de la récupération

- **Version** : 1.0
- **Description** : Modification du chargeur de démarrage, désactivation de WinRE ou du mode sans échec forcé.
- **Conditions de déclenchement** : bcdedit /set … safeboot, bootstatuspolicy ignoreallfailures, reagentc /disable, bcdedit /delete.
- **Justification** : Les rançongiciels redémarrent en mode sans échec pour échapper aux protections.
- **Données nécessaires** : Ligne de commande
- **Niveau de confiance** : high
- **Limitations** : Dépannage avancé par le support.
- **MITRE ATT&CK** : T1490, T1562.009, T1542.003
- **Références** : https://attack.mitre.org/techniques/T1562/009/

## SIA-R046 — Logiciel potentiellement indésirable (PUP / adware)

- **Version** : 1.0
- **Description** : Classification ou nom de détection désignant un logiciel indésirable.
- **Conditions de déclenchement** : Classification ou nom de détection contenant pup, pua, adware, toolbar, bundler, riskware, grayware.
- **Justification** : Risque généralement faible mais à traiter (conformité, fuite de données de navigation).
- **Données nécessaires** : Classification ou nom de détection
- **Niveau de confiance** : medium
- **Limitations** : Repose entièrement sur la classification de la source.
- **MITRE ATT&CK** : —
- **Références** : —

## SIA-R047 — Outil d’attaque ou de piratage (hacktool)

- **Version** : 1.0
- **Description** : Outils offensifs connus présents dans l’incident.
- **Conditions de déclenchement** : responder, inveigh, crackmapexec/netexec, hashcat, john, hydra, sqlmap, impacket, powersploit, nishang, seatbelt, sharpup, winpeas/linpeas, certify/certipy (ADCS), kerbrute ; ou classification « hacktool ».
- **Justification** : Leur présence sur un poste utilisateur est anormale.
- **Données nécessaires** : Nom, ligne de commande ou classification
- **Niveau de confiance** : high
- **Limitations** : Postes d’équipes de sécurité ou d’audit.
- **MITRE ATT&CK** : T1588.002, T1557.001, T1110, T1649
- **Références** : https://attack.mitre.org/techniques/T1588/002/

## SIA-R048 — Ver ou propagation par support amovible

- **Version** : 1.0
- **Description** : Exécution depuis un lecteur amovible, autorun ou classification « worm ».
- **Conditions de déclenchement** : autorun.inf, exécutable à la racine d’un lecteur autre que C:, classification ou détection contenant worm.
- **Justification** : Propagation autonome vers d’autres postes.
- **Données nécessaires** : Chemin, fichier ou classification
- **Niveau de confiance** : medium
- **Limitations** : Lecteurs réseau mappés sur d’autres lettres.
- **MITRE ATT&CK** : T1091, T1080
- **Références** : https://attack.mitre.org/techniques/T1091/

## Ajouter une règle

1. Ajouter un objet `DetectionRule` dans `src/detection-rules/rules.ts` (identifiant `SIA-Rnnn` unique, tous les champs documentaires renseignés).
2. N’utiliser que des expressions régulières sans quantificateurs imbriqués ; les champs sont tronqués à 8 192 caractères (`MAX_SCAN`).
3. Ajouter un test positif et un test négatif, puis exécuter `npm test` (le test anti-ReDoS et le test de métadonnées s’appliquent automatiquement).
4. Régénérer ce document : `node scripts/gen-docs.mjs`.

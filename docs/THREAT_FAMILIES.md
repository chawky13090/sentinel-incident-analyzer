# Familles de menaces, qualification et récapitulatif

> Document généré par `scripts/gen-docs.mjs` depuis `src/threats/taxonomy.ts`. Ne pas modifier à la main.

Chaque incident reçoit une **qualification déduite** : famille principale et secondaires, confiance, gravité de référence de la famille, priorité de traitement (P1 à P4), justification et **récapitulatif rédigé**. Elle combine la classification et le nom de détection fournis par SentinelOne (indices observés) et les constats des règles locales (indices déduits). Elle ne remplace ni la sévérité de la source ni la qualification de l’analyste, et ne conclut jamais à un faux positif. Sans indice suffisant, l’incident est « non classé ».

## Méthode

- Indices de la source (classification, nom de détection) : poids 5 (3 pour les termes génériques de type « trojan »). Les libellés génériques « malware » / « malicious » ne désignent aucune famille.
- Indices des règles : poids par règle et par famille (tableau ci-dessous).
- Plafonds des familles génériques (indices présents dans presque toutes les chaînes d’attaque) : loader ≤ 4, suspicious-script ≤ 2, fileless ≤ 5.
- Famille principale : score le plus élevé (≥ 2) ; à égalité, la famille la plus grave.
- Confiance : élevée si score ≥ 6 et écart ≥ 2 avec la suivante ; moyenne si score ≥ 3 ou indice de la source ; faible sinon.
- Priorité : la plus forte entre la sévérité SentinelOne (observée) et la gravité de référence des familles retenues. P1 critique, P2 élevée, P3 moyenne, P4 faible ou informative.

## Familles

| Famille | Gravité de référence | Tactiques ATT&CK |
|---|---|---|
| Rançongiciel (`ransomware`) | critique | Impact, Defense Evasion, Lateral Movement |
| Effaceur (wiper) / sabotage (`wiper`) | critique | Impact |
| Voleur d’informations (infostealer) / espiogiciel (`infostealer`) | élevée | Credential Access, Collection, Exfiltration |
| Vol d’identifiants (système / domaine) (`credential-theft`) | élevée | Credential Access |
| Accès distant malveillant (RAT, porte dérobée, C2) (`rat`) | élevée | Command and Control, Execution, Persistence |
| Intrusion active (opérateur humain) (`intrusion`) | élevée | Discovery, Lateral Movement, Privilege Escalation |
| Exfiltration de données (`exfiltration`) | élevée | Exfiltration, Collection |
| Exploitation de vulnérabilité / web shell (`exploit`) | élevée | Initial Access, Execution, Persistence |
| Neutralisation des défenses (`defense-evasion`) | élevée | Defense Evasion |
| Ver / propagation autonome (`worm`) | élevée | Lateral Movement, Initial Access |
| Chargeur / dropper / cheval de Troie (`loader`) | moyenne | Execution, Command and Control |
| Attaque sans fichier / détournement d’outils système (`fileless`) | moyenne | Defense Evasion, Execution |
| Hameçonnage (pièce jointe ou lien) (`phishing`) | moyenne | Initial Access, Execution |
| Mécanisme de persistance (`persistence`) | moyenne | Persistence, Privilege Escalation |
| Reconnaissance interne (`recon`) | moyenne | Discovery |
| Outil d’attaque (hacktool) (`hacktool`) | moyenne | Resource Development, Credential Access |
| Outil de prise en main à distance (RMM) (`rmm`) | moyenne | Command and Control |
| Mineur de cryptomonnaie (`cryptominer`) | moyenne | Impact |
| Logiciel potentiellement indésirable (PUP / adware) (`pup`) | faible | — |
| Activité d’un assistant ou agent IA (`ai-agent`) | faible | Execution |
| Script ou commande suspecte (générique) (`suspicious-script`) | faible | Execution |

### Rançongiciel

**Définition.** Logiciel malveillant qui chiffre les données pour exiger une rançon, souvent après les avoir volées (double extorsion).

**Fonctionnement.** Accès initial (hameçonnage, accès distant exposé, vulnérabilité) → reconnaissance et vol d’identifiants → mouvement latéral → suppression des sauvegardes et des clichés instantanés → arrêt des services → chiffrement massif et dépôt d’une note de rançon.

**Impacts possibles**
- Indisponibilité des données et des services métier
- Fuite de données en cas de double extorsion
- Arrêt d’activité, coûts de restauration, obligations de notification (RGPD, NIS2)

**Artefacts caractéristiques**
- Commandes vssadmin / wbadmin / bcdedit
- Arrêt de services de bases de données ou de sauvegarde
- Fichiers renommés avec une extension inhabituelle, notes « README » / « HOW_TO_DECRYPT »

**Éléments à vérifier**
- Étendue : autres postes et serveurs présentant les mêmes indicateurs (corrélations)
- État des sauvegardes hors ligne et date de la dernière restauration testée
- Comptes utilisés pour les actions (compte de service, administrateur de domaine ?)
- Indices d’exfiltration préalable (archives, rclone, téléversements)

**Questions d’investigation**
- Le chiffrement a-t-il effectivement commencé ? Sur quels volumes ?
- Quel a été le point d’entrée et à quelle date ?
- D’autres machines communiquent-elles avec les mêmes adresses ou portent-elles le même hash ?

**Traitement.** Priorité maximale. Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité. Préserver les éléments de preuve (journaux, notes, échantillons) avant toute remise en état.

### Effaceur (wiper) / sabotage

**Définition.** Code destiné à détruire des données ou rendre un système inutilisable, sans possibilité de récupération.

**Fonctionnement.** Écrasement de disques ou de partitions, suppression massive de fichiers, altération du chargeur de démarrage, parfois déguisé en rançongiciel.

**Impacts possibles**
- Perte définitive de données
- Indisponibilité durable des postes et serveurs

**Artefacts caractéristiques**
- format, diskpart clean, dd sur un périphérique, cipher /w, suppression récursive à la racine

**Éléments à vérifier**
- Machines touchées et état des sauvegardes
- Compte et origine de l’exécution
- Caractère planifié (tâche, GPO) ou interactif

**Questions d’investigation**
- Une réinstallation planifiée explique-t-elle la commande ?
- Le même binaire ou script a-t-il été déployé ailleurs ?

**Traitement.** Priorité maximale. Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité.

### Voleur d’informations (infostealer) / espiogiciel

**Définition.** Maliciel qui collecte identifiants, cookies de session, portefeuilles, captures d’écran ou frappes clavier pour les envoyer à l’attaquant.

**Fonctionnement.** Souvent livré par un faux logiciel, une publicité malveillante ou une pièce jointe ; lit les bases des navigateurs (« Login Data », « Cookies », key4.db), le gestionnaire d’identifiants, puis exfiltre une archive.

**Impacts possibles**
- Comptes compromis (messagerie, SaaS, VPN), y compris avec MFA via les cookies volés
- Accès revendus à des groupes de rançongiciels
- Fuite de données personnelles

**Artefacts caractéristiques**
- Accès aux fichiers de profils navigateur
- Archives temporaires
- Connexions sortantes vers des services de dépôt

**Éléments à vérifier**
- Comptes et applications utilisés sur le poste (à faire réinitialiser selon la procédure)
- Sessions actives dans les applications SaaS
- Connexions sortantes et domaines contactés

**Questions d’investigation**
- Quelles données ont pu être collectées ?
- Le maliciel s’est-il exécuté avant sa neutralisation ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité. Prévoir la révocation des sessions et la réinitialisation des secrets exposés selon la procédure de l’entreprise.

### Vol d’identifiants (système / domaine)

**Définition.** Extraction de secrets d’authentification du système : mémoire LSASS, base SAM, NTDS.dit, tickets Kerberos.

**Fonctionnement.** Outils (mimikatz, procdump, comsvcs MiniDump, secretsdump, Rubeus) exécutés avec des droits élevés pour récupérer empreintes, mots de passe ou tickets réutilisables.

**Impacts possibles**
- Usurpation de comptes, y compris administrateurs
- Mouvement latéral et compromission du domaine

**Artefacts caractéristiques**
- Accès ou vidage de LSASS
- reg save HKLM\SAM
- ntdsutil, Rubeus, kerberoast

**Éléments à vérifier**
- Comptes ouverts sur la machine au moment des faits
- Utilisation ultérieure de ces comptes ailleurs
- Origine des droits élevés

**Questions d’investigation**
- Quels comptes privilégiés sont exposés ?
- Le domaine entier doit-il être considéré comme compromis ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité. Les réinitialisations de mots de passe (dont krbtgt) relèvent d’une décision de l’équipe sécurité et de l’administration AD.

### Accès distant malveillant (RAT, porte dérobée, C2)

**Définition.** Logiciel donnant à un attaquant le contrôle à distance du poste via un canal de commande et contrôle (C2) : cheval de Troie, balise Cobalt Strike, shell inversé.

**Fonctionnement.** Le poste contacte régulièrement un serveur contrôlé par l’attaquant (HTTP(S), DNS, tunnel), reçoit des ordres et renvoie des résultats ; persistance pour survivre au redémarrage.

**Impacts possibles**
- Contrôle total du poste
- Point de départ d’une intrusion plus large

**Artefacts caractéristiques**
- Shell inversé, tunnel, balise C2
- Connexions régulières (beaconing) vers une même destination
- Persistance associée

**Éléments à vérifier**
- Destinations réseau contactées et leur fréquence
- Mécanismes de persistance
- Autres machines contactant la même destination

**Questions d’investigation**
- Depuis quand le canal existe-t-il ?
- Quelles commandes ont été exécutées via ce canal ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité. La décision d’isoler le poste du réseau appartient à l’équipe sécurité.

### Intrusion active (opérateur humain)

**Définition.** Activité d’un attaquant aux commandes (« hands-on-keyboard ») : élévation de privilèges, énumération du domaine, mouvement latéral.

**Fonctionnement.** Enchaînement manuel ou semi-automatique de commandes de découverte, d’outils d’administration détournés (PsExec, WMI, WinRM) et d’élévation de privilèges.

**Impacts possibles**
- Propagation à d’autres systèmes
- Préparation d’un rançongiciel ou d’un vol de données

**Artefacts caractéristiques**
- Rafales de commandes de reconnaissance
- PsExec, WMI, partages administratifs
- Création de comptes

**Éléments à vérifier**
- Chronologie détaillée des commandes
- Machines de destination du mouvement latéral
- Comptes utilisés et leur provenance

**Questions d’investigation**
- Quel est le premier poste compromis ?
- Quels comptes ont été utilisés et sont-ils encore actifs ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité.

### Exfiltration de données

**Définition.** Copie de données de l’entreprise vers l’extérieur (stockage cloud, service de partage, canal C2).

**Fonctionnement.** Regroupement des données dans une archive souvent protégée par mot de passe, puis transfert (rclone, curl, MEGA, pastebin…).

**Impacts possibles**
- Fuite de données personnelles ou confidentielles
- Chantage, obligations de notification

**Artefacts caractéristiques**
- Archives protégées
- Outils de synchronisation
- Téléversements volumineux

**Éléments à vérifier**
- Nature et volume des données concernées
- Destination du transfert
- Usage légitime éventuel (sauvegarde autorisée)

**Questions d’investigation**
- Des données personnelles sont-elles concernées (RGPD) ?
- Le transfert a-t-il abouti ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité. Informer le DPO si des données personnelles sont concernées.

### Exploitation de vulnérabilité / web shell

**Définition.** Utilisation d’une faille d’une application (navigateur, lecteur de documents, serveur web) pour exécuter du code, ou script déposé sur un serveur web (web shell).

**Fonctionnement.** Le processus vulnérable (navigateur, w3wp, httpd, java…) lance un interpréteur de commandes ou un exécutable qu’il ne lance jamais normalement.

**Impacts possibles**
- Exécution de code à distance
- Accès persistant à un serveur exposé

**Artefacts caractéristiques**
- Serveur web ou navigateur parent d’un shell
- Fichiers de script récents dans les répertoires web

**Éléments à vérifier**
- Version et correctifs de l’application concernée
- Fichiers récemment modifiés dans les répertoires web
- Journaux d’accès du serveur

**Questions d’investigation**
- Quelle vulnérabilité a été exploitée ?
- D’autres serveurs exposent-ils la même application ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité. Le correctif de la vulnérabilité est à planifier avec les équipes concernées.

### Neutralisation des défenses

**Définition.** Tentative de désactiver ou d’aveugler les protections : antivirus, EDR, pare-feu, journaux, AMSI.

**Fonctionnement.** Arrêt de services de sécurité, ajout d’exclusions, désactivation du pare-feu, effacement des journaux, contournement AMSI/ETW en mémoire.

**Impacts possibles**
- Perte de visibilité
- Préparation d’une action plus grave

**Artefacts caractéristiques**
- Add-MpPreference -Exclusion*, sc stop, netsh advfirewall off, wevtutil cl, sentinelctl

**Éléments à vérifier**
- Résultat de la tentative (bloquée ou non par l’agent)
- Intégrité de l’agent et de la configuration
- Actions survenues juste après

**Questions d’investigation**
- La tentative émane-t-elle d’un administrateur autorisé ?
- L’agent est-il toujours actif et à jour ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité. Toute exclusion découverte doit être revue par l’équipe sécurité : l’outil n’en recommande aucune.

### Ver / propagation autonome

**Définition.** Maliciel qui se propage seul vers d’autres machines (réseau, partages, supports amovibles).

**Fonctionnement.** Balayage du réseau, exploitation ou réutilisation d’identifiants, copie sur partages ou clés USB avec lancement automatique.

**Impacts possibles**
- Infection rapide de nombreux postes
- Saturation réseau

**Artefacts caractéristiques**
- autorun.inf, exécutables à la racine de lecteurs amovibles
- Balayages réseau

**Éléments à vérifier**
- Nombre de postes concernés par le même hash
- Supports amovibles utilisés
- Partages réseau en écriture

**Questions d’investigation**
- La propagation est-elle en cours ?
- Quel est le vecteur de propagation ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité.

### Chargeur / dropper / cheval de Troie

**Définition.** Programme ou script dont le rôle est de télécharger et lancer une charge plus dangereuse (souvent un infostealer, un RAT ou un rançongiciel).

**Fonctionnement.** Exécution depuis un dossier temporaire ou de téléchargement, binaire non signé, commande de téléchargement (curl, Invoke-WebRequest, certutil).

**Impacts possibles**
- Installation d’une seconde charge
- Début probable d’une chaîne d’infection

**Artefacts caractéristiques**
- Exécutable non signé dans Temp/Downloads
- Téléchargements en ligne de commande

**Éléments à vérifier**
- Ce qui a été téléchargé et exécuté ensuite
- Origine du fichier (courriel, navigateur, clé USB)
- Réputation du hash dans les outils autorisés

**Questions d’investigation**
- La seconde charge a-t-elle été exécutée ?
- L’utilisateur a-t-il installé un logiciel récemment ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité.

### Attaque sans fichier / détournement d’outils système

**Définition.** Exécution reposant sur des outils légitimes du système (PowerShell, rundll32, mshta, WMI…) et sur la mémoire, sans maliciel classique sur disque.

**Fonctionnement.** Commandes encodées ou obfusquées, chargement réflexif en mémoire, binaires signés Microsoft utilisés comme intermédiaires (LOLBins).

**Impacts possibles**
- Détection plus difficile
- Même impact potentiel qu’un maliciel classique

**Artefacts caractéristiques**
- -EncodedCommand, FromBase64String
- rundll32/regsvr32/mshta avec arguments distants
- Contournement AMSI

**Éléments à vérifier**
- Contenu décodé des commandes (dans un environnement d’analyse autorisé)
- Processus parent
- Activité réseau associée

**Questions d’investigation**
- Qui a lancé la commande initiale ?
- Une persistance a-t-elle été installée ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité.

### Hameçonnage (pièce jointe ou lien)

**Définition.** Charge reçue par courriel ou message : document piégé, archive, image disque, raccourci ou script.

**Fonctionnement.** L’utilisateur ouvre une pièce jointe ; une macro ou un fichier .lnk/.iso/.hta lance un interpréteur qui télécharge la suite.

**Impacts possibles**
- Accès initial de l’attaquant
- Autres destinataires potentiellement visés

**Artefacts caractéristiques**
- Office parent d’un shell
- Exécution depuis Content.Outlook / INetCache
- Fichiers .iso, .lnk, .one, .hta

**Éléments à vérifier**
- Courriel d’origine (expéditeur, autres destinataires)
- Clic sur un lien, saisie d’identifiants
- Suite de la chaîne d’exécution

**Questions d’investigation**
- D’autres collaborateurs ont-ils reçu le même message ?
- L’utilisateur a-t-il saisi un mot de passe ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité. Signaler le message selon la procédure anti-hameçonnage de l’entreprise.

### Mécanisme de persistance

**Définition.** Configuration permettant à un programme de se relancer automatiquement (démarrage, tâche, service, compte).

**Fonctionnement.** Clés Run, tâches planifiées, services, abonnements WMI, unités systemd, LaunchAgents, clés SSH, comptes créés.

**Impacts possibles**
- Retour de la menace après redémarrage ou nettoyage partiel

**Artefacts caractéristiques**
- schtasks /create, reg add …\Run, sc create, systemctl enable, authorized_keys

**Éléments à vérifier**
- Ce que lance la persistance
- Date de création et compte créateur
- Présence sur d’autres postes

**Questions d’investigation**
- La persistance correspond-elle à un logiciel déployé par l’entreprise ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité.

### Reconnaissance interne

**Définition.** Collecte d’informations sur le poste, le réseau et le domaine.

**Fonctionnement.** Commandes whoami, net, nltest, ipconfig, outils AdFind ou BloodHound, scanners réseau.

**Impacts possibles**
- Signal précoce d’intrusion : prépare élévation et mouvement latéral

**Artefacts caractéristiques**
- Rafale de commandes de découverte
- Collecteurs BloodHound, nmap

**Éléments à vérifier**
- Contexte : support informatique, script d’inventaire, audit planifié ?
- Commandes suivantes

**Questions d’investigation**
- Qui exécutait ces commandes et pourquoi ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité.

### Outil d’attaque (hacktool)

**Définition.** Outil offensif connu (cassage de mots de passe, relais, élévation, audit AD) présent sur le poste.

**Fonctionnement.** Peut être utilisé par un attaquant ou par une équipe d’audit autorisée.

**Impacts possibles**
- Selon l’usage : de l’audit légitime à la compromission du domaine

**Artefacts caractéristiques**
- Responder, CrackMapExec, hashcat, WinPEAS, Certipy…

**Éléments à vérifier**
- Existence d’une mission d’audit autorisée couvrant ce poste et cette date
- Utilisateur et origine de l’outil

**Questions d’investigation**
- L’outil a-t-il été exécuté ou seulement déposé ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité.

### Outil de prise en main à distance (RMM)

**Définition.** Logiciel légitime de télémaintenance (AnyDesk, TeamViewer, ScreenConnect…) pouvant être détourné.

**Fonctionnement.** Installé par un attaquant ou lors d’une arnaque au support technique pour garder un accès discret.

**Impacts possibles**
- Accès distant non contrôlé au poste

**Artefacts caractéristiques**
- Binaire RMM dans un dossier utilisateur
- Installation récente non référencée

**Éléments à vérifier**
- L’outil figure-t-il dans la liste des outils approuvés ?
- Qui l’a installé et quand ?
- Sessions distantes récentes

**Questions d’investigation**
- L’utilisateur a-t-il été contacté par un prétendu support ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité.

### Mineur de cryptomonnaie

**Définition.** Programme utilisant les ressources du poste ou du serveur pour miner de la cryptomonnaie au profit d’un tiers.

**Fonctionnement.** Connexion à un pool (stratum), forte consommation processeur, souvent installé après compromission d’un serveur.

**Impacts possibles**
- Dégradation des performances, surcoût énergétique
- Révèle une compromission sous-jacente

**Artefacts caractéristiques**
- xmrig, stratum+tcp://, --donate-level

**Éléments à vérifier**
- Vecteur d’installation
- Autres serveurs concernés

**Questions d’investigation**
- Comment le mineur a-t-il été installé ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité.

### Logiciel potentiellement indésirable (PUP / adware)

**Définition.** Logiciel non malveillant au sens strict mais indésirable : publicités, barres d’outils, offres groupées.

**Fonctionnement.** Installé avec un autre logiciel gratuit ; modifie le navigateur ou affiche des publicités.

**Impacts possibles**
- Collecte de données de navigation
- Non-conformité à la politique logicielle

**Artefacts caractéristiques**
- Classification PUP/adware par la source

**Éléments à vérifier**
- Origine de l’installation
- Conformité à la politique logicielle

**Questions d’investigation**
- Le logiciel est-il nécessaire à l’utilisateur ?

**Traitement.** Traiter selon la politique logicielle de l’entreprise ; ne pas lever la quarantaine sans validation.

### Activité d’un assistant ou agent IA

**Définition.** Commandes exécutées par un assistant ou agent IA (Claude, ChatGPT, Copilot, Cursor…) au nom de l’utilisateur.

**Fonctionnement.** L’agent lance des interpréteurs et des outils de développement ; une action peut être demandée par l’utilisateur ou induite par un contenu piégé (injection de prompt).

**Impacts possibles**
- Actions non souhaitées sur le poste ou le code
- Fuite de données vers un service externe

**Artefacts caractéristiques**
- Application IA parente d’un shell
- Commandes dans des dépôts de code

**Éléments à vérifier**
- Demande initiale de l’utilisateur
- Usage autorisé de l’outil IA
- Fichiers ou données manipulés

**Questions d’investigation**
- L’action correspondait-elle à la demande de l’utilisateur ?
- Un contenu externe a-t-il pu orienter l’agent ?

**Traitement.** Documenter le contexte dans l’onglet « Agent IA » et appliquer la politique d’usage de l’IA de l’entreprise.

### Script ou commande suspecte (générique)

**Définition.** Exécution de script ou d’interpréteur sans autre indice permettant de rattacher une famille précise.

**Fonctionnement.** PowerShell, cmd, wscript ou bash exécutant une commande que la source a jugée suspecte.

**Impacts possibles**
- Variable : à déterminer par l’analyse

**Artefacts caractéristiques**
- Ligne de commande de l’interpréteur

**Éléments à vérifier**
- Objet du script
- Processus parent et utilisateur

**Questions d’investigation**
- Le script est-il connu de l’équipe informatique ?

**Traitement.** Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité.

## Contribution des règles aux familles

| Règle | Titre | Familles (poids) |
|---|---|---|
| SIA-R001 | Exécution PowerShell observée | Script ou commande suspecte (générique) (1) |
| SIA-R002 | Arguments encodés ou obfusqués | Attaque sans fichier / détournement d’outils système (2), Chargeur / dropper / cheval de Troie (1) |
| SIA-R003 | Hôte de scripts ou fichier script exécuté | Script ou commande suspecte (générique) (1), Chargeur / dropper / cheval de Troie (1) |
| SIA-R004 | Exécution depuis un répertoire temporaire ou de téléchargement | Chargeur / dropper / cheval de Troie (2) |
| SIA-R005 | Exécutable non signé (documenté par la source) | Chargeur / dropper / cheval de Troie (1) |
| SIA-R006 | Application bureautique lançant un interpréteur | Hameçonnage (pièce jointe ou lien) (5), Chargeur / dropper / cheval de Troie (2) |
| SIA-R007 | Indicateurs de persistance | Mécanisme de persistance (2), Accès distant malveillant (RAT, porte dérobée, C2) (1) |
| SIA-R008 | Téléchargement ou communication réseau en ligne de commande | Chargeur / dropper / cheval de Troie (2) |
| SIA-R009 | Implication d’un assistant ou agent IA | Activité d’un assistant ou agent IA (3) |
| SIA-R010 | Agent IA lançant un interpréteur de commandes | Activité d’un assistant ou agent IA (3) |
| SIA-R011 | Binaire système détourné (LOLBin) | Attaque sans fichier / détournement d’outils système (2) |
| SIA-R012 | Indices d’accès aux identifiants | Vol d’identifiants (système / domaine) (5) |
| SIA-R013 | Altération des sauvegardes ou des protections | Rançongiciel (4), Neutralisation des défenses (1) |
| SIA-R014 | Rafale de commandes de reconnaissance | Reconnaissance interne (2), Intrusion active (opérateur humain) (1) |
| SIA-R015 | Énumération Active Directory | Reconnaissance interne (3), Intrusion active (opérateur humain) (2) |
| SIA-R016 | Outil de balayage réseau | Reconnaissance interne (2), Ver / propagation autonome (1) |
| SIA-R017 | Extraction de bases d’identifiants (SAM, NTDS, LSA) | Vol d’identifiants (système / domaine) (5), Intrusion active (opérateur humain) (1) |
| SIA-R018 | Vol d’identifiants navigateur, coffre ou fichiers | Voleur d’informations (infostealer) / espiogiciel (5) |
| SIA-R019 | Attaque Kerberos | Vol d’identifiants (système / domaine) (5), Intrusion active (opérateur humain) (2) |
| SIA-R020 | Contournement de l’UAC ou exploitation de privilèges | Intrusion active (opérateur humain) (3) |
| SIA-R021 | Élévation ou persistance Linux / macOS | Intrusion active (opérateur humain) (2), Mécanisme de persistance (1) |
| SIA-R022 | Persistance avancée Windows | Mécanisme de persistance (3), Accès distant malveillant (RAT, porte dérobée, C2) (1) |
| SIA-R023 | Persistance Linux / macOS | Mécanisme de persistance (2) |
| SIA-R024 | Création ou modification de compte | Mécanisme de persistance (2), Intrusion active (opérateur humain) (1) |
| SIA-R025 | Neutralisation de l’antivirus, du pare-feu ou de l’EDR | Neutralisation des défenses (4), Rançongiciel (1) |
| SIA-R026 | Effacement de traces | Neutralisation des défenses (3), Intrusion active (opérateur humain) (1) |
| SIA-R027 | Injection de code ou exécution en mémoire | Attaque sans fichier / détournement d’outils système (3), Accès distant malveillant (RAT, porte dérobée, C2) (1) |
| SIA-R028 | Usurpation d’identité de fichier ou de processus | Chargeur / dropper / cheval de Troie (2), Neutralisation des défenses (1) |
| SIA-R029 | Exécution via binaire système détourné (étendue) | Attaque sans fichier / détournement d’outils système (2) |
| SIA-R030 | Interpréteur de commandes inversé (reverse shell) | Accès distant malveillant (RAT, porte dérobée, C2) (5) |
| SIA-R031 | Exécution distante WMI / service | Intrusion active (opérateur humain) (2) |
| SIA-R032 | Processus web lançant un interpréteur (web shell) | Exploitation de vulnérabilité / web shell (5) |
| SIA-R033 | Navigateur ou lecteur de documents lançant un interpréteur | Exploitation de vulnérabilité / web shell (4) |
| SIA-R034 | Charge utile d’hameçonnage | Hameçonnage (pièce jointe ou lien) (5) |
| SIA-R035 | Mouvement latéral | Intrusion active (opérateur humain) (5) |
| SIA-R036 | Logiciel d’accès à distance (RMM) | Outil de prise en main à distance (RMM) (6) |
| SIA-R037 | Tunnel ou proxy vers l’extérieur | Accès distant malveillant (RAT, porte dérobée, C2) (2), Exfiltration de données (1) |
| SIA-R038 | Cadriciel offensif ou balise C2 connu | Accès distant malveillant (RAT, porte dérobée, C2) (5), Intrusion active (opérateur humain) (2) |
| SIA-R039 | Archivage ou exfiltration de données | Exfiltration de données (5) |
| SIA-R040 | Collecte d’informations utilisateur | Voleur d’informations (infostealer) / espiogiciel (2), Accès distant malveillant (RAT, porte dérobée, C2) (2) |
| SIA-R041 | Indices de chiffrement par rançongiciel | Rançongiciel (7) |
| SIA-R042 | Arrêt massif de services ou de processus | Rançongiciel (3) |
| SIA-R043 | Minage de cryptomonnaie | Mineur de cryptomonnaie (7) |
| SIA-R044 | Destruction ou effacement de données | Effaceur (wiper) / sabotage (7) |
| SIA-R045 | Altération du démarrage ou de la récupération | Rançongiciel (3) |
| SIA-R046 | Logiciel potentiellement indésirable (PUP / adware) | Logiciel potentiellement indésirable (PUP / adware) (1) |
| SIA-R047 | Outil d’attaque ou de piratage (hacktool) | Outil d’attaque (hacktool) (5) |
| SIA-R048 | Ver ou propagation par support amovible | Ver / propagation autonome (5) |

## Couverture ATT&CK par tactique (ATT&CK Enterprise v15 (sous-ensemble local))

| Tactique | Techniques couvertes par les règles |
|---|---|
| Resource Development | T1587.001, T1588.002 |
| Initial Access | T1091, T1189, T1190, T1566.001 |
| Execution | T1047, T1053.003, T1053.005, T1059, T1059.001, T1059.004, T1059.005, T1059.006, T1059.007, T1203, T1204.002, T1569.002 |
| Persistence | T1037.004, T1053.003, T1053.005, T1098, T1098.004, T1136.001, T1136.002, T1197, T1505.003, T1542.003, T1543.002, T1543.003, T1543.004, T1546.003, T1546.004, T1546.008, T1546.010, T1546.012, T1546.015, T1547.001, T1547.004, T1574.006 |
| Privilege Escalation | T1037.004, T1053.003, T1053.005, T1055, T1068, T1098, T1098.004, T1134.001, T1543.002, T1543.003, T1543.004, T1546.003, T1546.004, T1546.008, T1546.010, T1546.012, T1546.015, T1547.001, T1547.004, T1548.001, T1548.002, T1548.003, T1574.006 |
| Defense Evasion | T1027, T1036.002, T1036.005, T1036.007, T1055, T1070.001, T1070.003, T1070.004, T1070.006, T1134.001, T1140, T1197, T1218, T1218.003, T1218.007, T1218.008, T1218.009, T1220, T1542.003, T1548.001, T1548.002, T1548.003, T1550.003, T1553.005, T1562.001, T1562.004, T1562.009, T1574.006, T1620 |
| Credential Access | T1003.001, T1003.002, T1003.003, T1003.004, T1056.001, T1110, T1539, T1552.001, T1555.003, T1555.004, T1557.001, T1558.001, T1558.003, T1558.004, T1649 |
| Discovery | T1016, T1018, T1033, T1046, T1057, T1069.002, T1082, T1087, T1087.002, T1482 |
| Lateral Movement | T1021.001, T1021.002, T1021.004, T1021.006, T1080, T1091, T1550.003, T1570 |
| Collection | T1056.001, T1113, T1115, T1557.001, T1560.001 |
| Command and Control | T1071.001, T1071.004, T1090, T1095, T1105, T1219, T1572 |
| Exfiltration | T1041, T1048, T1567.002 |
| Impact | T1485, T1486, T1489, T1490, T1496, T1561.001, T1561.002 |

## Limites

- Aucune liste ne couvre toutes les menaces : de nouvelles techniques apparaissent en permanence. Un incident sans indice reconnu reste « non classé » plutôt que d’être rattaché arbitrairement.
- Les règles reposent sur le texte disponible dans les exports (noms, chemins, lignes de commande, classification). Une donnée absente de l’export ne peut pas être analysée.
- La tactique « Reconnaissance » (activité externe préalable à l’intrusion) est hors du périmètre d’un EDR de poste.

/**
 * Taxonomie des familles de menaces : chaque famille porte une fiche explicative complète
 * (définition, fonctionnement, impacts, éléments à vérifier, questions d'investigation,
 * considérations de traitement). Les fiches sont génériques et pédagogiques : elles ne
 * décrivent jamais un incident précis et ne remplacent pas l'analyse.
 *
 * Règles de rédaction imposées : aucune recommandation de désactiver une protection, de créer
 * une exclusion, de lever une quarantaine ou de réinstaller un élément mis en quarantaine ;
 * aucune conclusion automatique de faux positif.
 */
import type { Severity } from '../domain/types';

export type FamilyId =
  | 'ransomware'
  | 'wiper'
  | 'infostealer'
  | 'credential-theft'
  | 'rat'
  | 'intrusion'
  | 'exfiltration'
  | 'exploit'
  | 'defense-evasion'
  | 'worm'
  | 'loader'
  | 'fileless'
  | 'phishing'
  | 'persistence'
  | 'recon'
  | 'hacktool'
  | 'rmm'
  | 'cryptominer'
  | 'pup'
  | 'ai-agent'
  | 'suspicious-script';

export interface ThreatFamily {
  readonly id: FamilyId;
  readonly label: string;
  /** Gravité de référence de la famille (déduite, n'écrase jamais la sévérité de la source). */
  readonly baseSeverity: Exclude<Severity, 'unknown'>;
  readonly definition: string;
  readonly howItWorks: string;
  readonly impacts: readonly string[];
  readonly artefacts: readonly string[];
  readonly toVerify: readonly string[];
  readonly questions: readonly string[];
  readonly handling: string;
  readonly mitreTactics: readonly string[];
}

const ESCALATE =
  'Appliquer la procédure de réponse à incident de l’entreprise et escalader selon la matrice de criticité. Ne jamais désactiver l’agent, créer d’exclusion ni lever une quarantaine sans validation formelle de l’équipe sécurité.';

export const FAMILIES: readonly ThreatFamily[] = [
  {
    id: 'ransomware',
    label: 'Rançongiciel',
    baseSeverity: 'critical',
    definition:
      'Logiciel malveillant qui chiffre les données pour exiger une rançon, souvent après les avoir volées (double extorsion).',
    howItWorks:
      'Accès initial (hameçonnage, accès distant exposé, vulnérabilité) → reconnaissance et vol d’identifiants → mouvement latéral → suppression des sauvegardes et des clichés instantanés → arrêt des services → chiffrement massif et dépôt d’une note de rançon.',
    impacts: [
      'Indisponibilité des données et des services métier',
      'Fuite de données en cas de double extorsion',
      'Arrêt d’activité, coûts de restauration, obligations de notification (RGPD, NIS2)'
    ],
    artefacts: [
      'Commandes vssadmin / wbadmin / bcdedit',
      'Arrêt de services de bases de données ou de sauvegarde',
      'Fichiers renommés avec une extension inhabituelle, notes « README » / « HOW_TO_DECRYPT »'
    ],
    toVerify: [
      'Étendue : autres postes et serveurs présentant les mêmes indicateurs (corrélations)',
      'État des sauvegardes hors ligne et date de la dernière restauration testée',
      'Comptes utilisés pour les actions (compte de service, administrateur de domaine ?)',
      'Indices d’exfiltration préalable (archives, rclone, téléversements)'
    ],
    questions: [
      'Le chiffrement a-t-il effectivement commencé ? Sur quels volumes ?',
      'Quel a été le point d’entrée et à quelle date ?',
      'D’autres machines communiquent-elles avec les mêmes adresses ou portent-elles le même hash ?'
    ],
    handling: `Priorité maximale. ${ESCALATE} Préserver les éléments de preuve (journaux, notes, échantillons) avant toute remise en état.`,
    mitreTactics: ['Impact', 'Defense Evasion', 'Lateral Movement']
  },
  {
    id: 'wiper',
    label: 'Effaceur (wiper) / sabotage',
    baseSeverity: 'critical',
    definition:
      'Code destiné à détruire des données ou rendre un système inutilisable, sans possibilité de récupération.',
    howItWorks:
      'Écrasement de disques ou de partitions, suppression massive de fichiers, altération du chargeur de démarrage, parfois déguisé en rançongiciel.',
    impacts: ['Perte définitive de données', 'Indisponibilité durable des postes et serveurs'],
    artefacts: [
      'format, diskpart clean, dd sur un périphérique, cipher /w, suppression récursive à la racine'
    ],
    toVerify: [
      'Machines touchées et état des sauvegardes',
      'Compte et origine de l’exécution',
      'Caractère planifié (tâche, GPO) ou interactif'
    ],
    questions: [
      'Une réinstallation planifiée explique-t-elle la commande ?',
      'Le même binaire ou script a-t-il été déployé ailleurs ?'
    ],
    handling: `Priorité maximale. ${ESCALATE}`,
    mitreTactics: ['Impact']
  },
  {
    id: 'infostealer',
    label: 'Voleur d’informations (infostealer) / espiogiciel',
    baseSeverity: 'high',
    definition:
      'Maliciel qui collecte identifiants, cookies de session, portefeuilles, captures d’écran ou frappes clavier pour les envoyer à l’attaquant.',
    howItWorks:
      'Souvent livré par un faux logiciel, une publicité malveillante ou une pièce jointe ; lit les bases des navigateurs (« Login Data », « Cookies », key4.db), le gestionnaire d’identifiants, puis exfiltre une archive.',
    impacts: [
      'Comptes compromis (messagerie, SaaS, VPN), y compris avec MFA via les cookies volés',
      'Accès revendus à des groupes de rançongiciels',
      'Fuite de données personnelles'
    ],
    artefacts: [
      'Accès aux fichiers de profils navigateur',
      'Archives temporaires',
      'Connexions sortantes vers des services de dépôt'
    ],
    toVerify: [
      'Comptes et applications utilisés sur le poste (à faire réinitialiser selon la procédure)',
      'Sessions actives dans les applications SaaS',
      'Connexions sortantes et domaines contactés'
    ],
    questions: [
      'Quelles données ont pu être collectées ?',
      'Le maliciel s’est-il exécuté avant sa neutralisation ?'
    ],
    handling: `${ESCALATE} Prévoir la révocation des sessions et la réinitialisation des secrets exposés selon la procédure de l’entreprise.`,
    mitreTactics: ['Credential Access', 'Collection', 'Exfiltration']
  },
  {
    id: 'credential-theft',
    label: 'Vol d’identifiants (système / domaine)',
    baseSeverity: 'high',
    definition:
      'Extraction de secrets d’authentification du système : mémoire LSASS, base SAM, NTDS.dit, tickets Kerberos.',
    howItWorks:
      'Outils (mimikatz, procdump, comsvcs MiniDump, secretsdump, Rubeus) exécutés avec des droits élevés pour récupérer empreintes, mots de passe ou tickets réutilisables.',
    impacts: [
      'Usurpation de comptes, y compris administrateurs',
      'Mouvement latéral et compromission du domaine'
    ],
    artefacts: ['Accès ou vidage de LSASS', 'reg save HKLM\\SAM', 'ntdsutil, Rubeus, kerberoast'],
    toVerify: [
      'Comptes ouverts sur la machine au moment des faits',
      'Utilisation ultérieure de ces comptes ailleurs',
      'Origine des droits élevés'
    ],
    questions: [
      'Quels comptes privilégiés sont exposés ?',
      'Le domaine entier doit-il être considéré comme compromis ?'
    ],
    handling: `${ESCALATE} Les réinitialisations de mots de passe (dont krbtgt) relèvent d’une décision de l’équipe sécurité et de l’administration AD.`,
    mitreTactics: ['Credential Access']
  },
  {
    id: 'rat',
    label: 'Accès distant malveillant (RAT, porte dérobée, C2)',
    baseSeverity: 'high',
    definition:
      'Logiciel donnant à un attaquant le contrôle à distance du poste via un canal de commande et contrôle (C2) : cheval de Troie, balise Cobalt Strike, shell inversé.',
    howItWorks:
      'Le poste contacte régulièrement un serveur contrôlé par l’attaquant (HTTP(S), DNS, tunnel), reçoit des ordres et renvoie des résultats ; persistance pour survivre au redémarrage.',
    impacts: ['Contrôle total du poste', 'Point de départ d’une intrusion plus large'],
    artefacts: [
      'Shell inversé, tunnel, balise C2',
      'Connexions régulières (beaconing) vers une même destination',
      'Persistance associée'
    ],
    toVerify: [
      'Destinations réseau contactées et leur fréquence',
      'Mécanismes de persistance',
      'Autres machines contactant la même destination'
    ],
    questions: ['Depuis quand le canal existe-t-il ?', 'Quelles commandes ont été exécutées via ce canal ?'],
    handling: `${ESCALATE} La décision d’isoler le poste du réseau appartient à l’équipe sécurité.`,
    mitreTactics: ['Command and Control', 'Execution', 'Persistence']
  },
  {
    id: 'intrusion',
    label: 'Intrusion active (opérateur humain)',
    baseSeverity: 'high',
    definition:
      'Activité d’un attaquant aux commandes (« hands-on-keyboard ») : élévation de privilèges, énumération du domaine, mouvement latéral.',
    howItWorks:
      'Enchaînement manuel ou semi-automatique de commandes de découverte, d’outils d’administration détournés (PsExec, WMI, WinRM) et d’élévation de privilèges.',
    impacts: ['Propagation à d’autres systèmes', 'Préparation d’un rançongiciel ou d’un vol de données'],
    artefacts: [
      'Rafales de commandes de reconnaissance',
      'PsExec, WMI, partages administratifs',
      'Création de comptes'
    ],
    toVerify: [
      'Chronologie détaillée des commandes',
      'Machines de destination du mouvement latéral',
      'Comptes utilisés et leur provenance'
    ],
    questions: [
      'Quel est le premier poste compromis ?',
      'Quels comptes ont été utilisés et sont-ils encore actifs ?'
    ],
    handling: `${ESCALATE}`,
    mitreTactics: ['Discovery', 'Lateral Movement', 'Privilege Escalation']
  },
  {
    id: 'exfiltration',
    label: 'Exfiltration de données',
    baseSeverity: 'high',
    definition:
      'Copie de données de l’entreprise vers l’extérieur (stockage cloud, service de partage, canal C2).',
    howItWorks:
      'Regroupement des données dans une archive souvent protégée par mot de passe, puis transfert (rclone, curl, MEGA, pastebin…).',
    impacts: ['Fuite de données personnelles ou confidentielles', 'Chantage, obligations de notification'],
    artefacts: ['Archives protégées', 'Outils de synchronisation', 'Téléversements volumineux'],
    toVerify: [
      'Nature et volume des données concernées',
      'Destination du transfert',
      'Usage légitime éventuel (sauvegarde autorisée)'
    ],
    questions: ['Des données personnelles sont-elles concernées (RGPD) ?', 'Le transfert a-t-il abouti ?'],
    handling: `${ESCALATE} Informer le DPO si des données personnelles sont concernées.`,
    mitreTactics: ['Exfiltration', 'Collection']
  },
  {
    id: 'exploit',
    label: 'Exploitation de vulnérabilité / web shell',
    baseSeverity: 'high',
    definition:
      'Utilisation d’une faille d’une application (navigateur, lecteur de documents, serveur web) pour exécuter du code, ou script déposé sur un serveur web (web shell).',
    howItWorks:
      'Le processus vulnérable (navigateur, w3wp, httpd, java…) lance un interpréteur de commandes ou un exécutable qu’il ne lance jamais normalement.',
    impacts: ['Exécution de code à distance', 'Accès persistant à un serveur exposé'],
    artefacts: [
      'Serveur web ou navigateur parent d’un shell',
      'Fichiers de script récents dans les répertoires web'
    ],
    toVerify: [
      'Version et correctifs de l’application concernée',
      'Fichiers récemment modifiés dans les répertoires web',
      'Journaux d’accès du serveur'
    ],
    questions: [
      'Quelle vulnérabilité a été exploitée ?',
      'D’autres serveurs exposent-ils la même application ?'
    ],
    handling: `${ESCALATE} Le correctif de la vulnérabilité est à planifier avec les équipes concernées.`,
    mitreTactics: ['Initial Access', 'Execution', 'Persistence']
  },
  {
    id: 'defense-evasion',
    label: 'Neutralisation des défenses',
    baseSeverity: 'high',
    definition:
      'Tentative de désactiver ou d’aveugler les protections : antivirus, EDR, pare-feu, journaux, AMSI.',
    howItWorks:
      'Arrêt de services de sécurité, ajout d’exclusions, désactivation du pare-feu, effacement des journaux, contournement AMSI/ETW en mémoire.',
    impacts: ['Perte de visibilité', 'Préparation d’une action plus grave'],
    artefacts: ['Add-MpPreference -Exclusion*, sc stop, netsh advfirewall off, wevtutil cl, sentinelctl'],
    toVerify: [
      'Résultat de la tentative (bloquée ou non par l’agent)',
      'Intégrité de l’agent et de la configuration',
      'Actions survenues juste après'
    ],
    questions: [
      'La tentative émane-t-elle d’un administrateur autorisé ?',
      'L’agent est-il toujours actif et à jour ?'
    ],
    handling: `${ESCALATE} Toute exclusion découverte doit être revue par l’équipe sécurité : l’outil n’en recommande aucune.`,
    mitreTactics: ['Defense Evasion']
  },
  {
    id: 'worm',
    label: 'Ver / propagation autonome',
    baseSeverity: 'high',
    definition: 'Maliciel qui se propage seul vers d’autres machines (réseau, partages, supports amovibles).',
    howItWorks:
      'Balayage du réseau, exploitation ou réutilisation d’identifiants, copie sur partages ou clés USB avec lancement automatique.',
    impacts: ['Infection rapide de nombreux postes', 'Saturation réseau'],
    artefacts: ['autorun.inf, exécutables à la racine de lecteurs amovibles', 'Balayages réseau'],
    toVerify: [
      'Nombre de postes concernés par le même hash',
      'Supports amovibles utilisés',
      'Partages réseau en écriture'
    ],
    questions: ['La propagation est-elle en cours ?', 'Quel est le vecteur de propagation ?'],
    handling: `${ESCALATE}`,
    mitreTactics: ['Lateral Movement', 'Initial Access']
  },
  {
    id: 'loader',
    label: 'Chargeur / dropper / cheval de Troie',
    baseSeverity: 'medium',
    definition:
      'Programme ou script dont le rôle est de télécharger et lancer une charge plus dangereuse (souvent un infostealer, un RAT ou un rançongiciel).',
    howItWorks:
      'Exécution depuis un dossier temporaire ou de téléchargement, binaire non signé, commande de téléchargement (curl, Invoke-WebRequest, certutil).',
    impacts: ['Installation d’une seconde charge', 'Début probable d’une chaîne d’infection'],
    artefacts: ['Exécutable non signé dans Temp/Downloads', 'Téléchargements en ligne de commande'],
    toVerify: [
      'Ce qui a été téléchargé et exécuté ensuite',
      'Origine du fichier (courriel, navigateur, clé USB)',
      'Réputation du hash dans les outils autorisés'
    ],
    questions: [
      'La seconde charge a-t-elle été exécutée ?',
      'L’utilisateur a-t-il installé un logiciel récemment ?'
    ],
    handling: ESCALATE,
    mitreTactics: ['Execution', 'Command and Control']
  },
  {
    id: 'fileless',
    label: 'Attaque sans fichier / détournement d’outils système',
    baseSeverity: 'medium',
    definition:
      'Exécution reposant sur des outils légitimes du système (PowerShell, rundll32, mshta, WMI…) et sur la mémoire, sans maliciel classique sur disque.',
    howItWorks:
      'Commandes encodées ou obfusquées, chargement réflexif en mémoire, binaires signés Microsoft utilisés comme intermédiaires (LOLBins).',
    impacts: ['Détection plus difficile', 'Même impact potentiel qu’un maliciel classique'],
    artefacts: [
      '-EncodedCommand, FromBase64String',
      'rundll32/regsvr32/mshta avec arguments distants',
      'Contournement AMSI'
    ],
    toVerify: [
      'Contenu décodé des commandes (dans un environnement d’analyse autorisé)',
      'Processus parent',
      'Activité réseau associée'
    ],
    questions: ['Qui a lancé la commande initiale ?', 'Une persistance a-t-elle été installée ?'],
    handling: ESCALATE,
    mitreTactics: ['Defense Evasion', 'Execution']
  },
  {
    id: 'phishing',
    label: 'Hameçonnage (pièce jointe ou lien)',
    baseSeverity: 'medium',
    definition:
      'Charge reçue par courriel ou message : document piégé, archive, image disque, raccourci ou script.',
    howItWorks:
      'L’utilisateur ouvre une pièce jointe ; une macro ou un fichier .lnk/.iso/.hta lance un interpréteur qui télécharge la suite.',
    impacts: ['Accès initial de l’attaquant', 'Autres destinataires potentiellement visés'],
    artefacts: [
      'Office parent d’un shell',
      'Exécution depuis Content.Outlook / INetCache',
      'Fichiers .iso, .lnk, .one, .hta'
    ],
    toVerify: [
      'Courriel d’origine (expéditeur, autres destinataires)',
      'Clic sur un lien, saisie d’identifiants',
      'Suite de la chaîne d’exécution'
    ],
    questions: [
      'D’autres collaborateurs ont-ils reçu le même message ?',
      'L’utilisateur a-t-il saisi un mot de passe ?'
    ],
    handling: `${ESCALATE} Signaler le message selon la procédure anti-hameçonnage de l’entreprise.`,
    mitreTactics: ['Initial Access', 'Execution']
  },
  {
    id: 'persistence',
    label: 'Mécanisme de persistance',
    baseSeverity: 'medium',
    definition:
      'Configuration permettant à un programme de se relancer automatiquement (démarrage, tâche, service, compte).',
    howItWorks:
      'Clés Run, tâches planifiées, services, abonnements WMI, unités systemd, LaunchAgents, clés SSH, comptes créés.',
    impacts: ['Retour de la menace après redémarrage ou nettoyage partiel'],
    artefacts: ['schtasks /create, reg add …\\Run, sc create, systemctl enable, authorized_keys'],
    toVerify: [
      'Ce que lance la persistance',
      'Date de création et compte créateur',
      'Présence sur d’autres postes'
    ],
    questions: ['La persistance correspond-elle à un logiciel déployé par l’entreprise ?'],
    handling: ESCALATE,
    mitreTactics: ['Persistence', 'Privilege Escalation']
  },
  {
    id: 'recon',
    label: 'Reconnaissance interne',
    baseSeverity: 'medium',
    definition: 'Collecte d’informations sur le poste, le réseau et le domaine.',
    howItWorks: 'Commandes whoami, net, nltest, ipconfig, outils AdFind ou BloodHound, scanners réseau.',
    impacts: ['Signal précoce d’intrusion : prépare élévation et mouvement latéral'],
    artefacts: ['Rafale de commandes de découverte', 'Collecteurs BloodHound, nmap'],
    toVerify: [
      'Contexte : support informatique, script d’inventaire, audit planifié ?',
      'Commandes suivantes'
    ],
    questions: ['Qui exécutait ces commandes et pourquoi ?'],
    handling: ESCALATE,
    mitreTactics: ['Discovery']
  },
  {
    id: 'hacktool',
    label: 'Outil d’attaque (hacktool)',
    baseSeverity: 'medium',
    definition:
      'Outil offensif connu (cassage de mots de passe, relais, élévation, audit AD) présent sur le poste.',
    howItWorks: 'Peut être utilisé par un attaquant ou par une équipe d’audit autorisée.',
    impacts: ['Selon l’usage : de l’audit légitime à la compromission du domaine'],
    artefacts: ['Responder, CrackMapExec, hashcat, WinPEAS, Certipy…'],
    toVerify: [
      'Existence d’une mission d’audit autorisée couvrant ce poste et cette date',
      'Utilisateur et origine de l’outil'
    ],
    questions: ['L’outil a-t-il été exécuté ou seulement déposé ?'],
    handling: ESCALATE,
    mitreTactics: ['Resource Development', 'Credential Access']
  },
  {
    id: 'rmm',
    label: 'Outil de prise en main à distance (RMM)',
    baseSeverity: 'medium',
    definition:
      'Logiciel légitime de télémaintenance (AnyDesk, TeamViewer, ScreenConnect…) pouvant être détourné.',
    howItWorks:
      'Installé par un attaquant ou lors d’une arnaque au support technique pour garder un accès discret.',
    impacts: ['Accès distant non contrôlé au poste'],
    artefacts: ['Binaire RMM dans un dossier utilisateur', 'Installation récente non référencée'],
    toVerify: [
      'L’outil figure-t-il dans la liste des outils approuvés ?',
      'Qui l’a installé et quand ?',
      'Sessions distantes récentes'
    ],
    questions: ['L’utilisateur a-t-il été contacté par un prétendu support ?'],
    handling: ESCALATE,
    mitreTactics: ['Command and Control']
  },
  {
    id: 'cryptominer',
    label: 'Mineur de cryptomonnaie',
    baseSeverity: 'medium',
    definition:
      'Programme utilisant les ressources du poste ou du serveur pour miner de la cryptomonnaie au profit d’un tiers.',
    howItWorks:
      'Connexion à un pool (stratum), forte consommation processeur, souvent installé après compromission d’un serveur.',
    impacts: ['Dégradation des performances, surcoût énergétique', 'Révèle une compromission sous-jacente'],
    artefacts: ['xmrig, stratum+tcp://, --donate-level'],
    toVerify: ['Vecteur d’installation', 'Autres serveurs concernés'],
    questions: ['Comment le mineur a-t-il été installé ?'],
    handling: ESCALATE,
    mitreTactics: ['Impact']
  },
  {
    id: 'pup',
    label: 'Logiciel potentiellement indésirable (PUP / adware)',
    baseSeverity: 'low',
    definition:
      'Logiciel non malveillant au sens strict mais indésirable : publicités, barres d’outils, offres groupées.',
    howItWorks: 'Installé avec un autre logiciel gratuit ; modifie le navigateur ou affiche des publicités.',
    impacts: ['Collecte de données de navigation', 'Non-conformité à la politique logicielle'],
    artefacts: ['Classification PUP/adware par la source'],
    toVerify: ['Origine de l’installation', 'Conformité à la politique logicielle'],
    questions: ['Le logiciel est-il nécessaire à l’utilisateur ?'],
    handling:
      'Traiter selon la politique logicielle de l’entreprise ; ne pas lever la quarantaine sans validation.',
    mitreTactics: []
  },
  {
    id: 'ai-agent',
    label: 'Activité d’un assistant ou agent IA',
    baseSeverity: 'low',
    definition:
      'Commandes exécutées par un assistant ou agent IA (Claude, ChatGPT, Copilot, Cursor…) au nom de l’utilisateur.',
    howItWorks:
      'L’agent lance des interpréteurs et des outils de développement ; une action peut être demandée par l’utilisateur ou induite par un contenu piégé (injection de prompt).',
    impacts: ['Actions non souhaitées sur le poste ou le code', 'Fuite de données vers un service externe'],
    artefacts: ['Application IA parente d’un shell', 'Commandes dans des dépôts de code'],
    toVerify: [
      'Demande initiale de l’utilisateur',
      'Usage autorisé de l’outil IA',
      'Fichiers ou données manipulés'
    ],
    questions: [
      'L’action correspondait-elle à la demande de l’utilisateur ?',
      'Un contenu externe a-t-il pu orienter l’agent ?'
    ],
    handling:
      'Documenter le contexte dans l’onglet « Agent IA » et appliquer la politique d’usage de l’IA de l’entreprise.',
    mitreTactics: ['Execution']
  },
  {
    id: 'suspicious-script',
    label: 'Script ou commande suspecte (générique)',
    baseSeverity: 'low',
    definition:
      'Exécution de script ou d’interpréteur sans autre indice permettant de rattacher une famille précise.',
    howItWorks: 'PowerShell, cmd, wscript ou bash exécutant une commande que la source a jugée suspecte.',
    impacts: ['Variable : à déterminer par l’analyse'],
    artefacts: ['Ligne de commande de l’interpréteur'],
    toVerify: ['Objet du script', 'Processus parent et utilisateur'],
    questions: ['Le script est-il connu de l’équipe informatique ?'],
    handling: ESCALATE,
    mitreTactics: ['Execution']
  }
];

export const familyById = (id: FamilyId): ThreatFamily => FAMILIES.find((f) => f.id === id)!;

/**
 * Familles « génériques » : leurs indices (téléchargement, dossier temporaire, binaire non signé,
 * interpréteur) se retrouvent dans presque toutes les chaînes d'attaque. Leur score issu des règles
 * est plafonné pour qu'une accumulation d'indices génériques ne masque pas une famille spécifique.
 */
export const GENERIC_RULE_CAP: Partial<Record<FamilyId, number>> = {
  loader: 4,
  'suspicious-script': 2,
  fileless: 5
};

/** Poids des constats de règles par famille (déduction). */
export const RULE_SIGNALS: Readonly<Record<string, readonly (readonly [FamilyId, number])[]>> = {
  'SIA-R001': [['suspicious-script', 1]],
  'SIA-R002': [
    ['fileless', 2],
    ['loader', 1]
  ],
  'SIA-R003': [
    ['suspicious-script', 1],
    ['loader', 1]
  ],
  'SIA-R004': [['loader', 2]],
  'SIA-R005': [['loader', 1]],
  'SIA-R006': [
    ['phishing', 5],
    ['loader', 2]
  ],
  'SIA-R007': [
    ['persistence', 2],
    ['rat', 1]
  ],
  'SIA-R008': [['loader', 2]],
  'SIA-R009': [['ai-agent', 3]],
  'SIA-R010': [['ai-agent', 3]],
  'SIA-R011': [['fileless', 2]],
  'SIA-R012': [['credential-theft', 5]],
  'SIA-R013': [
    ['ransomware', 4],
    ['defense-evasion', 1]
  ],
  'SIA-R014': [
    ['recon', 2],
    ['intrusion', 1]
  ],
  'SIA-R015': [
    ['recon', 3],
    ['intrusion', 2]
  ],
  'SIA-R016': [
    ['recon', 2],
    ['worm', 1]
  ],
  'SIA-R017': [
    ['credential-theft', 5],
    ['intrusion', 1]
  ],
  'SIA-R018': [['infostealer', 5]],
  'SIA-R019': [
    ['credential-theft', 5],
    ['intrusion', 2]
  ],
  'SIA-R020': [['intrusion', 3]],
  'SIA-R021': [
    ['intrusion', 2],
    ['persistence', 1]
  ],
  'SIA-R022': [
    ['persistence', 3],
    ['rat', 1]
  ],
  'SIA-R023': [['persistence', 2]],
  'SIA-R024': [
    ['persistence', 2],
    ['intrusion', 1]
  ],
  'SIA-R025': [
    ['defense-evasion', 4],
    ['ransomware', 1]
  ],
  'SIA-R026': [
    ['defense-evasion', 3],
    ['intrusion', 1]
  ],
  'SIA-R027': [
    ['fileless', 3],
    ['rat', 1]
  ],
  'SIA-R028': [
    ['loader', 2],
    ['defense-evasion', 1]
  ],
  'SIA-R029': [['fileless', 2]],
  'SIA-R030': [['rat', 5]],
  'SIA-R031': [['intrusion', 2]],
  'SIA-R032': [['exploit', 5]],
  'SIA-R033': [['exploit', 4]],
  'SIA-R034': [['phishing', 5]],
  'SIA-R035': [['intrusion', 5]],
  'SIA-R036': [['rmm', 6]],
  'SIA-R037': [
    ['rat', 2],
    ['exfiltration', 1]
  ],
  'SIA-R038': [
    ['rat', 5],
    ['intrusion', 2]
  ],
  'SIA-R039': [['exfiltration', 5]],
  'SIA-R040': [
    ['infostealer', 2],
    ['rat', 2]
  ],
  'SIA-R041': [['ransomware', 7]],
  'SIA-R042': [['ransomware', 3]],
  'SIA-R043': [['cryptominer', 7]],
  'SIA-R044': [['wiper', 7]],
  'SIA-R045': [['ransomware', 3]],
  // R046 reprend la classification de la source, déjà comptée par SOURCE_KEYWORDS : poids minimal.
  'SIA-R046': [['pup', 1]],
  'SIA-R047': [['hacktool', 5]],
  'SIA-R048': [['worm', 5]]
};

/** Mots-clés de la classification / du nom de détection fournis par la source (observés). */
export const SOURCE_KEYWORDS: readonly (readonly [RegExp, FamilyId])[] = [
  [/ransom/, 'ransomware'],
  [/wiper|destruct/, 'wiper'],
  [/stealer|spyware|keylog|password ?steal|banker|banking/, 'infostealer'],
  [/credential|mimikatz|lsass|kerberoast/, 'credential-theft'],
  [/backdoor|\brat\b|remote ?access ?trojan|cobalt|beacon|meterpreter|\bc2\b|reverse ?shell/, 'rat'],
  [/lateral|psexec/, 'intrusion'],
  [/exfil/, 'exfiltration'],
  [/exploit|webshell|web shell|\bcve-\d{4}/, 'exploit'],
  [/tamper|defense ?evasion|amsi/, 'defense-evasion'],
  [/\bworm\b/, 'worm'],
  [/miner|coinmine|cryptojack/, 'cryptominer'],
  [/\b(pup|pua|adware|toolbar|bundler|riskware|grayware)\b/, 'pup'],
  [/hack ?tool/, 'hacktool'],
  [/phish|maldoc|macro/, 'phishing'],
  [/dropper|downloader|loader|trojan/, 'loader'],
  [/fileless|lolbin|living ?off|\.?net assembly|reflective|in-?memory|code cave/, 'fileless'],
  [/(encoded|obfuscated) (powershell|cmd)|execution policy/, 'suspicious-script']
];

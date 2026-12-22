/**
 * Règles comportementales étendues, organisées par tactique ATT&CK et par plateforme
 * (Windows, Linux, macOS). Toutes passives : elles lisent les données importées et produisent des
 * constats « déduits », jamais une conclusion. Les expressions régulières n'ont pas de
 * quantificateurs imbriqués et opèrent sur des champs tronqués à MAX_SCAN caractères.
 */
import type { Incident } from '../domain/types';
import { lc, type DetectionRule } from './rule';
import { eachProcess, label, parentOf, SHELLS, snippet, type Ev } from './helpers';

type Pattern = readonly [RegExp | string, string];

const hit = (hay: string, p: RegExp | string): boolean =>
  typeof p === 'string' ? hay.includes(p) : p.test(hay);

/** Règle par motifs sur « nom + ligne de commande » de chaque processus. */
function patterns(list: readonly Pattern[]) {
  return (inc: Incident): Ev[] =>
    eachProcess(inc, (_p, cmd, name) => {
      const hay = `${name} ${cmd}`;
      for (const [pat, what] of list) if (hit(hay, pat)) return `${what} : ${snippet(hay.trim())}`;
      return null;
    });
}

/** Texte des noms de détection, classification et chemins de fichiers de l'incident. */
function incidentText(inc: Incident): string {
  return lc(
    [
      inc.detectionName?.value,
      inc.classification?.value,
      ...inc.files.map((f) => f.value),
      ...inc.indicators.map((i) => `${i.category ?? ''} ${i.description}`)
    ].join(' \n ')
  );
}

const ATTACK = (id: string): string => `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;

const common = { version: '1.0', references: [] as string[] };

export const EXTENDED_RULES: readonly DetectionRule[] = [
  // ───────────── Découverte ─────────────
  {
    ...common,
    id: 'SIA-R014',
    title: 'Rafale de commandes de reconnaissance',
    description: 'Au moins trois commandes de découverte distinctes dans un même incident.',
    conditions:
      'Au moins 3 parmi : whoami, net user/group/localgroup/view, nltest, ipconfig /all, systeminfo, quser, arp -a, route print, netstat -ano, tasklist, id, uname -a, hostname, ifconfig.',
    rationale: 'Un attaquant prend connaissance de son environnement juste après l’accès initial.',
    requiredData: ['Ligne de commande'],
    confidence: 'medium',
    limitations: 'Scripts d’inventaire et support informatique produisent les mêmes commandes.',
    mitre: ['T1033', 'T1087', 'T1016', 'T1082', 'T1057', 'T1018'],
    references: [ATTACK('T1087')],
    evaluate: (inc) => {
      const keys: Pattern[] = [
        [/\bwhoami\b/, 'whoami'],
        [/\bnet1?(\.exe)?\s+(user|group|localgroup|view|accounts|share)\b/, 'net'],
        ['nltest', 'nltest'],
        [/ipconfig(\.exe)?\s+\/all/, 'ipconfig /all'],
        ['systeminfo', 'systeminfo'],
        [/\bquser\b|\bquery\s+user\b/, 'quser'],
        [/\barp(\.exe)?\s+-a\b/, 'arp -a'],
        ['route print', 'route print'],
        [/netstat(\.exe)?\s+-\w*a/, 'netstat'],
        [/\btasklist\b|\bps\s+aux\b/, 'liste des processus'],
        [/\buname\s+-a\b|\bid\s*$|\bhostname\b|\bifconfig\b/, 'découverte Unix']
      ];
      const found = new Map<string, Ev>();
      for (const p of inc.processes) {
        const cmd = lc(p.commandLine?.value);
        for (const [pat, k] of keys)
          if (!found.has(k) && hit(cmd, pat))
            found.set(k, { text: `${k} : ${snippet(cmd)}`, source: p.commandLine?.sources[0] });
      }
      return found.size >= 3 ? [...found.values()] : [];
    }
  },
  {
    ...common,
    id: 'SIA-R015',
    title: 'Énumération Active Directory',
    description: 'Outils ou cmdlets d’énumération du domaine.',
    conditions:
      'sharphound, bloodhound, adfind, dsquery, powerview (get-domain*, get-netuser, find-localadminaccess), ldapsearch, get-aduser -filter *.',
    rationale: 'La cartographie du domaine prépare l’élévation de privilèges et le mouvement latéral.',
    requiredData: ['Nom de processus ou ligne de commande'],
    confidence: 'high',
    limitations: 'Audits AD légitimes (à rapprocher d’une mission planifiée).',
    mitre: ['T1087.002', 'T1069.002', 'T1482'],
    references: [ATTACK('T1087.002')],
    evaluate: patterns([
      [/sharphound|bloodhound/, 'Collecteur BloodHound'],
      ['adfind', 'AdFind'],
      [/\bdsquery\b/, 'dsquery'],
      [
        /get-domain(user|computer|group|trust|controller)|get-net(user|computer|group|domain)|find-localadminaccess|invoke-sharefinder/,
        'PowerView'
      ],
      ['ldapsearch', 'ldapsearch'],
      [/get-ad(user|computer|group)\s+-filter\s+\*/, 'Énumération AD (module ActiveDirectory)'],
      [/nltest(\.exe)?\s+\/(domain_trusts|dclist)/, 'nltest (approbations / contrôleurs)']
    ])
  },
  {
    ...common,
    id: 'SIA-R016',
    title: 'Outil de balayage réseau',
    description: 'Scanner de ports ou d’adresses exécuté sur le poste.',
    conditions: 'nmap, masscan, zmap, advanced_ip_scanner, angry ip scanner, netscan, rustscan.',
    rationale: 'Le balayage interne précède la propagation.',
    requiredData: ['Nom de processus ou ligne de commande'],
    confidence: 'medium',
    limitations: 'Usage par les équipes réseau ou sécurité.',
    mitre: ['T1046'],
    references: [ATTACK('T1046')],
    evaluate: patterns([
      [/\bnmap\b|\bmasscan\b|\bzmap\b|\brustscan\b/, 'Scanner de ports'],
      [/advanced_ip_scanner|advanced ip scanner|ipscan|angry ?ip|netscan\.exe/, 'Scanner d’adresses']
    ])
  },
  // ───────────── Accès aux identifiants ─────────────
  {
    ...common,
    id: 'SIA-R017',
    title: 'Extraction de bases d’identifiants (SAM, NTDS, LSA)',
    description: 'Sauvegarde des ruches SAM/SYSTEM/SECURITY ou copie de NTDS.dit.',
    conditions:
      'reg save hklm\\sam|system|security, ntdsutil … ifm, copie de ntds.dit, secretsdump, esentutl /y … ntds.',
    rationale: 'Permet le craquage hors ligne de tous les comptes locaux ou du domaine.',
    requiredData: ['Ligne de commande'],
    confidence: 'high',
    limitations: 'Sauvegardes système exceptionnelles (rares).',
    mitre: ['T1003.002', 'T1003.003', 'T1003.004'],
    references: [ATTACK('T1003.002'), ATTACK('T1003.003')],
    evaluate: patterns([
      [/reg(\.exe)?\s+save\s+hklm\\(sam|system|security)\b/, 'Sauvegarde de ruche sensible'],
      [/ntdsutil.*\bifm\b|ntds\.dit/, 'Accès à NTDS.dit'],
      ['secretsdump', 'secretsdump (Impacket)'],
      [/lsadump::|lsa_secrets/, 'Secrets LSA']
    ])
  },
  {
    ...common,
    id: 'SIA-R018',
    title: 'Vol d’identifiants navigateur, coffre ou fichiers',
    description: 'Accès aux magasins d’identifiants des navigateurs ou recherche de mots de passe.',
    conditions:
      'lazagne, « login data », key4.db, logins.json, cookies.sqlite, cmdkey /list, vaultcmd, findstr|grep -i password, unattend.xml, .kdbx.',
    rationale: 'Les voleurs d’informations (infostealers) ciblent ces fichiers en priorité.',
    requiredData: ['Ligne de commande ou chemin de fichier'],
    confidence: 'high',
    limitations: 'Outils de sauvegarde de profils navigateur.',
    mitre: ['T1555.003', 'T1555.004', 'T1552.001', 'T1539'],
    references: [ATTACK('T1555.003')],
    evaluate: (inc) => {
      const ev = patterns([
        ['lazagne', 'LaZagne'],
        [/login data|key4\.db|logins\.json|local state/, 'Magasin d’identifiants navigateur'],
        [/cookies(\.sqlite)?\b.*(chrome|edge|firefox|mozilla|brave)/, 'Cookies de session navigateur'],
        [/cmdkey(\.exe)?\s+\/list|vaultcmd/, 'Gestionnaire d’identifiants Windows'],
        [
          /(findstr|grep)\s+(?:[-/]\w{1,20}\s{1,5}){0,10}"?(password|passwd|pwd)/,
          'Recherche de mots de passe'
        ],
        [/unattend\.xml|sysprep\.xml|\.kdbx\b/, 'Fichier contenant des secrets']
      ])(inc);
      const files = incidentText(inc);
      if (
        !ev.length &&
        /\\(google\\chrome|microsoft\\edge|bravesoftware)[^\n]*\\user data\\[^\n]*(login data|cookies)/.test(
          files
        )
      )
        ev.push({ text: 'Fichier d’identifiants navigateur référencé par la détection' });
      return ev;
    }
  },
  {
    ...common,
    id: 'SIA-R019',
    title: 'Attaque Kerberos',
    description: 'Kerberoasting, AS-REP roasting, pass-the-ticket ou forge de tickets.',
    conditions: 'rubeus, kerberoast, asreproast, asktgt, golden/silver ticket, kerberos::, getuserspns.',
    rationale: 'Les tickets volés ou forgés donnent un accès durable au domaine.',
    requiredData: ['Ligne de commande ou nom de processus'],
    confidence: 'high',
    limitations: 'Exercices Red Team autorisés.',
    mitre: ['T1558.003', 'T1558.004', 'T1550.003', 'T1558.001'],
    references: [ATTACK('T1558')],
    evaluate: patterns([
      ['rubeus', 'Rubeus'],
      [/kerberoast|getuserspns/, 'Kerberoasting'],
      [/asreproast|getnpusers/, 'AS-REP roasting'],
      [/\basktgt\b|\bptt\b|kerberos::ptt/, 'Pass-the-ticket'],
      [/kerberos::golden|golden\s+ticket|\/krbtgt:/, 'Golden ticket']
    ])
  },
  // ───────────── Élévation de privilèges ─────────────
  {
    ...common,
    id: 'SIA-R020',
    title: 'Contournement de l’UAC ou exploitation de privilèges',
    description: 'Techniques connues de contournement UAC et outils « potato » / impression.',
    conditions:
      'ms-settings\\shell\\open\\command, mscfile\\shell\\open\\command, fodhelper, computerdefaults, eventvwr + registre, juicypotato, printspoofer, godpotato, roguepotato, sweetpotato.',
    rationale: 'Ces techniques donnent les droits administrateur ou SYSTEM sans authentification.',
    requiredData: ['Ligne de commande ou nom de processus'],
    confidence: 'high',
    limitations: 'Les noms seuls ne suffisent pas : fodhelper est légitime sans modification du registre.',
    mitre: ['T1548.002', 'T1134.001', 'T1068'],
    references: [ATTACK('T1548.002')],
    evaluate: patterns([
      [/(ms-settings|mscfile|exefile)\\shell\\open\\command/, 'Détournement de clé shell\\open (UAC)'],
      [
        /(juicy|rogue|god|sweet|local|rotten)potato|printspoofer|efspotato/,
        'Exploitation d’impersonation (Potato)'
      ],
      [/\bgetsystem\b|token::elevate/, 'Élévation de jeton']
    ])
  },
  {
    ...common,
    id: 'SIA-R021',
    title: 'Élévation ou persistance Linux / macOS',
    description: 'Modification de sudoers, bit SUID, préchargement de bibliothèque, clés SSH autorisées.',
    conditions:
      '/etc/sudoers, chmod u+s / chmod 4755, ld_preload, /etc/ld.so.preload, authorized_keys, useradd/usermod -ag sudo|wheel, /etc/passwd.',
    rationale: 'Mécanismes classiques d’obtention ou de maintien d’un accès root.',
    requiredData: ['Ligne de commande'],
    confidence: 'medium',
    limitations: 'Administration système légitime.',
    mitre: ['T1548.003', 'T1548.001', 'T1574.006', 'T1098.004', 'T1136.001'],
    references: [ATTACK('T1548')],
    evaluate: patterns([
      [/\/etc\/sudoers/, 'Modification de sudoers'],
      [/chmod\s+(u\+s|[0-7]?4[0-7]{3})\b/, 'Positionnement du bit SUID'],
      [/ld_preload|\/etc\/ld\.so\.preload/, 'Préchargement de bibliothèque'],
      ['authorized_keys', 'Ajout de clé SSH autorisée'],
      [/usermod\s+.*-a?g\s*(sudo|wheel|admin)\b/, 'Ajout au groupe administrateur'],
      [/>>?\s*\/etc\/(passwd|shadow)\b/, 'Écriture dans /etc/passwd ou /etc/shadow']
    ])
  },
  // ───────────── Persistance ─────────────
  {
    ...common,
    id: 'SIA-R022',
    title: 'Persistance avancée Windows',
    description: 'Abonnement WMI, IFEO, Winlogon, fonctions d’accessibilité, COM, AppInit.',
    conditions:
      '__eventfilter / commandlineeventconsumer, image file execution options + debugger, winlogon\\(userinit|shell), sethc.exe/utilman.exe remplacé, appinit_dlls, inprocserver32.',
    rationale: 'Persistances discrètes, rarement utilisées par des logiciels légitimes.',
    requiredData: ['Ligne de commande'],
    confidence: 'high',
    limitations: 'Certains logiciels de sécurité ou d’accessibilité utilisent IFEO.',
    mitre: ['T1546.003', 'T1546.012', 'T1547.004', 'T1546.008', 'T1546.010', 'T1546.015'],
    references: [ATTACK('T1546')],
    evaluate: patterns([
      [/__eventfilter|commandlineeventconsumer|activescripteventconsumer/, 'Abonnement d’événement WMI'],
      [/image file execution options.*debugger/, 'Détournement IFEO (débogueur)'],
      [/winlogon\\?\s*.*\b(userinit|shell)\b/, 'Clé Winlogon'],
      [/(sethc|utilman|osk|magnify|narrator)\.exe/, 'Fonction d’accessibilité (porte dérobée de connexion)'],
      ['appinit_dlls', 'AppInit_DLLs'],
      [/inprocserver32|treatas/, 'Détournement COM']
    ])
  },
  {
    ...common,
    id: 'SIA-R023',
    title: 'Persistance Linux / macOS',
    description: 'Unité systemd, profil de shell, LaunchDaemon, élément de connexion ou rc.local.',
    conditions:
      '/etc/systemd/system/*.service, systemctl enable, .bashrc/.profile/.zshrc modifié, /library/launchdaemons, launchctl load, rc.local, /etc/cron.*, at.',
    rationale: 'Maintien d’accès après redémarrage sur les systèmes Unix.',
    requiredData: ['Ligne de commande'],
    confidence: 'medium',
    limitations: 'Installation de services légitimes.',
    mitre: ['T1543.002', 'T1546.004', 'T1543.004', 'T1053.003', 'T1037.004'],
    references: [ATTACK('T1543.002')],
    evaluate: patterns([
      [/\/etc\/systemd\/system\/[^\s]*\.service|systemctl\s+enable/, 'Service systemd'],
      [/>>?\s*~?[^\s]*\/\.(bashrc|bash_profile|profile|zshrc)\b/, 'Modification de profil de shell'],
      [/\/library\/launch(daemons|agents)|launchctl\s+(load|bootstrap)/, 'LaunchDaemon / LaunchAgent'],
      [/\/etc\/rc\.local|\/etc\/cron\.(d|daily|hourly)/, 'Script de démarrage ou cron système']
    ])
  },
  {
    ...common,
    id: 'SIA-R024',
    title: 'Création ou modification de compte',
    description: 'Ajout d’utilisateur ou ajout à un groupe privilégié.',
    conditions:
      'net user … /add, net localgroup administrat… /add, new-localuser, add-localgroupmember, add-adgroupmember, useradd, dscl . -create.',
    rationale: 'Un compte créé par l’attaquant garantit un accès de secours.',
    requiredData: ['Ligne de commande'],
    confidence: 'medium',
    limitations: 'Provisionnement de comptes par l’équipe informatique.',
    mitre: ['T1136.001', 'T1136.002', 'T1098'],
    references: [ATTACK('T1136')],
    evaluate: patterns([
      [/net1?(\.exe)?\s+user\s+\S+\s+\S*\s*\/add/, 'Création de compte local'],
      [/net1?(\.exe)?\s+(local)?group\s+.*\/add/, 'Ajout à un groupe'],
      [/new-localuser|add-localgroupmember|add-adgroupmember|new-aduser/, 'Gestion de comptes PowerShell'],
      [/\buseradd\b|\badduser\b|dscl\s+\.\s+-create/, 'Création de compte Unix / macOS']
    ])
  },
  // ───────────── Évasion de défense ─────────────
  {
    ...common,
    id: 'SIA-R025',
    title: 'Neutralisation de l’antivirus, du pare-feu ou de l’EDR',
    description: 'Arrêt, désinstallation ou affaiblissement des protections du poste.',
    conditions:
      'netsh advfirewall … state off, add-mppreference -exclusion*, sc stop|config windefend|sense, uninstall-windowsfeature defender, sentinelctl unload|unprotect, taskkill /im de produits de sécurité, setenforce 0, ufw disable, spctl --master-disable.',
    rationale: 'L’attaquant désactive les protections avant d’agir.',
    requiredData: ['Ligne de commande'],
    confidence: 'high',
    limitations:
      'Une opération de maintenance autorisée peut produire la même commande : la vérifier auprès du responsable du poste. L’outil ne recommande jamais de désactiver une protection.',
    mitre: ['T1562.001', 'T1562.004'],
    references: [ATTACK('T1562.001')],
    evaluate: patterns([
      [/netsh(\.exe)?\s+(advfirewall|firewall)\s+.*(state\s+off|opmode\s+disable)/, 'Pare-feu désactivé'],
      [/add-mppreference\s+.*-exclusion(path|process|extension)/, 'Exclusion Defender ajoutée'],
      [
        /\bsc(\.exe)?\s+(stop|config|delete)\s+(windefend|sense|wdnissvc|sentinelagent|sentinelone)/,
        'Service de sécurité arrêté ou modifié'
      ],
      [
        /sentinelctl\s+(unload|unprotect|disable)|uninstall.*sentinel/,
        'Tentative de neutralisation de l’agent SentinelOne'
      ],
      [
        /taskkill(\.exe)?\s+.*\/im\s+\S*(msmpeng|sentinel|csfalcon|cb\.exe|mbam|avp|ekrn)/,
        'Arrêt forcé d’un produit de sécurité'
      ],
      [
        /\bsetenforce\s+0\b|ufw\s+disable|systemctl\s+(stop|disable)\s+(firewalld|apparmor|auditd)/,
        'Protection Linux désactivée'
      ],
      [/spctl\s+--master-disable|csrutil\s+disable/, 'Protection macOS désactivée']
    ])
  },
  {
    ...common,
    id: 'SIA-R026',
    title: 'Effacement de traces',
    description: 'Suppression de journaux, de l’historique ou du journal USN.',
    conditions:
      'wevtutil cl, clear-eventlog, remove-eventlog, fsutil usn deletejournal, history -c, rm …bash_history, unset histfile, shred, sdelete, timestomp.',
    rationale: 'L’effacement des journaux gêne l’investigation et signale une intention malveillante.',
    requiredData: ['Ligne de commande'],
    confidence: 'high',
    limitations:
      'Rotation de journaux paramétrée par l’administrateur (rare en ligne de commande interactive).',
    mitre: ['T1070.001', 'T1070.003', 'T1070.004', 'T1070.006'],
    references: [ATTACK('T1070')],
    evaluate: patterns([
      [/wevtutil(\.exe)?\s+(cl|clear-log)\b|clear-eventlog|remove-eventlog/, 'Journaux d’événements effacés'],
      [/fsutil(\.exe)?\s+usn\s+deletejournal/, 'Journal USN supprimé'],
      [/history\s+-c|bash_history|unset\s+histfile|histsize=0/, 'Historique de shell effacé'],
      [/\bshred\b|sdelete|cipher(\.exe)?\s+\/w/, 'Effacement sécurisé de fichiers'],
      [/timestomp|\.(creationtime|lastwritetime)\s*=/, 'Modification d’horodatage de fichier']
    ])
  },
  {
    ...common,
    id: 'SIA-R027',
    title: 'Injection de code ou exécution en mémoire',
    description: 'Chargement réflexif, injection dans un autre processus, contournement AMSI ou ETW.',
    conditions:
      'invoke-reflectivepeinjection, [reflection.assembly]::load, virtualalloc + createremotethread, amsiutils / amsiinitfailed, etweventwrite, invoke-shellcode, donut, sharpinjector.',
    rationale: 'L’exécution en mémoire évite l’écriture sur disque et la détection par signature.',
    requiredData: ['Ligne de commande'],
    confidence: 'high',
    limitations: 'Certains outils d’administration chargent des assemblys en mémoire.',
    mitre: ['T1055', 'T1620', 'T1562.001'],
    references: [ATTACK('T1055'), ATTACK('T1620')],
    evaluate: patterns([
      [/amsiutils|amsiinitfailed|amsiscanbuffer|amsicontext/, 'Contournement AMSI'],
      [/etweventwrite|nttraceevent/, 'Neutralisation ETW'],
      [/invoke-reflectivepeinjection|invoke-shellcode|\[reflection\.assembly\]::load/, 'Chargement réflexif'],
      [
        /virtualalloc[\s\S]{0,400}createremotethread|writeprocessmemory/,
        'Injection dans un processus distant'
      ],
      [/\bdonut\b|sharpinjector|process ?hollowing/, 'Outil d’injection']
    ])
  },
  {
    ...common,
    id: 'SIA-R028',
    title: 'Usurpation d’identité de fichier ou de processus',
    description: 'Binaire système hors de son emplacement, double extension ou caractère d’inversion.',
    conditions:
      'svchost.exe, lsass.exe, csrss.exe, smss.exe, winlogon.exe, services.exe, explorer.exe exécutés hors de C:\\Windows ; extensions .pdf.exe, .docx.exe, .jpg.scr… ; caractère U+202E dans un nom.',
    rationale: 'Les maliciels empruntent le nom de processus de confiance pour passer inaperçus.',
    requiredData: ['Nom et chemin de processus, ou chemin de fichier'],
    confidence: 'high',
    limitations: 'Chemins tronqués ou normalisés différemment par la source.',
    mitre: ['T1036.005', 'T1036.007', 'T1036.002'],
    references: [ATTACK('T1036')],
    evaluate: (inc) => {
      const SYS = [
        'svchost.exe',
        'lsass.exe',
        'csrss.exe',
        'smss.exe',
        'winlogon.exe',
        'services.exe',
        'explorer.exe',
        'lsm.exe',
        'spoolsv.exe',
        'taskhostw.exe'
      ];
      const out: Ev[] = [];
      for (const p of inc.processes) {
        const path = lc(p.path?.value);
        const name = path.slice(Math.max(path.lastIndexOf('\\'), path.lastIndexOf('/')) + 1);
        if (
          path.includes('\\') &&
          SYS.includes(name) &&
          !/^[a-z]:\\windows\\(system32|syswow64|explorer\.exe)/.test(path) &&
          !path.startsWith('\\device\\harddiskvolume')
        )
          out.push({
            text: `${name} exécuté hors de C:\\Windows : ${snippet(path)}`,
            source: p.path?.sources[0]
          });
      }
      const all = [
        ...inc.processes.map((p) => lc(p.path?.value ?? p.name?.value)),
        ...inc.files.map((f) => lc(f.value))
      ];
      for (const v of all) {
        if (/\.(pdf|docx?|xlsx?|jpe?g|png|txt|zip)\.(exe|scr|com|pif|bat|cmd|js|vbs|lnk)\b/.test(v))
          out.push({ text: `Double extension : ${snippet(v)}` });
        if (v.includes('\u202e')) out.push({ text: 'Caractère d’inversion de sens (U+202E) dans un nom' });
      }
      return out;
    }
  },
  {
    ...common,
    id: 'SIA-R029',
    title: 'Exécution via binaire système détourné (étendue)',
    description: 'LOLBins de téléchargement ou d’exécution indirecte non couverts par SIA-R011.',
    conditions:
      'bitsadmin /transfer, esentutl /y … http, expand + url, odbcconf /a regsvr, cmstp /s, forfiles /c, pcalua -a, wmic … xsl, msiexec /q … http, mavinject, regasm/regsvcs, presentationhost, control.exe .cpl.',
    rationale: 'Ces binaires signés exécutent du code tiers sans éveiller l’attention.',
    requiredData: ['Ligne de commande'],
    confidence: 'medium',
    limitations: 'Usages d’administration (msiexec en particulier).',
    mitre: ['T1218.003', 'T1218.007', 'T1218.008', 'T1218.009', 'T1220', 'T1197'],
    references: [ATTACK('T1218')],
    evaluate: patterns([
      [/bitsadmin(\.exe)?\s+.*\/(transfer|addfile)/, 'BITS (transfert de fichier)'],
      [/msiexec(\.exe)?\s+.*\/q.*https?:/, 'msiexec installant depuis une URL'],
      [/cmstp(\.exe)?\s+.*\/s\b/, 'cmstp'],
      [/odbcconf(\.exe)?\s+.*(\/a|-a)\s*\{?regsvr/, 'odbcconf'],
      [/wmic(\.exe)?\s+.*\/format:\s*["']?(https?:|.*\.xsl)/, 'WMIC + XSL distant'],
      [/\bforfiles(\.exe)?\s+.*\/c\b|pcalua(\.exe)?\s+-a/, 'Exécution indirecte'],
      [
        /\bmavinject\b|\bregasm(\.exe)?\b|\bregsvcs(\.exe)?\b|presentationhost(\.exe)?/,
        'Proxy d’exécution .NET / injection'
      ],
      [/control(\.exe)?\s+\S+\.cpl/, 'Élément de panneau de configuration']
    ])
  },
  // ───────────── Exécution ─────────────
  {
    ...common,
    id: 'SIA-R030',
    title: 'Interpréteur de commandes inversé (reverse shell)',
    description: 'Ouverture d’un shell connecté à une machine distante.',
    conditions:
      '/dev/tcp/, nc|ncat -e, socat … exec:, python -c … socket + subprocess, powershell net.sockets.tcpclient, mkfifo + nc, php -r fsockopen, perl -e socket.',
    rationale: 'Donne à l’attaquant un contrôle interactif du poste.',
    requiredData: ['Ligne de commande'],
    confidence: 'high',
    limitations: 'Tests d’intrusion autorisés.',
    mitre: ['T1059.004', 'T1059.006', 'T1059.001', 'T1095'],
    references: [ATTACK('T1059')],
    evaluate: patterns([
      [/\/dev\/(tcp|udp)\//, 'Redirection /dev/tcp'],
      [/\b(nc|ncat|netcat)(\.exe)?\s+.*-(e|c)\s/, 'Netcat avec exécution'],
      [/socat\s+.*exec:/, 'socat exec'],
      [/import\s+socket[\s\S]{0,200}(subprocess|pty)|pty\.spawn/, 'Shell Python'],
      [/net\.sockets\.tcpclient|system\.net\.sockets/, 'Socket PowerShell'],
      [/mkfifo[\s\S]{0,120}\bnc\b/, 'FIFO + netcat'],
      [/fsockopen|perl\s+-e\s+.*socket/, 'Shell PHP / Perl']
    ])
  },
  {
    ...common,
    id: 'SIA-R031',
    title: 'Exécution distante WMI / service',
    description: 'Création de processus par WMI ou service à des fins d’exécution.',
    conditions:
      'wmic … process call create, invoke-wmimethod … win32_process, invoke-cimmethod … create, sc … binpath= cmd.',
    rationale: 'Méthodes répandues d’exécution distante et furtive.',
    requiredData: ['Ligne de commande'],
    confidence: 'medium',
    limitations: 'Outils d’administration à distance.',
    mitre: ['T1047', 'T1569.002'],
    references: [ATTACK('T1047')],
    evaluate: patterns([
      [
        /process\s+call\s+create|win32_process[\s\S]{0,60}create|invoke-cimmethod[\s\S]{0,80}create/,
        'Création de processus WMI'
      ],
      [
        /\bsc(\.exe)?\s+(\\\\\S+\s+)?(create|config)\s+.*binpath=\s*"?\S*(cmd|powershell)/,
        'Service exécutant un interpréteur'
      ]
    ])
  },
  {
    ...common,
    id: 'SIA-R032',
    title: 'Processus web lançant un interpréteur (web shell)',
    description: 'Un serveur web ou applicatif est parent observé d’un shell.',
    conditions:
      'Parent ∈ w3wp, httpd, apache2, nginx, php-cgi, php-fpm, tomcat, java, node, iisexpress ; enfant ∈ interpréteurs.',
    rationale: 'Signature classique d’un web shell ou d’une exploitation applicative.',
    requiredData: ['Relation parent/enfant observée'],
    confidence: 'high',
    limitations: 'Applications web qui exécutent volontairement des scripts système.',
    mitre: ['T1505.003', 'T1190'],
    references: [ATTACK('T1505.003')],
    evaluate: (inc) =>
      eachProcess(inc, (p, _c, n) => {
        if (!SHELLS.includes(n)) return null;
        const par = parentOf(inc, p);
        const pn = par ? lc(par.name?.value ?? par.path?.value) : '';
        return par &&
          /(w3wp|httpd|apache2?|nginx|php-cgi|php-fpm|tomcat|catalina|iisexpress|java|node)(\.exe)?$/.test(
            pn.slice(pn.lastIndexOf('\\') + 1).slice(pn.lastIndexOf('/') + 1)
          )
          ? `${label(par)} → ${label(p)}`
          : null;
      })
  },
  {
    ...common,
    id: 'SIA-R033',
    title: 'Navigateur ou lecteur de documents lançant un interpréteur',
    description: 'Navigateur, lecteur PDF ou client de messagerie autre qu’Office parent d’un shell.',
    conditions:
      'Parent ∈ chrome, msedge, firefox, iexplore, acrord32, acrobat, foxitreader, thunderbird ; enfant ∈ interpréteurs.',
    rationale: 'Indice d’exploitation côté client ou d’exécution d’une charge téléchargée.',
    requiredData: ['Relation parent/enfant observée'],
    confidence: 'high',
    limitations: 'Extensions ou gestionnaires de protocole légitimes.',
    mitre: ['T1203', 'T1189'],
    references: [ATTACK('T1203')],
    evaluate: (inc) =>
      eachProcess(inc, (p, _c, n) => {
        if (!SHELLS.includes(n)) return null;
        const par = parentOf(inc, p);
        const pn = par ? lc(par.name?.value ?? '') : '';
        return par &&
          /^(chrome|msedge|firefox|iexplore|acrord32|acrobat|foxitreader|foxitpdfreader|thunderbird|brave|opera)(\.exe)?$/.test(
            pn
          )
          ? `${label(par)} → ${label(p)}`
          : null;
      })
  },
  // ───────────── Accès initial ─────────────
  {
    ...common,
    id: 'SIA-R034',
    title: 'Charge utile d’hameçonnage',
    description:
      'Exécution depuis le cache de pièces jointes, une image disque, un raccourci ou une archive.',
    conditions:
      'Chemin contenant content.outlook, inetcache, \\temp\\*.zip\\, ou extension .iso/.img/.vhd(x)/.lnk/.hta/.one/.wsf/.js/.vbs/.chm exécutée.',
    rationale: 'Vecteurs les plus courants d’accès initial par courriel.',
    requiredData: ['Chemin de processus, ligne de commande ou fichier'],
    confidence: 'medium',
    limitations: 'Images disque d’installation et raccourcis légitimes.',
    mitre: ['T1566.001', 'T1204.002', 'T1553.005'],
    references: [ATTACK('T1566.001')],
    evaluate: (inc) => {
      const out: Ev[] = [];
      const vals = [
        ...inc.processes.flatMap((p) => [lc(p.path?.value), lc(p.commandLine?.value)]),
        ...inc.files.map((f) => lc(f.value))
      ].filter(Boolean);
      for (const v of vals) {
        if (/content\.outlook|\\inetcache\\|\\olk[0-9a-f]*\\/.test(v))
          out.push({ text: `Pièce jointe de messagerie : ${snippet(v)}` });
        else if (/\.(iso|img|vhdx?)\b/.test(v)) out.push({ text: `Image disque : ${snippet(v)}` });
        else if (/\.(lnk|hta|one|wsf|chm|scr)\b/.test(v))
          out.push({ text: `Type de fichier à risque : ${snippet(v)}` });
        else if (/\\temp\\[^\\]*\.(zip|rar|7z)\\/.test(v))
          out.push({ text: `Exécution depuis une archive : ${snippet(v)}` });
        if (out.length >= 10) break;
      }
      return out;
    }
  },
  // ───────────── Mouvement latéral ─────────────
  {
    ...common,
    id: 'SIA-R035',
    title: 'Mouvement latéral',
    description: 'Exécution ou connexion vers une autre machine (PsExec, WinRM, partages admin, RDP, SSH).',
    conditions:
      'psexec/psexesvc/paexec, wmic /node:, winrs -r:, invoke-command -computername, enter-pssession, \\\\hôte\\admin$ ou c$, mstsc /v:, smbexec/wmiexec/atexec, ssh user@hôte avec commande.',
    rationale: 'La propagation vers d’autres postes étend fortement l’impact.',
    requiredData: ['Ligne de commande ou nom de processus'],
    confidence: 'high',
    limitations: 'Administration à distance courante en entreprise.',
    mitre: ['T1021.002', 'T1021.006', 'T1021.001', 'T1021.004', 'T1570'],
    references: [ATTACK('T1021')],
    evaluate: patterns([
      [/psexe(c|svc)|paexec|remcom/, 'PsExec ou équivalent'],
      [/(smb|wmi|at|dcom)exec(\.py)?\b/, 'Impacket (exécution distante)'],
      [/wmic(\.exe)?\s+\/node:/, 'WMIC distant'],
      [/winrs(\.exe)?\s+-r:|invoke-command\s+.*-computername|enter-pssession/, 'WinRM / PowerShell distant'],
      [/\\\\[a-z0-9._-]+\\(admin|c|ipc)\$/, 'Partage administratif'],
      [/mstsc(\.exe)?\s+.*\/v:/, 'Bureau à distance']
    ])
  },
  // ───────────── Commande et contrôle ─────────────
  {
    ...common,
    id: 'SIA-R036',
    title: 'Logiciel d’accès à distance (RMM)',
    description: 'Outil de prise en main à distance présent dans l’incident.',
    conditions:
      'anydesk, teamviewer, screenconnect/connectwise, atera, splashtop, rustdesk, remote utilities, netsupport, meshagent, tacticalrmm, ultravnc, tightvnc, logmein, zoho assist, dwservice.',
    rationale: 'Les attaquants installent des outils légitimes de prise en main pour garder un accès.',
    requiredData: ['Nom, chemin ou ligne de commande'],
    confidence: 'low',
    limitations: 'Outils souvent autorisés par l’entreprise : vérifier la liste des outils approuvés.',
    mitre: ['T1219'],
    references: [ATTACK('T1219')],
    evaluate: patterns([
      [
        /anydesk|teamviewer|screenconnect|connectwise|splashtop|rustdesk|logmein|dwagent|zohoassist/,
        'Outil de prise en main'
      ],
      [
        /atera|meshagent|tacticalrmm|netsupport|client32\.exe|remote ?utilities|rutserv|ultravnc|tightvnc|winvnc/,
        'Agent RMM / VNC'
      ]
    ])
  },
  {
    ...common,
    id: 'SIA-R037',
    title: 'Tunnel ou proxy vers l’extérieur',
    description: 'Création d’un tunnel exposant le poste ou relayant le trafic.',
    conditions:
      'ngrok, cloudflared tunnel, chisel, frpc, plink -r, ssh -r|-d|-l, ligolo, iodine, dnscat, socks.',
    rationale: 'Permet de contourner le pare-feu et de maintenir un canal de contrôle.',
    requiredData: ['Ligne de commande ou nom de processus'],
    confidence: 'high',
    limitations: 'Développeurs exposant un service local pour des tests.',
    mitre: ['T1572', 'T1090', 'T1071.004'],
    references: [ATTACK('T1572')],
    evaluate: patterns([
      [/\bngrok\b|cloudflared\s+.*tunnel|\bchisel\b|\bfrpc\b|ligolo/, 'Outil de tunnel'],
      [/\b(plink|ssh)(\.exe)?\s+.*\s-[rdl]\s*\d/, 'Redirection de ports SSH'],
      [/\biodine\b|dnscat/, 'Tunnel DNS']
    ])
  },
  {
    ...common,
    id: 'SIA-R038',
    title: 'Cadriciel offensif ou balise C2 connu',
    description: 'Noms ou artefacts d’outils de commande et contrôle et de post-exploitation.',
    conditions:
      'cobaltstrike/beacon, sliver, metasploit/meterpreter, empire, covenant, brute ratel, havoc, mythic, poshc2, nighthawk, impacket, \\\\.\\pipe\\msagent_ / postex_.',
    rationale: 'Ces outils sont la base des intrusions humaines et des rançongiciels.',
    requiredData: ['Nom, ligne de commande, détection ou fichier'],
    confidence: 'high',
    limitations: 'Exercices Red Team autorisés ; noms génériques (beacon) possibles dans d’autres contextes.',
    mitre: ['T1071.001', 'T1587.001', 'T1105'],
    references: [ATTACK('T1071')],
    evaluate: (inc) => {
      const ev = patterns([
        [/cobalt ?strike|\bbeacon(x64)?\.(exe|dll)\b|\\pipe\\(msagent_|postex_|status_)/, 'Cobalt Strike'],
        [/\bsliver\b|meterpreter|metasploit|msfvenom|\bmsfconsole\b/, 'Sliver / Metasploit'],
        [/invoke-empire|\bcovenant\b|bruteratel|\bbadger\b|havoc|mythic|poshc2/, 'Cadriciel C2']
      ])(inc);
      const txt = incidentText(inc);
      if (!ev.length && /cobalt ?strike|meterpreter|sliver|bruteratel|havoc/.test(txt))
        ev.push({
          text: `Cadriciel offensif cité par la détection : ${snippet(inc.detectionName?.value ?? '')}`
        });
      return ev;
    }
  },
  // ───────────── Exfiltration et collecte ─────────────
  {
    ...common,
    id: 'SIA-R039',
    title: 'Archivage ou exfiltration de données',
    description: 'Archive protégée, synchronisation vers un stockage externe ou téléversement.',
    conditions:
      'rar a -hp, 7z a -p, zip -e, rclone, megacmd/megasync, curl -t|--upload-file|-f @, invoke-restmethod -method put|post -infile, scp vers externe, pastebin, transfer.sh, file.io, anonfiles.',
    rationale: 'Double extorsion : les données sont volées avant le chiffrement.',
    requiredData: ['Ligne de commande'],
    confidence: 'medium',
    limitations: 'Sauvegardes vers le cloud et partages légitimes.',
    mitre: ['T1560.001', 'T1567.002', 'T1048', 'T1041'],
    references: [ATTACK('T1567')],
    evaluate: patterns([
      [
        /\b(rar|winrar)(\.exe)?\s+a\b.*\s-hp|\b7z(a|\.exe)?\s+a\b.*\s-p|\bzip\s+.*-e\b/,
        'Archive protégée par mot de passe'
      ],
      [/\brclone\b|megacmd|megasync|mega-put/, 'Synchronisation vers un stockage externe'],
      [
        /curl(\.exe)?\s+.*(\s-t\s|--upload-file|\s-f\s+\S*@)|invoke-restmethod\s+.*-infile/,
        'Téléversement de fichier'
      ],
      [/pastebin\.com|transfer\.sh|file\.io|anonfiles|temp\.sh|gofile\.io/, 'Service de partage public']
    ])
  },
  {
    ...common,
    id: 'SIA-R040',
    title: 'Collecte d’informations utilisateur',
    description: 'Capture d’écran, presse-papiers, frappe clavier ou micro.',
    conditions:
      'get-clipboard, screenshot, copyfromscreen, keylogger, getasynckeystate, setwindowshookex, screencapture (macOS), xclip, xinput.',
    rationale: 'Comportements typiques d’espiogiciels et de chevaux de Troie d’accès distant.',
    requiredData: ['Ligne de commande'],
    confidence: 'medium',
    limitations: 'Outils de capture d’écran légitimes.',
    mitre: ['T1113', 'T1115', 'T1056.001'],
    references: [ATTACK('T1056.001')],
    evaluate: patterns([
      [/getasynckeystate|setwindowshookex|keylog/, 'Enregistrement de frappe'],
      [/copyfromscreen|\bscreencapture\b|screenshot/, 'Capture d’écran'],
      [/get-clipboard|\bxclip\b|\bpbpaste\b/, 'Lecture du presse-papiers']
    ])
  },
  // ───────────── Impact ─────────────
  {
    ...common,
    id: 'SIA-R041',
    title: 'Indices de chiffrement par rançongiciel',
    description: 'Note de rançon, extension de chiffrement ou classification « ransomware » par la source.',
    conditions:
      'Fichiers how_to_decrypt / readme…locked / restore_files / !!!_read_me, extensions .locked .encrypted .crypt .enc .lockbit .akira .blackcat ; classification ou nom de détection contenant ransom.',
    rationale: 'Phase d’impact d’un rançongiciel : priorité maximale.',
    requiredData: ['Fichiers, nom de détection ou classification'],
    confidence: 'high',
    limitations: 'Une classification de la source peut être erronée : la confirmer sur les fichiers.',
    mitre: ['T1486'],
    references: [ATTACK('T1486')],
    evaluate: (inc) => {
      const out: Ev[] = [];
      const cls = lc(`${inc.classification?.value ?? ''} ${inc.detectionName?.value ?? ''}`);
      if (/ransom/.test(cls))
        out.push({
          text: `Classification de la source : ${snippet(cls)}`,
          source: (inc.classification ?? inc.detectionName)?.sources[0]
        });
      for (const f of inc.files) {
        const v = lc(f.value);
        if (
          /how_?to_?(decrypt|restore|recover)|restore[_-]?(my[_-]?)?files|!+_?read_?me|readme[^\\/]*\.(txt|hta)$|decrypt[_-]?instructions/.test(
            v
          )
        )
          out.push({ text: `Note de rançon probable : ${snippet(f.value)}`, source: f.sources[0] });
        else if (
          /\.(locked|encrypted|crypt|crypted|enc|lockbit|akira|blackcat|ryk|conti|royal|play|8base|phobos)$/.test(
            v
          )
        )
          out.push({ text: `Extension de chiffrement : ${snippet(f.value)}`, source: f.sources[0] });
        if (out.length >= 10) break;
      }
      return out;
    }
  },
  {
    ...common,
    id: 'SIA-R042',
    title: 'Arrêt massif de services ou de processus',
    description: 'Arrêt de bases de données, sauvegardes ou services métier avant chiffrement.',
    conditions:
      'net stop, sc stop, stop-service, taskkill /f /im ou systemctl stop visant sql, oracle, veeam, backup, exchange, vss, mysql, postgres, sophos… ; ou au moins 3 arrêts dans l’incident.',
    rationale: 'Les rançongiciels libèrent les fichiers verrouillés et empêchent la restauration.',
    requiredData: ['Ligne de commande'],
    confidence: 'medium',
    limitations: 'Fenêtres de maintenance planifiées.',
    mitre: ['T1489'],
    references: [ATTACK('T1489')],
    evaluate: (inc) => {
      const out: Ev[] = [];
      const STOP =
        /\b(net1?(\.exe)?\s+stop|sc(\.exe)?\s+stop|stop-service|taskkill(\.exe)?\s+.*\/f|systemctl\s+stop|kill\s+-9)\b/;
      const TARGET =
        /sql|oracle|veeam|backup|exchange|\bvss\b|mysql|postgres|sophos|acronis|msexchange|memtas|mepocs/;
      let stops = 0;
      for (const p of inc.processes) {
        const cmd = lc(p.commandLine?.value);
        if (!STOP.test(cmd)) continue;
        stops++;
        if (TARGET.test(cmd))
          out.push({
            text: `Arrêt d’un service critique : ${snippet(cmd)}`,
            source: p.commandLine?.sources[0]
          });
      }
      if (!out.length && stops >= 3)
        out.push({ text: `${stops} commandes d’arrêt de services ou processus` });
      return out;
    }
  },
  {
    ...common,
    id: 'SIA-R043',
    title: 'Minage de cryptomonnaie',
    description: 'Mineur ou paramètres de connexion à un pool de minage.',
    conditions:
      'xmrig, minerd, cpuminer, nbminer, t-rex, lolminer, stratum+tcp://, --donate-level, cryptonight, randomx, nicehash, moneroocean.',
    rationale: 'Détournement de ressources ; souvent associé à une compromission de serveur.',
    requiredData: ['Nom, ligne de commande ou détection'],
    confidence: 'high',
    limitations: 'Usage de minage autorisé (rare en entreprise).',
    mitre: ['T1496'],
    references: [ATTACK('T1496')],
    evaluate: (inc) => {
      const ev = patterns([
        [/xmrig|minerd|cpuminer|nbminer|t-rex|lolminer|phoenixminer|nanominer/, 'Logiciel de minage'],
        [
          /stratum\+(tcp|ssl):\/\/|--donate-level|cryptonight|randomx|nicehash|moneroocean|nanopool/,
          'Paramètres de pool de minage'
        ]
      ])(inc);
      if (!ev.length && /coinminer|cryptominer|\bminer\b|xmrig/.test(incidentText(inc)))
        ev.push({
          text: `Minage cité par la détection : ${snippet(inc.detectionName?.value ?? inc.classification?.value ?? '')}`
        });
      return ev;
    }
  },
  {
    ...common,
    id: 'SIA-R044',
    title: 'Destruction ou effacement de données',
    description: 'Commandes d’effacement de disque, de partition ou de suppression massive.',
    conditions:
      'format c:, diskpart clean, cipher /w, dd if=/dev/zero|urandom of=/dev/sd, rm -rf /, del /s /q c:\\, mkfs sur un disque, wipefs.',
    rationale: 'Effaceurs (wipers) et sabotage : impact irréversible.',
    requiredData: ['Ligne de commande'],
    confidence: 'high',
    limitations: 'Réinstallation volontaire d’un poste.',
    mitre: ['T1485', 'T1561.001', 'T1561.002'],
    references: [ATTACK('T1485')],
    evaluate: patterns([
      [
        /\bformat(\.com)?\s+[a-z]:|diskpart[\s\S]{0,200}\bclean\b|wipefs|mkfs(\.\w+)?\s+\/dev\//,
        'Effacement de disque ou de partition'
      ],
      [/\bdd\s+if=\/dev\/(zero|urandom)\s+of=\/dev\//, 'Écrasement de disque (dd)'],
      [
        /rm\s+-rf\s+(--no-preserve-root\s+)?\/(\s|$|\*)|del(\.exe)?\s+\/s\s+\/q\s+[a-z]:\\\s*$/,
        'Suppression massive'
      ]
    ])
  },
  {
    ...common,
    id: 'SIA-R045',
    title: 'Altération du démarrage ou de la récupération',
    description: 'Modification du chargeur de démarrage, désactivation de WinRE ou du mode sans échec forcé.',
    conditions:
      'bcdedit /set … safeboot, bootstatuspolicy ignoreallfailures, reagentc /disable, bcdedit /delete.',
    rationale: 'Les rançongiciels redémarrent en mode sans échec pour échapper aux protections.',
    requiredData: ['Ligne de commande'],
    confidence: 'high',
    limitations: 'Dépannage avancé par le support.',
    mitre: ['T1490', 'T1562.009', 'T1542.003'],
    references: [ATTACK('T1562.009')],
    evaluate: patterns([
      [/bcdedit(\.exe)?\s+.*safeboot/, 'Mode sans échec forcé'],
      [/bootstatuspolicy\s+ignoreallfailures/, 'Échecs de démarrage ignorés'],
      [/reagentc(\.exe)?\s+\/disable/, 'Environnement de récupération désactivé'],
      [/bcdedit(\.exe)?\s+\/delete/, 'Entrée de démarrage supprimée']
    ])
  },
  // ───────────── Logiciels indésirables et menaces déclarées ─────────────
  {
    ...common,
    id: 'SIA-R046',
    title: 'Logiciel potentiellement indésirable (PUP / adware)',
    description: 'Classification ou nom de détection désignant un logiciel indésirable.',
    conditions:
      'Classification ou nom de détection contenant pup, pua, adware, toolbar, bundler, riskware, grayware.',
    rationale: 'Risque généralement faible mais à traiter (conformité, fuite de données de navigation).',
    requiredData: ['Classification ou nom de détection'],
    confidence: 'medium',
    limitations: 'Repose entièrement sur la classification de la source.',
    mitre: [],
    references: [],
    evaluate: (inc) => {
      const v = lc(`${inc.classification?.value ?? ''} ${inc.detectionName?.value ?? ''}`);
      return /\b(pup|pua|adware|toolbar|bundler|riskware|grayware)\b/.test(v)
        ? [
            {
              text: `Logiciel indésirable selon la source : ${snippet(v)}`,
              source: (inc.classification ?? inc.detectionName)?.sources[0]
            }
          ]
        : [];
    }
  },
  {
    ...common,
    id: 'SIA-R047',
    title: 'Outil d’attaque ou de piratage (hacktool)',
    description: 'Outils offensifs connus présents dans l’incident.',
    conditions:
      'responder, inveigh, crackmapexec/netexec, hashcat, john, hydra, sqlmap, impacket, powersploit, nishang, seatbelt, sharpup, winpeas/linpeas, certify/certipy (ADCS), kerbrute ; ou classification « hacktool ».',
    rationale: 'Leur présence sur un poste utilisateur est anormale.',
    requiredData: ['Nom, ligne de commande ou classification'],
    confidence: 'high',
    limitations: 'Postes d’équipes de sécurité ou d’audit.',
    mitre: ['T1588.002', 'T1557.001', 'T1110', 'T1649'],
    references: [ATTACK('T1588.002')],
    evaluate: (inc) => {
      const ev = patterns([
        [/\bresponder\b|inveigh/, 'Empoisonnement LLMNR/NBT-NS'],
        [/crackmapexec|netexec|\bnxc\b/, 'CrackMapExec / NetExec'],
        [/hashcat|john(\.exe)?\s|\bhydra\b|kerbrute/, 'Cassage ou force brute de mots de passe'],
        [/certify(\.exe)?\s|certipy/, 'Abus de certificats AD CS'],
        [/winpeas|linpeas|seatbelt|sharpup|powerup|privesccheck/, 'Recherche de vecteurs d’élévation'],
        [/powersploit|nishang|\bsqlmap\b/, 'Boîte à outils offensive']
      ])(inc);
      const v = lc(inc.classification?.value);
      if (!ev.length && /hack ?tool/.test(v))
        ev.push({
          text: `Classification « hacktool » par la source`,
          source: inc.classification?.sources[0]
        });
      return ev;
    }
  },
  {
    ...common,
    id: 'SIA-R048',
    title: 'Ver ou propagation par support amovible',
    description: 'Exécution depuis un lecteur amovible, autorun ou classification « worm ».',
    conditions:
      'autorun.inf, exécutable à la racine d’un lecteur autre que C:, classification ou détection contenant worm.',
    rationale: 'Propagation autonome vers d’autres postes.',
    requiredData: ['Chemin, fichier ou classification'],
    confidence: 'medium',
    limitations: 'Lecteurs réseau mappés sur d’autres lettres.',
    mitre: ['T1091', 'T1080'],
    references: [ATTACK('T1091')],
    evaluate: (inc) => {
      const out: Ev[] = [];
      const txt = incidentText(inc);
      if (/\bworm\b/.test(lc(`${inc.classification?.value ?? ''} ${inc.detectionName?.value ?? ''}`)))
        out.push({
          text: 'Ver selon la classification de la source',
          source: (inc.classification ?? inc.detectionName)?.sources[0]
        });
      if (txt.includes('autorun.inf')) out.push({ text: 'Fichier autorun.inf référencé' });
      for (const p of inc.processes) {
        const v = lc(p.path?.value);
        if (/^[d-z]:\\[^\\]+\.(exe|scr|lnk|bat|vbs|js)$/.test(v))
          out.push({
            text: `Exécution à la racine d’un lecteur amovible probable : ${snippet(v)}`,
            source: p.path?.sources[0]
          });
      }
      return out;
    }
  }
];

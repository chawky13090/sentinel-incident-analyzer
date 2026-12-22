import type { Incident, ProcessInfo, Provenance } from '../domain/types';
import { baseName, lc, procName, type DetectionRule } from './rule';

type Ev = { text: string; source?: Provenance };

const snippet = (s: string): string => (s.length > 160 ? `${s.slice(0, 160)}…` : s);

function eachProcess(
  inc: Incident,
  test: (p: ProcessInfo, cmd: string, name: string) => string | null
): Ev[] {
  const out: Ev[] = [];
  for (const p of inc.processes) {
    const cmd = lc(p.commandLine?.value);
    const name = procName(p);
    const why = test(p, cmd, name);
    if (why) out.push({ text: why, source: (p.commandLine ?? p.name ?? p.path)?.sources[0] });
  }
  return out;
}

const label = (p: ProcessInfo): string => p.name?.value ?? p.path?.value ?? `PID ${p.pid?.value ?? '?'}`;

const SHELLS = [
  'cmd.exe',
  'powershell.exe',
  'pwsh.exe',
  'pwsh',
  'bash',
  'sh',
  'zsh',
  'wscript.exe',
  'cscript.exe',
  'mshta.exe'
];
const OFFICE = ['winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'onenote.exe', 'msaccess.exe'];
const AI_MARKERS: readonly { app: string; needles: readonly string[] }[] = [
  {
    app: 'Claude (Desktop / Code / Cowork)',
    needles: [
      'claude.exe',
      '\\anthropicclaude\\',
      '/claude.app/',
      '\\claude\\',
      'claude-code',
      '@anthropic-ai',
      '/.claude/',
      '\\.claude\\',
      'claude.cmd',
      '/bin/claude'
    ]
  },
  { app: 'ChatGPT', needles: ['chatgpt.exe', '/chatgpt.app/', '\\chatgpt\\', 'openai'] },
  { app: 'GitHub Copilot', needles: ['copilot', 'github.copilot'] },
  { app: 'Cursor', needles: ['cursor.exe', '/cursor.app/', '\\cursor\\', '\\programs\\cursor'] },
  {
    app: 'Autre agent IA (Codex, Windsurf, Ollama, Gemini CLI…)',
    needles: ['codex', 'windsurf', 'ollama', 'gemini-cli', 'aider', 'continue.dev']
  }
];

/** Identifie l'application IA probable d'un processus (heuristique sur nom/chemin/ligne de commande). */
export function aiAppOf(p: ProcessInfo): string | null {
  const hay = `${lc(p.path?.value)} ${baseName(p.name?.value)} ${lc(p.name?.value)} ${lc(p.commandLine?.value)}`;
  for (const m of AI_MARKERS) if (m.needles.some((n) => hay.includes(n))) return m.app;
  return null;
}

function parentOf(inc: Incident, p: ProcessInfo): ProcessInfo | undefined {
  if (p.parentKey) return inc.processes.find((x) => x.key === p.parentKey);
  if (!p.ppid) return undefined;
  const candidates = inc.processes.filter((x) => x !== p && x.pid?.value === p.ppid?.value);
  return candidates.length === 1 ? candidates[0] : undefined;
}

export const RULES: readonly DetectionRule[] = [
  {
    id: 'SIA-R001',
    version: '1.0',
    title: 'Exécution PowerShell observée',
    description: 'Un processus PowerShell (powershell.exe / pwsh) figure dans les données de l’incident.',
    conditions: 'Nom ou chemin de processus = powershell.exe, pwsh.exe ou pwsh.',
    rationale:
      'PowerShell est un interpréteur légitime fréquemment détourné ; sa présence oriente l’analyse des arguments.',
    requiredData: ['Nom ou chemin de processus'],
    confidence: 'low',
    limitations:
      'Usage administratif légitime très fréquent. Aucune conclusion sans examen de la ligne de commande.',
    references: ['https://attack.mitre.org/techniques/T1059/001/'],
    mitre: ['T1059.001'],
    evaluate: (inc) =>
      eachProcess(inc, (p, _c, n) =>
        ['powershell.exe', 'pwsh.exe', 'pwsh'].includes(n) ? `Processus ${label(p)}` : null
      )
  },
  {
    id: 'SIA-R002',
    version: '1.0',
    title: 'Arguments encodés ou obfusqués',
    description: 'Ligne de commande contenant un paramètre d’encodage ou une fonction de décodage.',
    conditions:
      'Ligne de commande contenant -enc / -encodedcommand / -e <base64 ≥ 40 car.>, FromBase64String, ou une longue suite Base64 (≥ 200 car.).',
    rationale: 'L’encodage des commandes est une technique courante de dissimulation.',
    requiredData: ['Ligne de commande'],
    confidence: 'medium',
    limitations: 'Certains outils d’administration et d’installation encodent légitimement leurs commandes.',
    references: ['https://attack.mitre.org/techniques/T1027/'],
    mitre: ['T1027', 'T1140'],
    evaluate: (inc) =>
      eachProcess(inc, (_p, cmd) => {
        if (!cmd) return null;
        if (/(^|\s)-(e|en|enc|enco|encodedcommand)\s+[a-z0-9+/=]{40,}/.test(cmd))
          return `Paramètre d’encodage : ${snippet(cmd)}`;
        if (cmd.includes('frombase64string')) return `Décodage Base64 : ${snippet(cmd)}`;
        if (/[a-z0-9+/]{200,}={0,2}/.test(cmd)) return `Longue chaîne Base64 : ${snippet(cmd)}`;
        return null;
      })
  },
  {
    id: 'SIA-R003',
    version: '1.0',
    title: 'Hôte de scripts ou fichier script exécuté',
    description: 'Exécution via wscript, cscript, mshta ou d’un fichier .vbs/.js/.jse/.hta/.ps1/.bat/.cmd.',
    conditions:
      'Nom de processus parmi wscript.exe, cscript.exe, mshta.exe, ou ligne de commande référençant une extension de script.',
    rationale: 'Les scripts sont un vecteur courant de premier stade d’exécution.',
    requiredData: ['Nom de processus', 'Ligne de commande'],
    confidence: 'low',
    limitations: 'Scripts de connexion et outils internes légitimes.',
    references: ['https://attack.mitre.org/techniques/T1059/'],
    mitre: ['T1059.005', 'T1059.007'],
    evaluate: (inc) =>
      eachProcess(inc, (p, cmd, n) => {
        if (['wscript.exe', 'cscript.exe', 'mshta.exe'].includes(n)) return `Hôte de scripts ${label(p)}`;
        const m = /[\w\-.]+\.(vbs|vbe|js|jse|hta|ps1|bat|cmd|wsf)(?=$|[\s"'])/.exec(cmd);
        return m ? `Script référencé : ${m[0]}` : null;
      })
  },
  {
    id: 'SIA-R004',
    version: '1.0',
    title: 'Exécution depuis un répertoire temporaire ou de téléchargement',
    description:
      'Le chemin de l’exécutable ou du fichier se situe dans un répertoire temporaire, de téléchargement ou public.',
    conditions:
      'Chemin contenant \\temp\\, \\appdata\\local\\temp\\, \\downloads\\, \\users\\public\\, /tmp/ ou /var/tmp/.',
    rationale:
      'Ces emplacements sont inscriptibles par l’utilisateur et souvent utilisés pour déposer des charges.',
    requiredData: ['Chemin de l’exécutable ou du fichier'],
    confidence: 'medium',
    limitations: 'Les installateurs et mises à jour s’exécutent légitimement depuis ces emplacements.',
    references: ['https://attack.mitre.org/techniques/T1204/002/'],
    mitre: ['T1204.002'],
    evaluate: (inc) => {
      const re =
        /(\\temp\\|\\tmp\\|\\appdata\\local\\temp\\|\\downloads\\|\\users\\public\\|^\/tmp\/|^\/var\/tmp\/|\/downloads\/)/;
      const out: Ev[] = [];
      for (const p of inc.processes)
        if (p.path && re.test(lc(p.path.value)))
          out.push({ text: `Exécutable : ${p.path.value}`, source: p.path.sources[0] });
      for (const f of inc.files)
        if (re.test(lc(f.value))) out.push({ text: `Fichier : ${f.value}`, source: f.sources[0] });
      return out;
    }
  },
  {
    id: 'SIA-R005',
    version: '1.0',
    title: 'Exécutable non signé (documenté par la source)',
    description: 'La source indique explicitement une signature absente ou invalide.',
    conditions: 'Champ de signature présent et interprété comme non signé / certificat invalide.',
    rationale: 'Un binaire non signé dans un environnement maîtrisé mérite une vérification de provenance.',
    requiredData: ['Statut de signature'],
    confidence: 'low',
    limitations:
      'De nombreux outils internes ou open source ne sont pas signés. Absence de champ = non évalué.',
    references: ['https://attack.mitre.org/techniques/T1553/002/'],
    mitre: [],
    evaluate: (inc) =>
      inc.processes
        .filter((p) => p.signed?.value === 'unsigned')
        .map((p) => ({ text: `Non signé : ${label(p)}`, source: p.signed!.sources[0] }))
  },
  {
    id: 'SIA-R006',
    version: '1.0',
    title: 'Application bureautique lançant un interpréteur',
    description: 'Un processus Office est parent d’un interpréteur de commandes ou de scripts.',
    conditions:
      'Parent (relation observée) ∈ {winword, excel, powerpnt, outlook, onenote, msaccess} et enfant ∈ interpréteurs.',
    rationale: 'Schéma classique d’exploitation par document piégé.',
    requiredData: ['Relation parent/enfant observée'],
    confidence: 'high',
    limitations:
      'Quelques compléments Office légitimes lancent des interpréteurs. Nécessite une relation parent explicite.',
    references: ['https://attack.mitre.org/techniques/T1566/001/'],
    mitre: ['T1566.001', 'T1059'],
    evaluate: (inc) =>
      eachProcess(inc, (p, _c, n) => {
        if (!SHELLS.includes(n)) return null;
        const par = parentOf(inc, p);
        return par && OFFICE.includes(procName(par)) ? `${label(par)} → ${label(p)}` : null;
      })
  },
  {
    id: 'SIA-R007',
    version: '1.0',
    title: 'Indicateurs de persistance',
    description:
      'Commandes créant une clé Run, une tâche planifiée, un service, une entrée cron ou un LaunchAgent.',
    conditions:
      'Ligne de commande contenant : reg add …\\run, schtasks /create, sc create, new-service, crontab, launchagents, startup\\.',
    rationale: 'La persistance indique une volonté de survivre au redémarrage.',
    requiredData: ['Ligne de commande'],
    confidence: 'medium',
    limitations: 'Les déploiements logiciels légitimes créent aussi tâches et services.',
    references: ['https://attack.mitre.org/tactics/TA0003/'],
    mitre: ['T1547.001', 'T1053.005', 'T1543.003'],
    evaluate: (inc) =>
      eachProcess(inc, (_p, cmd) => {
        if (!cmd) return null;
        if (/reg(\.exe)?\s+add\s+.*\\(run|runonce)\b/.test(cmd)) return `Clé Run : ${snippet(cmd)}`;
        if (/schtasks(\.exe)?\s+.*\/create/.test(cmd) || cmd.includes('register-scheduledtask'))
          return `Tâche planifiée : ${snippet(cmd)}`;
        if (/\bsc(\.exe)?\s+create\b/.test(cmd) || cmd.includes('new-service'))
          return `Service : ${snippet(cmd)}`;
        if (cmd.includes('crontab') || cmd.includes('/launchagents/') || cmd.includes('\\startup\\'))
          return `Persistance : ${snippet(cmd)}`;
        return null;
      })
  },
  {
    id: 'SIA-R008',
    version: '1.0',
    title: 'Téléchargement ou communication réseau en ligne de commande',
    description: 'Ligne de commande contenant une URL ou un outil de transfert.',
    conditions:
      'Présence de http(s)://, invoke-webrequest, iwr, downloadstring, downloadfile, curl, wget, bitsadmin /transfer, certutil -urlcache.',
    rationale: 'Le transfert d’outils depuis l’extérieur est une étape fréquente d’une compromission.',
    requiredData: ['Ligne de commande'],
    confidence: 'medium',
    limitations: 'Scripts de mise à jour et gestionnaires de paquets légitimes.',
    references: ['https://attack.mitre.org/techniques/T1105/'],
    mitre: ['T1105', 'T1071.001'],
    evaluate: (inc) =>
      eachProcess(inc, (_p, cmd) => {
        if (!cmd) return null;
        const hits = [
          'http://',
          'https://',
          'invoke-webrequest',
          'downloadstring',
          'downloadfile',
          'bitsadmin',
          'urlcache',
          'curl ',
          'wget ',
          ' iwr '
        ].filter((k) => cmd.includes(k));
        return hits.length ? `${hits.join(', ')} : ${snippet(cmd)}` : null;
      })
  },
  {
    id: 'SIA-R009',
    version: '1.0',
    title: 'Implication d’un assistant ou agent IA',
    description:
      'Un processus de l’incident correspond à une application IA connue (nom, chemin ou ligne de commande).',
    conditions:
      'Correspondance avec les marqueurs Claude, ChatGPT, Copilot, Cursor, Codex, Windsurf, Ollama…',
    rationale:
      'Les agents IA exécutent des commandes au nom de l’utilisateur ; le contexte d’usage doit être documenté.',
    requiredData: ['Nom, chemin ou ligne de commande'],
    confidence: 'low',
    limitations:
      'Correspondance textuelle : un nom d’éditeur ne garantit ni la légitimité ni l’authenticité du binaire.',
    references: [],
    mitre: [],
    evaluate: (inc) => {
      const out: Ev[] = [];
      for (const p of inc.processes) {
        const app = aiAppOf(p);
        if (app)
          out.push({ text: `${app} : ${label(p)}`, source: (p.path ?? p.name ?? p.commandLine)?.sources[0] });
      }
      return out;
    }
  },
  {
    id: 'SIA-R010',
    version: '1.0',
    title: 'Agent IA lançant un interpréteur de commandes',
    description: 'Un processus d’application IA est parent observé d’un shell ou d’un interpréteur.',
    conditions:
      'Relation parent/enfant observée : parent identifié comme application IA, enfant ∈ interpréteurs.',
    rationale:
      'Comportement attendu pour un agent de développement, mais qui doit être rapproché de la demande utilisateur.',
    requiredData: ['Relation parent/enfant observée'],
    confidence: 'medium',
    limitations:
      'Ne permet pas de distinguer une action demandée par l’utilisateur d’une action induite (injection de prompt).',
    references: ['https://attack.mitre.org/techniques/T1059/'],
    mitre: ['T1059'],
    evaluate: (inc) =>
      eachProcess(inc, (p, _c, n) => {
        if (!SHELLS.includes(n)) return null;
        const par = parentOf(inc, p);
        return par && aiAppOf(par) ? `${label(par)} → ${label(p)}` : null;
      })
  },
  {
    id: 'SIA-R011',
    version: '1.0',
    title: 'Binaire système détourné (LOLBin)',
    description: 'Utilisation de certutil, regsvr32, rundll32, mshta, msbuild, installutil avec arguments.',
    conditions: 'Nom de processus parmi la liste ET ligne de commande non vide.',
    rationale: 'Ces binaires signés Microsoft permettent l’exécution indirecte de code.',
    requiredData: ['Nom de processus', 'Ligne de commande'],
    confidence: 'low',
    limitations: 'Usages légitimes nombreux (rundll32 en particulier).',
    references: ['https://attack.mitre.org/techniques/T1218/'],
    mitre: ['T1218'],
    evaluate: (inc) =>
      eachProcess(inc, (p, cmd, n) =>
        [
          'certutil.exe',
          'regsvr32.exe',
          'rundll32.exe',
          'mshta.exe',
          'msbuild.exe',
          'installutil.exe'
        ].includes(n) && cmd
          ? `${label(p)} : ${snippet(cmd)}`
          : null
      )
  },
  {
    id: 'SIA-R012',
    version: '1.0',
    title: 'Indices d’accès aux identifiants',
    description: 'Références à LSASS, mimikatz, sekurlsa ou à un vidage mémoire via comsvcs.',
    conditions:
      'Ligne de commande ou nom contenant mimikatz, sekurlsa, comsvcs + minidump, ou lsass + (minidump | procdump).',
    rationale: 'Le vol d’identifiants précède souvent un mouvement latéral.',
    requiredData: ['Ligne de commande ou nom de processus'],
    confidence: 'high',
    limitations: 'Des outils de diagnostic peuvent référencer LSASS (rare).',
    references: ['https://attack.mitre.org/techniques/T1003/001/'],
    mitre: ['T1003.001'],
    evaluate: (inc) =>
      eachProcess(inc, (_p, cmd, n) => {
        const hay = `${n} ${cmd}`;
        if (hay.includes('mimikatz') || hay.includes('sekurlsa'))
          return `Outil de vol d’identifiants : ${snippet(hay)}`;
        if (hay.includes('comsvcs') && hay.includes('minidump'))
          return `Vidage mémoire via comsvcs.dll MiniDump : ${snippet(hay)}`;
        if (hay.includes('lsass') && (hay.includes('minidump') || hay.includes('procdump')))
          return `Vidage LSASS : ${snippet(hay)}`;
        return null;
      })
  },
  {
    id: 'SIA-R013',
    version: '1.0',
    title: 'Altération des sauvegardes ou des protections',
    description:
      'Suppression de clichés instantanés, désactivation de la restauration ou des outils de sécurité.',
    conditions:
      'vssadmin delete shadows, wbadmin delete, bcdedit … recoveryenabled no, set-mppreference -disable…',
    rationale: 'Comportements typiques de préparation d’un rançongiciel.',
    requiredData: ['Ligne de commande'],
    confidence: 'high',
    limitations: 'Opérations de maintenance exceptionnelles possibles.',
    references: ['https://attack.mitre.org/techniques/T1490/'],
    mitre: ['T1490', 'T1562.001'],
    evaluate: (inc) =>
      eachProcess(inc, (_p, cmd) => {
        if (/vssadmin(\.exe)?\s+delete\s+shadows/.test(cmd) || /wbadmin(\.exe)?\s+delete/.test(cmd))
          return `Suppression de sauvegardes : ${snippet(cmd)}`;
        if (cmd.includes('recoveryenabled') && cmd.includes('no'))
          return `Restauration désactivée : ${snippet(cmd)}`;
        if (/set-mppreference\s+.*-disable/.test(cmd)) return `Protection désactivée : ${snippet(cmd)}`;
        return null;
      })
  }
];

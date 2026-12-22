/**
 * Sous-ensemble local du référentiel MITRE ATT&CK® Enterprise (identifiant, nom, tactique(s)).
 * Source : MITRE ATT&CK Enterprise (attack.mitre.org), version de référence v15.
 * © The MITRE Corporation. Reproduit conformément aux conditions d'utilisation ATT&CK
 * (licence libre de reproduction avec mention) — voir THIRD_PARTY_NOTICES.md.
 * Seules les techniques utilisées par les règles locales et les plus fréquentes sont incluses.
 */
export const ATTACK_VERSION = 'ATT&CK Enterprise v15 (sous-ensemble local)';

export interface Technique {
  readonly id: string;
  readonly name: string;
  readonly tactics: readonly string[];
}

export const TECHNIQUES: readonly Technique[] = [
  { id: 'T1059', name: 'Command and Scripting Interpreter', tactics: ['Execution'] },
  { id: 'T1059.001', name: 'PowerShell', tactics: ['Execution'] },
  { id: 'T1059.003', name: 'Windows Command Shell', tactics: ['Execution'] },
  { id: 'T1059.004', name: 'Unix Shell', tactics: ['Execution'] },
  { id: 'T1059.005', name: 'Visual Basic', tactics: ['Execution'] },
  { id: 'T1059.006', name: 'Python', tactics: ['Execution'] },
  { id: 'T1059.007', name: 'JavaScript', tactics: ['Execution'] },
  { id: 'T1204.002', name: 'Malicious File', tactics: ['Execution'] },
  { id: 'T1047', name: 'Windows Management Instrumentation', tactics: ['Execution'] },
  { id: 'T1569.002', name: 'Service Execution', tactics: ['Execution'] },
  { id: 'T1027', name: 'Obfuscated Files or Information', tactics: ['Defense Evasion'] },
  { id: 'T1140', name: 'Deobfuscate/Decode Files or Information', tactics: ['Defense Evasion'] },
  { id: 'T1036', name: 'Masquerading', tactics: ['Defense Evasion'] },
  { id: 'T1218', name: 'System Binary Proxy Execution', tactics: ['Defense Evasion'] },
  { id: 'T1218.005', name: 'Mshta', tactics: ['Defense Evasion'] },
  { id: 'T1218.010', name: 'Regsvr32', tactics: ['Defense Evasion'] },
  { id: 'T1218.011', name: 'Rundll32', tactics: ['Defense Evasion'] },
  { id: 'T1127.001', name: 'MSBuild', tactics: ['Defense Evasion'] },
  { id: 'T1562.001', name: 'Disable or Modify Tools', tactics: ['Defense Evasion'] },
  { id: 'T1070.004', name: 'File Deletion', tactics: ['Defense Evasion'] },
  { id: 'T1112', name: 'Modify Registry', tactics: ['Defense Evasion'] },
  { id: 'T1553.002', name: 'Code Signing', tactics: ['Defense Evasion'] },
  {
    id: 'T1547.001',
    name: 'Registry Run Keys / Startup Folder',
    tactics: ['Persistence', 'Privilege Escalation']
  },
  { id: 'T1053.003', name: 'Cron', tactics: ['Execution', 'Persistence', 'Privilege Escalation'] },
  { id: 'T1053.005', name: 'Scheduled Task', tactics: ['Execution', 'Persistence', 'Privilege Escalation'] },
  { id: 'T1543.001', name: 'Launch Agent', tactics: ['Persistence', 'Privilege Escalation'] },
  { id: 'T1543.003', name: 'Windows Service', tactics: ['Persistence', 'Privilege Escalation'] },
  { id: 'T1003.001', name: 'LSASS Memory', tactics: ['Credential Access'] },
  { id: 'T1555', name: 'Credentials from Password Stores', tactics: ['Credential Access'] },
  { id: 'T1057', name: 'Process Discovery', tactics: ['Discovery'] },
  { id: 'T1082', name: 'System Information Discovery', tactics: ['Discovery'] },
  { id: 'T1083', name: 'File and Directory Discovery', tactics: ['Discovery'] },
  { id: 'T1033', name: 'System Owner/User Discovery', tactics: ['Discovery'] },
  { id: 'T1021.001', name: 'Remote Desktop Protocol', tactics: ['Lateral Movement'] },
  { id: 'T1105', name: 'Ingress Tool Transfer', tactics: ['Command and Control'] },
  { id: 'T1071.001', name: 'Web Protocols', tactics: ['Command and Control'] },
  { id: 'T1566.001', name: 'Spearphishing Attachment', tactics: ['Initial Access'] },
  { id: 'T1486', name: 'Data Encrypted for Impact', tactics: ['Impact'] },
  { id: 'T1490', name: 'Inhibit System Recovery', tactics: ['Impact'] }
];

const BY_ID = new Map(TECHNIQUES.map((t) => [t.id, t]));
export const techniqueById = (id: string): Technique | undefined => BY_ID.get(id.toUpperCase());

/** Extrait les identifiants Txxxx(.yyy) présents dans un texte libre (ex. lien fourni par la source). */
export function extractTechniqueIds(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.slice(0, 4096).matchAll(/\bT(\d{4})(?:[./](\d{3}))?\b/g))
    out.add(m[2] ? `T${m[1]}.${m[2]}` : `T${m[1]}`);
  return [...out];
}

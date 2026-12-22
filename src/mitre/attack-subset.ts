/**
 * Sous-ensemble local du référentiel MITRE ATT&CK® Enterprise (identifiant, nom, tactique(s)).
 * Source : MITRE ATT&CK Enterprise (attack.mitre.org), version de référence v15.
 * © The MITRE Corporation. Reproduit conformément aux conditions d'utilisation ATT&CK
 * (licence libre de reproduction avec mention) — voir THIRD_PARTY_NOTICES.md.
 * Seules les techniques utilisées par les règles locales et les plus fréquentes sont incluses
 * (toutes les tactiques Enterprise sauf Reconnaissance, hors périmètre d'un EDR de poste).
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
  { id: 'T1490', name: 'Inhibit System Recovery', tactics: ['Impact'] },
  // ── Extension (règles SIA-R014 à SIA-R048) ──
  { id: 'T1016', name: 'System Network Configuration Discovery', tactics: ['Discovery'] },
  { id: 'T1018', name: 'Remote System Discovery', tactics: ['Discovery'] },
  { id: 'T1046', name: 'Network Service Discovery', tactics: ['Discovery'] },
  { id: 'T1069.002', name: 'Domain Groups', tactics: ['Discovery'] },
  { id: 'T1087', name: 'Account Discovery', tactics: ['Discovery'] },
  { id: 'T1087.002', name: 'Domain Account', tactics: ['Discovery'] },
  { id: 'T1482', name: 'Domain Trust Discovery', tactics: ['Discovery'] },
  { id: 'T1003.002', name: 'Security Account Manager', tactics: ['Credential Access'] },
  { id: 'T1003.003', name: 'NTDS', tactics: ['Credential Access'] },
  { id: 'T1003.004', name: 'LSA Secrets', tactics: ['Credential Access'] },
  { id: 'T1056.001', name: 'Keylogging', tactics: ['Collection', 'Credential Access'] },
  { id: 'T1110', name: 'Brute Force', tactics: ['Credential Access'] },
  { id: 'T1539', name: 'Steal Web Session Cookie', tactics: ['Credential Access'] },
  { id: 'T1550.003', name: 'Pass the Ticket', tactics: ['Defense Evasion', 'Lateral Movement'] },
  { id: 'T1552.001', name: 'Credentials In Files', tactics: ['Credential Access'] },
  { id: 'T1555.003', name: 'Credentials from Web Browsers', tactics: ['Credential Access'] },
  { id: 'T1555.004', name: 'Windows Credential Manager', tactics: ['Credential Access'] },
  {
    id: 'T1557.001',
    name: 'LLMNR/NBT-NS Poisoning and SMB Relay',
    tactics: ['Credential Access', 'Collection']
  },
  { id: 'T1558', name: 'Steal or Forge Kerberos Tickets', tactics: ['Credential Access'] },
  { id: 'T1558.001', name: 'Golden Ticket', tactics: ['Credential Access'] },
  { id: 'T1558.003', name: 'Kerberoasting', tactics: ['Credential Access'] },
  { id: 'T1558.004', name: 'AS-REP Roasting', tactics: ['Credential Access'] },
  { id: 'T1649', name: 'Steal or Forge Authentication Certificates', tactics: ['Credential Access'] },
  { id: 'T1068', name: 'Exploitation for Privilege Escalation', tactics: ['Privilege Escalation'] },
  {
    id: 'T1134.001',
    name: 'Token Impersonation/Theft',
    tactics: ['Defense Evasion', 'Privilege Escalation']
  },
  {
    id: 'T1548',
    name: 'Abuse Elevation Control Mechanism',
    tactics: ['Privilege Escalation', 'Defense Evasion']
  },
  { id: 'T1548.001', name: 'Setuid and Setgid', tactics: ['Privilege Escalation', 'Defense Evasion'] },
  {
    id: 'T1548.002',
    name: 'Bypass User Account Control',
    tactics: ['Privilege Escalation', 'Defense Evasion']
  },
  { id: 'T1548.003', name: 'Sudo and Sudo Caching', tactics: ['Privilege Escalation', 'Defense Evasion'] },
  {
    id: 'T1574.006',
    name: 'Dynamic Linker Hijacking',
    tactics: ['Persistence', 'Privilege Escalation', 'Defense Evasion']
  },
  { id: 'T1037.004', name: 'RC Scripts', tactics: ['Persistence', 'Privilege Escalation'] },
  { id: 'T1098', name: 'Account Manipulation', tactics: ['Persistence', 'Privilege Escalation'] },
  { id: 'T1098.004', name: 'SSH Authorized Keys', tactics: ['Persistence', 'Privilege Escalation'] },
  { id: 'T1136', name: 'Create Account', tactics: ['Persistence'] },
  { id: 'T1136.001', name: 'Local Account', tactics: ['Persistence'] },
  { id: 'T1136.002', name: 'Domain Account', tactics: ['Persistence'] },
  { id: 'T1505.003', name: 'Web Shell', tactics: ['Persistence'] },
  { id: 'T1542.003', name: 'Bootkit', tactics: ['Persistence', 'Defense Evasion'] },
  { id: 'T1543.002', name: 'Systemd Service', tactics: ['Persistence', 'Privilege Escalation'] },
  { id: 'T1543.004', name: 'Launch Daemon', tactics: ['Persistence', 'Privilege Escalation'] },
  { id: 'T1546', name: 'Event Triggered Execution', tactics: ['Persistence', 'Privilege Escalation'] },
  {
    id: 'T1546.003',
    name: 'Windows Management Instrumentation Event Subscription',
    tactics: ['Persistence', 'Privilege Escalation']
  },
  {
    id: 'T1546.004',
    name: 'Unix Shell Configuration Modification',
    tactics: ['Persistence', 'Privilege Escalation']
  },
  { id: 'T1546.008', name: 'Accessibility Features', tactics: ['Persistence', 'Privilege Escalation'] },
  { id: 'T1546.010', name: 'AppInit DLLs', tactics: ['Persistence', 'Privilege Escalation'] },
  {
    id: 'T1546.012',
    name: 'Image File Execution Options Injection',
    tactics: ['Persistence', 'Privilege Escalation']
  },
  {
    id: 'T1546.015',
    name: 'Component Object Model Hijacking',
    tactics: ['Persistence', 'Privilege Escalation']
  },
  { id: 'T1547.004', name: 'Winlogon Helper DLL', tactics: ['Persistence', 'Privilege Escalation'] },
  { id: 'T1036.002', name: 'Right-to-Left Override', tactics: ['Defense Evasion'] },
  { id: 'T1036.005', name: 'Match Legitimate Resource Name or Location', tactics: ['Defense Evasion'] },
  { id: 'T1036.007', name: 'Double File Extension', tactics: ['Defense Evasion'] },
  { id: 'T1055', name: 'Process Injection', tactics: ['Defense Evasion', 'Privilege Escalation'] },
  { id: 'T1070', name: 'Indicator Removal', tactics: ['Defense Evasion'] },
  { id: 'T1070.001', name: 'Clear Windows Event Logs', tactics: ['Defense Evasion'] },
  { id: 'T1070.003', name: 'Clear Command History', tactics: ['Defense Evasion'] },
  { id: 'T1070.006', name: 'Timestomp', tactics: ['Defense Evasion'] },
  { id: 'T1197', name: 'BITS Jobs', tactics: ['Defense Evasion', 'Persistence'] },
  { id: 'T1218.003', name: 'CMSTP', tactics: ['Defense Evasion'] },
  { id: 'T1218.007', name: 'Msiexec', tactics: ['Defense Evasion'] },
  { id: 'T1218.008', name: 'Odbcconf', tactics: ['Defense Evasion'] },
  { id: 'T1218.009', name: 'Regsvcs/Regasm', tactics: ['Defense Evasion'] },
  { id: 'T1220', name: 'XSL Script Processing', tactics: ['Defense Evasion'] },
  { id: 'T1553.005', name: 'Mark-of-the-Web Bypass', tactics: ['Defense Evasion'] },
  { id: 'T1562.004', name: 'Disable or Modify System Firewall', tactics: ['Defense Evasion'] },
  { id: 'T1562.009', name: 'Safe Mode Boot', tactics: ['Defense Evasion'] },
  { id: 'T1620', name: 'Reflective Code Loading', tactics: ['Defense Evasion'] },
  { id: 'T1095', name: 'Non-Application Layer Protocol', tactics: ['Command and Control'] },
  { id: 'T1071', name: 'Application Layer Protocol', tactics: ['Command and Control'] },
  { id: 'T1071.004', name: 'DNS', tactics: ['Command and Control'] },
  { id: 'T1090', name: 'Proxy', tactics: ['Command and Control'] },
  { id: 'T1219', name: 'Remote Access Software', tactics: ['Command and Control'] },
  { id: 'T1572', name: 'Protocol Tunneling', tactics: ['Command and Control'] },
  { id: 'T1021', name: 'Remote Services', tactics: ['Lateral Movement'] },
  { id: 'T1021.002', name: 'SMB/Windows Admin Shares', tactics: ['Lateral Movement'] },
  { id: 'T1021.004', name: 'SSH', tactics: ['Lateral Movement'] },
  { id: 'T1021.006', name: 'Windows Remote Management', tactics: ['Lateral Movement'] },
  { id: 'T1080', name: 'Taint Shared Content', tactics: ['Lateral Movement'] },
  {
    id: 'T1091',
    name: 'Replication Through Removable Media',
    tactics: ['Initial Access', 'Lateral Movement']
  },
  { id: 'T1570', name: 'Lateral Tool Transfer', tactics: ['Lateral Movement'] },
  { id: 'T1189', name: 'Drive-by Compromise', tactics: ['Initial Access'] },
  { id: 'T1190', name: 'Exploit Public-Facing Application', tactics: ['Initial Access'] },
  { id: 'T1203', name: 'Exploitation for Client Execution', tactics: ['Execution'] },
  { id: 'T1113', name: 'Screen Capture', tactics: ['Collection'] },
  { id: 'T1115', name: 'Clipboard Data', tactics: ['Collection'] },
  { id: 'T1560.001', name: 'Archive via Utility', tactics: ['Collection'] },
  { id: 'T1041', name: 'Exfiltration Over C2 Channel', tactics: ['Exfiltration'] },
  { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', tactics: ['Exfiltration'] },
  { id: 'T1567', name: 'Exfiltration Over Web Service', tactics: ['Exfiltration'] },
  { id: 'T1567.002', name: 'Exfiltration to Cloud Storage', tactics: ['Exfiltration'] },
  { id: 'T1485', name: 'Data Destruction', tactics: ['Impact'] },
  { id: 'T1489', name: 'Service Stop', tactics: ['Impact'] },
  { id: 'T1496', name: 'Resource Hijacking', tactics: ['Impact'] },
  { id: 'T1561.001', name: 'Disk Content Wipe', tactics: ['Impact'] },
  { id: 'T1561.002', name: 'Disk Structure Wipe', tactics: ['Impact'] },
  { id: 'T1587.001', name: 'Malware', tactics: ['Resource Development'] },
  { id: 'T1588.002', name: 'Tool', tactics: ['Resource Development'] }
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

/**
 * Table de correspondance des champs canoniques.
 *
 * IMPORTANT : les structures d'export SentinelOne varient selon la version de console, l'API
 * et le type d'export. Ces alias sont des correspondances heuristiques par nom de champ
 * (comparaison normalisée, sans casse ni séparateurs). Ils NE constituent PAS une spécification
 * officielle. Toute correspondance peut être corrigée via l'association manuelle des champs.
 * Les alias "pointés" ciblent un chemin complet ; les autres ciblent le dernier segment.
 */
export type CanonicalField =
  | 'threatId'
  | 'incidentId'
  | 'storylineId'
  | 'detectionName'
  | 'severity'
  | 'classification'
  | 'confidence'
  | 'detectedAt'
  | 'user'
  | 'endpoint'
  | 'os'
  | 'ip'
  | 'processName'
  | 'processPath'
  | 'pid'
  | 'ppid'
  | 'commandLine'
  | 'parentName'
  | 'parentPath'
  | 'parentPid'
  | 'parentCommandLine'
  | 'md5'
  | 'sha1'
  | 'sha256'
  | 'signed'
  | 'publisher'
  | 'filePath'
  | 'status'
  | 'mitigationStatus'
  | 'analystVerdict'
  | 'action'
  | 'actionAt'
  | 'url'
  | 'domain'
  | 'remoteIp';

export const CANONICAL_FIELDS: readonly CanonicalField[] = [
  'threatId',
  'incidentId',
  'storylineId',
  'detectionName',
  'severity',
  'classification',
  'confidence',
  'detectedAt',
  'user',
  'endpoint',
  'os',
  'ip',
  'processName',
  'processPath',
  'pid',
  'ppid',
  'commandLine',
  'parentName',
  'parentPath',
  'parentPid',
  'parentCommandLine',
  'md5',
  'sha1',
  'sha256',
  'signed',
  'publisher',
  'filePath',
  'status',
  'mitigationStatus',
  'analystVerdict',
  'action',
  'actionAt',
  'url',
  'domain',
  'remoteIp'
];

export const FIELD_ALIASES: Readonly<Record<CanonicalField, readonly string[]>> = {
  threatId: ['threatinfo.threatid', 'threatid', 'threat_id', 'threatid', 'id'],
  incidentId: ['incidentid', 'incident_id'],
  storylineId: ['threatinfo.storyline', 'storyline', 'storylineid', 'srcprocstorylineid'],
  detectionName: [
    'threatinfo.threatname',
    'threatname',
    'threatdetails',
    'threat',
    'detectionname',
    'name',
    'alertname',
    'rulename'
  ],
  severity: ['severity', 'threatseverity', 'risklevel'],
  classification: ['threatinfo.classification', 'classification', 'classificationnomdufichier'],
  confidence: ['threatinfo.confidencelevel', 'confidencelevel', 'confidence'],
  detectedAt: [
    'threatinfo.identifiedat',
    'threatinfo.createdat',
    'identifiedat',
    'identifyingtime',
    'reportedtime',
    'detectedat',
    'createdat',
    'timestamp',
    'time',
    'date',
    'eventtime'
  ],
  user: [
    'threatinfo.processuser',
    'agentdetectioninfo.agentlastloggedinusername',
    'processuser',
    'username',
    'user',
    'loggedinuser',
    'lastloggedinuser'
  ],
  endpoint: [
    'agentrealtimeinfo.agentcomputername',
    'agentdetectioninfo.agentcomputername',
    'agentcomputername',
    'computername',
    'endpoint',
    'endpointname',
    'hostname',
    'host',
    'device'
  ],
  os: [
    'agentrealtimeinfo.agentosname',
    'agentdetectioninfo.agentosname',
    'agentosname',
    'agentostype',
    'osname',
    'os',
    'ostype'
  ],
  ip: ['agentdetectioninfo.agentipv4', 'agentipv4', 'externalip', 'agentip', 'ipaddress', 'localip', 'ip'],
  processName: [
    'threatinfo.originatorprocess',
    'processname',
    'originatorprocess',
    'process',
    'image',
    'srcprocname',
    'tgtprocname'
  ],
  processPath: ['processpath', 'imagepath', 'srcprocimagepath', 'tgtprocimagepath', 'processimagepath'],
  pid: ['pid', 'processid', 'srcprocpid', 'tgtprocpid'],
  ppid: ['ppid', 'parentpid', 'parentprocessid', 'srcprocparentpid'],
  commandLine: [
    'commandline',
    'cmdline',
    'processcommandline',
    'srcproccmdline',
    'tgtproccmdline',
    'command'
  ],
  parentName: ['parentprocessname', 'parentname', 'srcprocparentname', 'parentprocess'],
  parentPath: ['parentprocesspath', 'parentimagepath', 'srcprocparentimagepath'],
  parentPid: ['parentprocesspid'],
  parentCommandLine: ['parentcommandline', 'parentprocesscommandline'],
  md5: ['threatinfo.md5', 'md5', 'md5hash'],
  sha1: ['threatinfo.sha1', 'sha1', 'sha1hash', 'hash', 'filecontenthash', 'contenthash'],
  sha256: ['threatinfo.sha256', 'sha256', 'sha256hash'],
  signed: [
    'threatinfo.isvalidcertificate',
    'isvalidcertificate',
    'signed',
    'signaturestatus',
    'issigned',
    'certificatestatus'
  ],
  publisher: [
    'threatinfo.publishername',
    'publishername',
    'publisher',
    'signer',
    'certificateid',
    'signedby'
  ],
  filePath: [
    'threatinfo.filepath',
    'filepath',
    'path',
    'filefullname',
    'file',
    'quarantinedpath',
    'filename'
  ],
  status: ['threatinfo.incidentstatus', 'incidentstatus', 'status'],
  mitigationStatus: ['threatinfo.mitigationstatus', 'mitigationstatus'],
  analystVerdict: ['threatinfo.analystverdict', 'analystverdict', 'verdict'],
  action: ['action', 'mitigationaction', 'actiontype', 'mitigationname'],
  actionAt: [
    'timestamputc',
    'mitigationstartedat',
    'mitigationendedat',
    'actiontime',
    'killedat',
    'quarantinedat'
  ],
  url: ['url', 'requesturl'],
  domain: ['domain', 'dnsrequest', 'dns', 'hostnamerequested'],
  remoteIp: ['remoteip', 'dstip', 'destinationip', 'dstipaddress']
};

/** Association manuelle : nom de champ source (chemin normalisé) -> champ canonique. */
export type ManualMapping = Readonly<Record<string, CanonicalField>>;

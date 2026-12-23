/**
 * Modèle métier de Sentinel Incident Analyzer.
 * Toutes les structures sont des données immuables (readonly) produites par des fonctions pures.
 */

/** Nature épistémique d'une information affichée à l'analyste. */
export type Certainty = 'observed' | 'deduced' | 'hypothesis' | 'correlation' | 'unavailable' | 'manual';

/** Localisation précise d'une donnée dans un fichier source. */
export interface Provenance {
  readonly fileId: string;
  readonly fileName: string;
  readonly recordIndex: number;
  readonly fieldPath: string;
}

/** Valeur accompagnée de sa nature et de sa provenance. */
export interface Fact<T = string> {
  readonly value: T;
  readonly certainty: Certainty;
  readonly sources: readonly Provenance[];
  readonly note?: string;
}

export type SourceKind =
  | 'threats-json'
  | 'indicators-json'
  | 'generic-json'
  | 'threats-csv'
  | 'kill-report-csv'
  | 'quarantine-report-csv'
  | 'generic-csv'
  | 'text';

export interface ImportIssue {
  readonly level: 'error' | 'warning' | 'info';
  readonly message: string;
  readonly recordIndex?: number;
}

/** Métadonnées d'un fichier importé (traçabilité). */
export interface SourceFile {
  readonly id: string;
  readonly name: string;
  readonly size: number;
  readonly importedAt: string;
  readonly sha256: string;
  readonly kind: SourceKind;
  readonly encoding: string;
  readonly delimiter?: string;
  readonly parserVersion: string;
  readonly recordCount: number;
  readonly columns: readonly string[];
  readonly issues: readonly ImportIssue[];
}

/** Enregistrement brut, préservé sans modification (objet sans prototype). */
export interface RawRecord {
  readonly fileId: string;
  readonly index: number;
  readonly data: Readonly<Record<string, unknown>>;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';

export interface ProcessInfo {
  readonly key: string;
  readonly role: 'target' | 'parent' | 'child' | 'originator';
  readonly name?: Fact;
  readonly path?: Fact;
  readonly pid?: Fact;
  readonly ppid?: Fact;
  readonly commandLine?: Fact;
  readonly user?: Fact;
  readonly md5?: Fact;
  readonly sha1?: Fact;
  readonly sha256?: Fact;
  readonly signed?: Fact<'signed' | 'unsigned'>;
  readonly publisher?: Fact;
  readonly startedAt?: Fact;
  readonly parentKey?: string;
}

export interface BehaviorIndicator {
  readonly category?: string;
  readonly description: string;
  readonly tactics: readonly { tactic: string; techniques: readonly string[] }[];
  readonly source: Provenance;
  /** Format « indicators » récent : sévérité, horodatage et processus observés de l'indicateur. */
  readonly severity?: string;
  readonly at?: string;
  readonly detail?: string;
  readonly observables?: readonly string[];
  readonly agentUuid?: string;
}

export interface MitigationAction {
  readonly action: string;
  readonly status?: string;
  readonly at?: string;
  readonly atRaw?: string;
  readonly certainty: Certainty;
  readonly source: Provenance;
}

export type TriageStatus =
  'new' | 'investigating' | 'waiting-user' | 'waiting-validation' | 'confirmed' | 'false-positive' | 'closed';

export interface TriageEntry {
  readonly at: string;
  readonly author: string;
  readonly kind: 'status' | 'comment' | 'field';
  readonly text: string;
}

/** Qualification manuelle : toujours séparée des observations. */
export interface Triage {
  readonly status: TriageStatus;
  readonly notes: string;
  readonly businessImpact: string;
  readonly conclusion: string;
  readonly actionsTaken: string;
  readonly recommendations: string;
  readonly jiraRef: string;
  readonly processedAt: string;
  readonly aiContext: AiContext;
  readonly history: readonly TriageEntry[];
}

export interface AiContext {
  readonly application: string;
  readonly userResponse: string;
  readonly teamActions: string;
  readonly businessImpact: string;
}

/** Incident normalisé, reconstruit à partir d'un ou plusieurs enregistrements bruts. */
export interface Incident {
  readonly uid: string;
  readonly threatId?: Fact;
  readonly incidentId?: Fact;
  readonly storylineId?: Fact;
  readonly detectionName?: Fact;
  readonly severity: Fact<Severity>;
  readonly classification?: Fact;
  readonly confidence?: Fact;
  readonly detectedAt?: Fact;
  readonly detectedAtRaw?: string;
  readonly user?: Fact;
  readonly endpoint?: Fact;
  readonly os?: Fact;
  readonly ips: readonly Fact[];
  readonly processes: readonly ProcessInfo[];
  readonly files: readonly Fact[];
  readonly network: readonly Fact[];
  readonly indicators: readonly BehaviorIndicator[];
  readonly mitigations: readonly MitigationAction[];
  readonly s1Status?: Fact;
  readonly analystVerdict?: Fact;
  /** Tous les champs aplatis, y compris ceux non interprétés. */
  readonly fields: readonly { path: string; value: string; source: Provenance }[];
  readonly records: readonly { fileId: string; index: number }[];
  readonly duplicateOf?: string;
  readonly incomplete: readonly string[];
}

export interface RuleFinding {
  readonly ruleId: string;
  readonly ruleVersion: string;
  readonly title: string;
  readonly incidentUid: string;
  readonly confidence: 'low' | 'medium' | 'high';
  readonly evidence: readonly { text: string; source?: Provenance }[];
  readonly mitre: readonly string[];
  readonly certainty: 'deduced';
}

export interface Correlation {
  readonly id: string;
  readonly kind: string;
  readonly key: string;
  readonly incidentUids: readonly string[];
  readonly justification: string;
  readonly data: string;
  readonly confidence: 'low' | 'medium' | 'high';
  readonly limits: string;
}

export type IocType =
  'ipv4' | 'ipv6' | 'domain' | 'url' | 'md5' | 'sha1' | 'sha256' | 'filename' | 'path' | 'process';

export interface Ioc {
  readonly type: IocType;
  readonly value: string;
  readonly incidentUids: readonly string[];
  readonly occurrences: number;
  readonly certainty: Certainty;
  readonly sources: readonly Provenance[];
}

export interface MitreMapping {
  readonly incidentUid: string;
  readonly techniqueId: string;
  readonly origin: 'sentinelone' | 'local-engine' | 'manual';
  readonly evidence: string;
  readonly confidence: 'low' | 'medium' | 'high';
  readonly validated: boolean;
}

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
export const TRIAGE_STATUSES: readonly TriageStatus[] = [
  'new',
  'investigating',
  'waiting-user',
  'waiting-validation',
  'confirmed',
  'false-positive',
  'closed'
];

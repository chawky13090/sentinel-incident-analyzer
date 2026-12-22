import type { Analysis } from '../application/analyze';
import type { Ioc, SourceFile, Triage } from '../domain/types';
import { techniqueById } from '../mitre/attack-subset';
import { Pseudonymizer, type PrivacyOptions } from '../security/privacy';
import { emptyTriage, STATUS_LABELS } from '../session/triage';
import type { Sheet } from './formats/xlsx';

/** Liste bornée d'identifiants (le détail complet reste disponible dans l'export JSON). */
const ids = (u: readonly string[], max = 50): string =>
  u.length > max ? `${u.slice(0, max).join(' ')} … (+${u.length - max}, voir export JSON)` : u.join(' ');

/** Jeux tabulaires exportables (XLSX / CSV), avec options de confidentialité appliquées. */
export function incidentSheet(
  a: Analysis,
  triage: ReadonlyMap<string, Triage>,
  privacy: PrivacyOptions,
  ps = new Pseudonymizer(privacy)
): Sheet {
  return {
    name: 'Incidents',
    head: [
      'Incident',
      'Threat ID',
      'Incident ID',
      'Storyline ID',
      'Horodatage UTC',
      'Horodatage source',
      'Détection',
      'Sévérité',
      'Classification',
      'Utilisateur',
      'Poste',
      'OS',
      'Processus',
      'Empreinte',
      'Mitigations',
      'Statut',
      'Référence Jira',
      'Doublon de',
      'Champs manquants'
    ],
    rows: a.incidents.map((i) => {
      const t = triage.get(i.uid) ?? emptyTriage();
      const p = i.processes.find((x) => x.role === 'target');
      return [
        i.uid,
        i.threatId?.value ?? '',
        i.incidentId?.value ?? '',
        i.storylineId?.value ?? '',
        i.detectedAt?.certainty === 'unavailable' ? '' : (i.detectedAt?.value ?? ''),
        i.detectedAtRaw ?? '',
        ps.text(i.detectionName?.value) ?? '',
        i.severity.value,
        i.classification?.value ?? '',
        ps.user(i.user?.value) ?? '',
        ps.host(i.endpoint?.value) ?? '',
        i.os?.value ?? '',
        ps.text(p?.name?.value ?? p?.path?.value) ?? '',
        p?.sha256?.value ?? p?.sha1?.value ?? p?.md5?.value ?? '',
        [...new Set(i.mitigations.map((m) => m.action))].join(', '),
        STATUS_LABELS[t.status],
        t.jiraRef,
        i.duplicateOf ?? '',
        i.incomplete.join(', ')
      ];
    })
  };
}

export function iocSheet(
  iocs: readonly Ioc[],
  privacy: PrivacyOptions,
  ps = new Pseudonymizer(privacy)
): Sheet {
  return {
    name: 'IOC',
    head: ['Type', 'Valeur', 'Nature', 'Occurrences', 'Incidents', 'Provenance'],
    rows: iocs.map((i) => [
      i.type,
      ps.text(i.value) ?? '',
      i.certainty,
      i.occurrences,
      ids(i.incidentUids),
      i.sources
        .slice(0, 5)
        .map((s) => `${s.fileName}#${s.recordIndex + 1}:${s.fieldPath}`)
        .join(' ; ')
    ])
  };
}

export function findingSheet(a: Analysis, ps: Pseudonymizer): Sheet {
  return {
    name: 'Constats',
    head: ['Incident', 'Règle', 'Version', 'Titre', 'Confiance', 'Éléments'],
    rows: a.findings.map((f) => [
      f.incidentUid,
      f.ruleId,
      f.ruleVersion,
      f.title,
      f.confidence,
      f.evidence.map((e) => ps.text(e.text)).join(' ; ')
    ])
  };
}

export function correlationSheet(a: Analysis, ps: Pseudonymizer): Sheet {
  return {
    name: 'Corrélations',
    head: ['Type', 'Justification', 'Confiance', 'Nb incidents', 'Incidents', 'Données', 'Limites'],
    rows: a.correlations.map((c) => [
      c.kind,
      ps.text(c.justification) ?? '',
      c.confidence,
      c.incidentUids.length,
      ids(c.incidentUids),
      ps.text(c.data) ?? '',
      c.limits
    ])
  };
}

export function mitreSheet(a: Analysis): Sheet {
  return {
    name: 'MITRE',
    head: ['Incident', 'Technique', 'Nom', 'Tactiques', 'Origine', 'Confiance', 'Validée', 'Preuve'],
    rows: a.mitre.map((m) => [
      m.incidentUid,
      m.techniqueId,
      techniqueById(m.techniqueId)?.name ?? '',
      techniqueById(m.techniqueId)?.tactics.join(', ') ?? '',
      m.origin,
      m.confidence,
      m.validated ? 'oui' : 'non',
      m.evidence
    ])
  };
}

export function sourcesSheet(files: readonly SourceFile[]): Sheet {
  return {
    name: 'Sources',
    head: [
      'Fichier',
      'Taille (octets)',
      'Importé le',
      'SHA-256',
      'Type détecté',
      'Encodage',
      'Séparateur',
      'Version parseur',
      'Enregistrements',
      'Anomalies'
    ],
    rows: files.map((f) => [
      f.name,
      f.size,
      f.importedAt,
      f.sha256,
      f.kind,
      f.encoding,
      f.delimiter === '\t' ? 'TAB' : (f.delimiter ?? ''),
      f.parserVersion,
      f.recordCount,
      f.issues.map((i) => `${i.level}: ${i.message}`).join(' | ')
    ])
  };
}

export function workbook(
  a: Analysis,
  files: readonly SourceFile[],
  triage: ReadonlyMap<string, Triage>,
  privacy: PrivacyOptions
): Sheet[] {
  const ps = new Pseudonymizer(privacy);
  return [
    incidentSheet(a, triage, privacy, ps),
    iocSheet(a.iocs, privacy, ps),
    findingSheet(a, ps),
    correlationSheet(a, ps),
    mitreSheet(a),
    sourcesSheet(files)
  ];
}

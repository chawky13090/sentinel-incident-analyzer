import type { Triage, TriageEntry, TriageStatus } from '../domain/types';

export const emptyTriage = (): Triage => ({
  status: 'new',
  notes: '',
  businessImpact: '',
  conclusion: '',
  actionsTaken: '',
  recommendations: '',
  jiraRef: '',
  processedAt: '',
  aiContext: { application: '', userResponse: '', teamActions: '', businessImpact: '' },
  history: []
});

export type TriagePatch = Partial<Omit<Triage, 'history' | 'aiContext'>> & {
  aiContext?: Partial<Triage['aiContext']>;
};

/** Applique une modification et journalise chaque changement (traçabilité de l'analyste). */
export function applyTriage(t: Triage, patch: TriagePatch, author: string, at: string): Triage {
  const entries: TriageEntry[] = [];
  if (patch.status && patch.status !== t.status)
    entries.push({ at, author, kind: 'status', text: `Statut : ${t.status} → ${patch.status}` });
  for (const k of [
    'notes',
    'businessImpact',
    'conclusion',
    'actionsTaken',
    'recommendations',
    'jiraRef',
    'processedAt'
  ] as const) {
    const v = patch[k];
    if (v !== undefined && v !== t[k])
      entries.push({ at, author, kind: 'field', text: `Champ « ${k} » modifié` });
  }
  const aiContext = { ...t.aiContext, ...(patch.aiContext ?? {}) };
  if (patch.aiContext && JSON.stringify(aiContext) !== JSON.stringify(t.aiContext))
    entries.push({ at, author, kind: 'field', text: 'Contexte IA modifié' });
  const { aiContext: _ignored, ...rest } = patch;
  void _ignored;
  return { ...t, ...rest, aiContext, history: [...t.history, ...entries] };
}

export function addComment(t: Triage, text: string, author: string, at: string): Triage {
  const clean = text.trim().slice(0, 10_000);
  if (!clean) return t;
  return { ...t, history: [...t.history, { at, author, kind: 'comment', text: clean }] };
}

export const STATUS_LABELS: Readonly<Record<TriageStatus, string>> = {
  new: 'Nouveau',
  investigating: 'En cours d’investigation',
  'waiting-user': 'En attente de retour utilisateur',
  'waiting-validation': 'En attente de validation',
  confirmed: 'Incident confirmé',
  'false-positive': 'Faux positif confirmé par un analyste',
  closed: 'Clos'
};

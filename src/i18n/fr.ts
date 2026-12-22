/** Dictionnaire français. Ajouter une langue = fournir un dictionnaire de même forme. */
export const fr = {
  app: 'Sentinel Incident Analyzer',
  nav: {
    dashboard: 'Tableau de bord',
    import: 'Importation',
    incidents: 'Incidents',
    threats: 'Menaces',
    timeline: 'Chronologie',
    correlation: 'Corrélations',
    iocs: 'IOC',
    mitre: 'MITRE ATT&CK',
    ai: 'Agents IA',
    rules: 'Règles',
    reports: 'Rapports',
    session: 'Session',
    settings: 'Paramètres'
  },
  certainty: {
    observed: 'Fait observé',
    deduced: 'Déduit',
    hypothesis: 'Hypothèse',
    correlation: 'Corrélation',
    unavailable: 'Indisponible',
    manual: 'Qualification manuelle'
  },
  severity: {
    critical: 'Critique',
    high: 'Élevée',
    medium: 'Moyenne',
    low: 'Faible',
    info: 'Info',
    unknown: 'Non renseignée'
  },
  search: 'Recherche globale (incident, poste, utilisateur, hash, commande…)',
  demoBanner: 'MODE DÉMONSTRATION — données entièrement synthétiques, sans lien avec une entreprise réelle.',
  empty: 'Aucune donnée importée. Importez des exports SentinelOne ou lancez le mode démonstration.',
  theme: 'Changer de thème (cyber, sombre, clair)'
} as const;

export type Dict = typeof fr;
export const t: Dict = fr;

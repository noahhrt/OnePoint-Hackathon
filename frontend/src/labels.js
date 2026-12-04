export const AXES = {
  accessibility: { label: 'Accessibilité', icon: '♿', color: 'var(--axis-a11y)' },
  security: { label: 'Sécurité', icon: '🔒', color: 'var(--axis-sec)' },
  green: { label: 'Green IT', icon: '🌱', color: 'var(--axis-green)' },
}

export const SEVERITIES = {
  critical: { label: 'Critique', plural: 'Critiques' },
  major: { label: 'Majeure', plural: 'Majeures' },
  minor: { label: 'Mineure', plural: 'Mineures' },
}

export const PHASES = [
  { id: 'fetch', label: 'Récupération' },
  { id: 'explore', label: 'Exploration' },
  { id: 'accessibility', label: 'Accessibilité' },
  { id: 'security', label: 'Sécurité' },
  { id: 'green', label: 'Green IT' },
  { id: 'report', label: 'Rapport' },
]

export const ACTIONS = {
  list_files: 'Liste',
  read_file: 'Lit',
  search_code: 'Cherche',
  list_candidates: 'Alertes',
  dismiss_candidate: 'Écarte',
  report_finding: 'Signale',
  answer: 'Conclut',
}

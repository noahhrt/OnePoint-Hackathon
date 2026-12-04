export const AXES = {
  security: {
    label: 'Sécurité', color: 'var(--axis-sec)', reference: 'OWASP Top 10',
    description: 'Secrets commités, injections SQL et de commande, XSS, dépendances vulnérables, configuration permissive.',
  },
  accessibility: {
    label: 'Accessibilité', color: 'var(--axis-a11y)', reference: 'WCAG 2.1 AA · RGAA 4.1',
    description: 'Alternatives aux images, étiquettes de formulaire, navigation au clavier, contrastes, titres.',
  },
  green: {
    label: 'Green IT', color: 'var(--axis-green)', reference: 'GreenIT.fr · RGESN',
    description: 'Images lourdes, dépendances inutiles, scripts tiers bloquants, polling et requêtes en boucle.',
  },
  privacy: {
    label: 'Vie privée / RGPD', icon: '🛡️', color: 'var(--axis-privacy)', reference: 'RGPD · ePrivacy · CNIL',
    description: 'Traceurs sans consentement, Google Fonts et CDN tiers, données personnelles dans les URL et les logs, formulaires sans information.',
  },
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
  { id: 'privacy', label: 'Vie privée' },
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

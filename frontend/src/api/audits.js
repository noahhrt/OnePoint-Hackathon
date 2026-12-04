// Client for the audit API (server.py). Same origin: Vite proxies /api in dev.

async function check(response, what) {
  if (!response.ok) {
    let detail = ''
    try { detail = (await response.json()).detail } catch { /* not JSON */ }
    throw new Error(detail || `${what} a échoué (HTTP ${response.status})`)
  }
  return response.json()
}

function query(options) {
  const params = new URLSearchParams()
  if (options.model) params.set('model', options.model)
  params.set('llm', options.llm ? 'true' : 'false')
  if (options.name) params.set('name', options.name)
  return params.toString()
}

export async function getModels() {
  return check(await fetch('/api/models'), 'La liste des modèles')
}

export async function startZipAudit(file, options) {
  const response = await fetch(`/api/audits?${query({ ...options, name: file.name })}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/zip' },
    body: file,
  })
  return check(response, "L'envoi de l'archive")
}

export async function startGitAudit(url, options) {
  const response = await fetch(`/api/audits?${query(options)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ git_url: url }),
  })
  return check(response, 'Le lancement de l’audit')
}

// Server-Sent Events: phases, agent steps, findings, then the report. Returns a stop function.
export function followAudit(id, onEvent, onError) {
  const source = new EventSource(`/api/audits/${id}/events`)
  source.onmessage = (message) => {
    const event = JSON.parse(message.data)
    onEvent(event)
    if (event.type === 'end') source.close()
  }
  source.onerror = () => {
    if (source.readyState === EventSource.CLOSED) onError?.(new Error('Connexion au serveur perdue'))
  }
  return () => source.close()
}

export const reportUrl = (id, format) => `/api/audits/${id}/report.${format}`

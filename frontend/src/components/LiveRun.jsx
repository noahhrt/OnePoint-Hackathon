import { useEffect, useMemo, useRef } from 'react'
import { ACTIONS, AXES, PHASES, SEVERITIES } from '../labels'

// Live view of the audit: phase timeline, counters, and what each agent is doing right now.
const LiveRun = ({ name, events }) => {
  const logRef = useRef(null)

  const state = useMemo(() => {
    const done = new Set()
    let current = 'fetch'
    let message = 'Envoi du dépôt…'
    let candidates = 0
    let added = 0
    let dismissed = 0
    let files = null
    const log = []
    for (const e of events) {
      if (e.type === 'phase') {
        if (e.phase !== current && e.phase !== 'queued') done.add(current)
        if (e.phase !== 'queued') current = e.phase
        message = e.message
      } else if (e.type === 'overview') files = e.overview.files
      else if (e.type === 'candidates') {
        candidates += e.count
        log.push({ kind: 'scan', axis: e.axis, text: `${e.count} alerte(s) remontée(s) par l’analyse statique` })
      } else if (e.type === 'step') log.push({ kind: 'step', ...e })
      else if (e.type === 'finding') {
        added += 1
        log.push({ kind: 'finding', axis: e.finding.axis, finding: e.finding })
      } else if (e.type === 'dismissed') {
        dismissed += 1
        log.push({ kind: 'dismissed', ...e })
      } else if (e.type === 'warning') log.push({ kind: 'warning', text: e.message })
    }
    return { done, current, message, candidates, added, dismissed, files, log }
  }, [events])

  useEffect(() => {
    const el = logRef.current
    if (el && el.scrollHeight - el.scrollTop - el.clientHeight < 200) el.scrollTop = el.scrollHeight
  }, [state.log.length])

  return (
    <section className="panel" aria-labelledby="run-title">
      <h1 id="run-title">Audit en cours{name ? ` : ${name}` : ''}</h1>
      <p className="status-line" role="status" aria-live="polite">
        <span className="spinner" aria-hidden="true" /> {state.message}
      </p>

      <ol className="timeline" style={{ '--phases': PHASES.length }}>
        {PHASES.map((p) => {
          const status = state.done.has(p.id) ? 'done' : state.current === p.id ? 'active' : 'todo'
          return (
            <li key={p.id} className={status} aria-current={status === 'active' ? 'step' : undefined}>
              <span className="dot" aria-hidden="true">{status === 'done' ? '✓' : ''}</span>
              {p.label}
              <span className="visually-hidden">{status === 'done' ? ' (terminé)' : status === 'active' ? ' (en cours)' : ''}</span>
            </li>
          )
        })}
      </ol>

      <dl className="counters">
        <div><dt>Fichiers</dt><dd>{state.files ?? '…'}</dd></div>
        <div><dt>Alertes statiques</dt><dd>{state.candidates}</dd></div>
        <div><dt>Ajouts des agents</dt><dd>{state.added}</dd></div>
        <div><dt>Faux positifs écartés</dt><dd>{state.dismissed}</dd></div>
      </dl>

      <h2 className="log-title">Journal des agents</h2>
      <ol className="agent-log" ref={logRef} tabIndex={0} aria-label="Journal des agents">
        {state.log.length === 0 && <li className="muted">En attente des premières actions…</li>}
        {state.log.map((item, i) => <LogItem key={i} item={item} />)}
      </ol>
    </section>
  )
}

const LogItem = ({ item }) => {
  const axis = AXES[item.axis]
  const tag = axis && <span className="axis-tag" style={{ '--pill': axis.color }}>{axis.label}</span>
  if (item.kind === 'step') {
    return (
      <li className={`log step${item.failed ? ' failed' : ''}`}>
        {tag}
        <p className="thought">{item.thought}</p>
        {item.action !== 'answer' ? (
          <p className="action"><span className="action-chip">{ACTIONS[item.action] || item.action}</span>
            <code>{item.input}</code></p>
        ) : (
          <p className="action"><span className="action-chip done">Conclut</span> {item.input}</p>
        )}
      </li>
    )
  }
  if (item.kind === 'finding') {
    const f = item.finding
    return (
      <li className="log finding">{tag}<span className={`sev ${f.severity}`}>{SEVERITIES[f.severity]?.label ?? f.severity}</span>
        <strong>{f.title}</strong> <code>{f.file}{f.line ? `:${f.line}` : ''}</code></li>
    )
  }
  if (item.kind === 'dismissed') {
    return <li className="log dismissed">{tag}Faux positif écarté : {item.title} <code>{item.location}</code> — {item.reason}</li>
  }
  if (item.kind === 'warning') return <li className="log warning">⚠ {item.text}</li>
  return <li className="log scan">{tag}{item.text}</li>
}

export default LiveRun

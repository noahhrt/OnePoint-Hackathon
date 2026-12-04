import { useMemo, useState } from 'react'
import { reportUrl } from '../api/audits'
import { AXES, SEVERITIES } from '../labels'

const Report = ({ report, jobId, onNew }) => {
  const [axis, setAxis] = useState('all')
  const [severities, setSeverities] = useState(new Set(Object.keys(SEVERITIES)))
  const [search, setSearch] = useState('')
  const [source, setSource] = useState('all')

  const findings = useMemo(() => {
    const q = search.trim().toLowerCase()
    return report.findings.filter((f) =>
      (axis === 'all' || f.axis === axis)
      && severities.has(f.severity)
      && (source === 'all' || f.source === source)
      && (!q || `${f.title} ${f.file} ${f.description}`.toLowerCase().includes(q)))
  }, [report, axis, severities, search, source])

  const toggle = (sev) => setSeverities((set) => {
    const next = new Set(set)
    if (next.has(sev)) next.delete(sev)
    else next.add(sev)
    return next
  })

  const total = report.findings.length
  const fromAgents = report.findings.filter((f) => f.source === 'agent').length

  const axisKeys = Object.keys(AXES).filter((k) => report.axes[k])

  return (
    <section className="report" aria-labelledby="report-title">
      <div className="report-head">
        <div>
          <p className="meta">
            {report.name} · {report.overview.files} fichiers · {formatDuration(report.duration_s)} ·{' '}
            {report.llm_used ? <>analyse statique + agents (<code>{report.model}</code>)</> : 'analyse statique seule'}
          </p>
          <h1 id="report-title">{total} problème{total > 1 ? 's' : ''} détecté{total > 1 ? 's' : ''}</h1>
          <p className="report-sub">
            Dont {report.counts.critical} critique{report.counts.critical > 1 ? 's' : ''},{' '}
            {report.counts.major} majeur{report.counts.major > 1 ? 's' : ''} et{' '}
            {report.counts.minor} mineur{report.counts.minor > 1 ? 's' : ''}.
            {report.llm_used && ` ${fromAgents} ajouté(s) par les agents, ${report.dismissed.length} faux positif(s) écarté(s).`}
          </p>
        </div>
        <div className="actions">
          <a className="button secondary" href={reportUrl(jobId, 'md')} download>Télécharger (.md)</a>
          <a className="button secondary" href={reportUrl(jobId, 'html')} download>HTML</a>
          <a className="button secondary" href={reportUrl(jobId, 'json')} download>JSON</a>
          <button type="button" className="button primary" onClick={onNew}>Nouvel audit</button>
        </div>
      </div>

      <div className="score-grid" role="group" aria-label="Scores par axe (cliquer pour filtrer)">
        {axisKeys.map((key) => {
          const a = report.axes[key]
          const n = a.counts.critical + a.counts.major + a.counts.minor
          return (
            <button key={key} type="button" className={`score-card${axis === key ? ' selected' : ''}`}
                    style={{ '--pill': AXES[key].color }} aria-pressed={axis === key}
                    onClick={() => setAxis(axis === key ? 'all' : key)}>
              <span className="score-top">
                <span className="score-name"><span className="axis-dot" aria-hidden="true" />{a.label}</span>
                <span className="hint">{n} problème{n > 1 ? 's' : ''}</span>
              </span>
              <span className="score-value">{a.score}<span className="score-max"> / 100</span></span>
              <span className="score-bar" aria-hidden="true"><span style={{ width: `${a.score}%` }} /></span>
              <span className="hint">
                {a.counts.critical > 0
                  ? `${a.counts.critical} critique${a.counts.critical > 1 ? 's' : ''} à corriger en premier`
                  : `${a.counts.major} majeur(s) · ${a.counts.minor} mineur(s)`}
              </span>
            </button>
          )
        })}
      </div>

      <div className="panel">
        <h2>Synthèse</h2>
        <p className="summary-text">{report.summary}</p>
        {report.warnings.length > 0 && (
          <div className="limits">
            <h3>Limites de cet audit</h3>
            <ul>{report.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
          </div>
        )}
      </div>

      <div className="panel list-panel">
        <div className="list-head">
          <h2 id="findings-title">Problèmes</h2>
          <div className="list-tools">
            <div className="segmented" role="group" aria-label="Axe">
              <button type="button" className={axis === 'all' ? 'segment active' : 'segment'}
                      aria-pressed={axis === 'all'} onClick={() => setAxis('all')}>Tous</button>
              {axisKeys.map((k) => (
                <button key={k} type="button" className={axis === k ? 'segment active' : 'segment'}
                        style={{ '--pill': AXES[k].color }} aria-pressed={axis === k} onClick={() => setAxis(k)}>
                  <span className="axis-dot" aria-hidden="true" />{AXES[k].label}
                </button>
              ))}
            </div>
            <label className="visually-hidden" htmlFor="finding-search">Rechercher un problème</label>
            <input id="finding-search" type="search" value={search} onChange={(e) => setSearch(e.target.value)}
                   placeholder="Rechercher un fichier, un mot-clé…" />
          </div>
        </div>
        <div className="list-filters">
          <fieldset className="sev-filter">
            <legend className="visually-hidden">Sévérité</legend>
            {Object.entries(SEVERITIES).map(([key, s]) => (
              <label key={key} className={`chip ${key}${severities.has(key) ? ' on' : ''}`}>
                <input type="checkbox" checked={severities.has(key)} onChange={() => toggle(key)} />
                {s.plural} <span className="chip-count">{report.counts[key]}</span>
              </label>
            ))}
          </fieldset>
          <label className="field inline">
            <span>Origine</span>
            <select value={source} onChange={(e) => setSource(e.target.value)}>
              <option value="all">Toutes</option>
              <option value="agent">Agents IA</option>
              <option value="scanner">Analyse statique</option>
            </select>
          </label>
        </div>

        <ul className="findings" aria-labelledby="findings-title">
          {findings.map((f) => <FindingRow key={f.id} f={f} />)}
        </ul>
        {findings.length === 0 && <p className="empty">Aucun problème ne correspond à ces filtres.</p>}
        <p className="list-foot" role="status">{findings.length} sur {total} affiché{findings.length > 1 ? 's' : ''}</p>
      </div>

      {report.dismissed.length > 0 && (
        <details className="panel">
          <summary>Alertes écartées par les agents ({report.dismissed.length})</summary>
          <ul className="dismissed-list">
            {report.dismissed.map((d) => (
              <li key={d.id}><strong>{d.title}</strong> <code>{d.location}</code> — {d.reason}</li>
            ))}
          </ul>
        </details>
      )}
    </section>
  )
}

const formatDuration = (s) => {
  const total = Math.round(s)
  return total < 60 ? `${total} s` : `${Math.floor(total / 60)} min ${String(total % 60).padStart(2, '0')} s`
}

const FindingRow = ({ f }) => {
  const axis = AXES[f.axis]
  const location = f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : 'Dépôt'
  return (
    <li className="finding-row">
      <details>
        <summary>
          <span className={`sev ${f.severity}`}>{SEVERITIES[f.severity].label}</span>
          <span className="finding-main">
            <span className="finding-title">{f.title}</span>
            <code className="location">{location}</code>
          </span>
          <span className="finding-axis" style={{ '--pill': axis.color }}>
            <span className="axis-dot" aria-hidden="true" />{axis.label}
          </span>
          <span className="finding-source">{f.source === 'agent' ? 'Agent' : 'Règle'}</span>
          <svg className="chevron" aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none"
               stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="m6 9 6 6 6-6" /></svg>
        </summary>
        <div className="finding-body">
          {f.description && <p>{f.description}</p>}
          {f.evidence && <pre className="evidence"><code>{f.evidence}</code></pre>}
          {f.fix && <p><strong>Correctif :</strong> {f.fix}</p>}
          <p className="hint">
            {f.source === 'agent' ? 'Signalé par un agent IA' : `Règle ${f.rule}, confirmée par l’audit`} · {f.id}
          </p>
        </div>
      </details>
    </li>
  )
}

export default Report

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

  return (
    <section className="report" aria-labelledby="report-title">
      <div className="report-head panel">
        <div>
          <h1 id="report-title">Rapport d’audit : {report.name}</h1>
          <p className="meta">
            {report.overview.files} fichiers · {Math.round(report.duration_s)} s ·{' '}
            {report.llm_used ? <>agents : <code>{report.model}</code></> : 'analyse statique seule'}
          </p>
        </div>
        <div className="actions">
          <a className="button secondary" href={reportUrl(jobId, 'md')} download>Télécharger (.md)</a>
          <a className="button secondary" href={reportUrl(jobId, 'html')} download>HTML</a>
          <a className="button secondary" href={reportUrl(jobId, 'json')} download>JSON</a>
          <button type="button" className="button primary" onClick={onNew}>Nouvel audit</button>
        </div>
      </div>

      <div className="summary-grid">
        <div className="panel totals">
          <p className="big-number">{total}</p>
          <p>problèmes détectés</p>
          <ul className="sev-counts">
            {Object.entries(SEVERITIES).map(([key, s]) => (
              <li key={key}><span className={`sev ${key}`}>{s.plural}</span> {report.counts[key]}</li>
            ))}
          </ul>
          {report.llm_used && <p className="hint">{fromAgents} ajoutés par les agents · {report.dismissed.length} faux positifs écartés</p>}
        </div>
        {Object.entries(report.axes).map(([key, a]) => (
          <button key={key} type="button" className={`panel axis-card${axis === key ? ' selected' : ''}`}
                  style={{ '--pill': AXES[key].color }} aria-pressed={axis === key}
                  onClick={() => setAxis(axis === key ? 'all' : key)}>
            <ScoreRing score={a.score} />
            <span className="axis-name"><span aria-hidden="true">{AXES[key].icon}</span> {a.label}</span>
            <span className="axis-counts">
              {a.counts.critical} crit. · {a.counts.major} maj. · {a.counts.minor} min.
            </span>
          </button>
        ))}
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

      <div className="panel">
        <h2>Problèmes détectés</h2>
        <div className="filters" role="group" aria-label="Filtres">
          <label className="field inline">
            <span>Axe</span>
            <select value={axis} onChange={(e) => setAxis(e.target.value)}>
              <option value="all">Tous</option>
              {Object.entries(AXES).map(([k, a]) => <option key={k} value={k}>{a.label}</option>)}
            </select>
          </label>
          <fieldset className="sev-filter">
            <legend className="visually-hidden">Sévérité</legend>
            {Object.entries(SEVERITIES).map(([key, s]) => (
              <label key={key} className={`chip ${key}${severities.has(key) ? ' on' : ''}`}>
                <input type="checkbox" checked={severities.has(key)} onChange={() => toggle(key)} /> {s.plural}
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
          <label className="field inline grow">
            <span>Rechercher</span>
            <input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="fichier, mot-clé…" />
          </label>
        </div>

        <p className="hint" role="status">{findings.length} résultat(s) sur {total}</p>
        <ul className="findings">
          {findings.map((f) => <FindingCard key={f.id} f={f} />)}
        </ul>
        {findings.length === 0 && <p className="muted">Aucun problème ne correspond à ces filtres.</p>}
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

const FindingCard = ({ f }) => {
  const axis = AXES[f.axis]
  const location = f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : 'Dépôt'
  return (
    <li className={`finding-card ${f.severity}`}>
      <details>
        <summary>
          <span className={`sev ${f.severity}`}>{SEVERITIES[f.severity].label}</span>
          <span className="axis-tag" style={{ '--pill': axis.color }}>{axis.label}</span>
          <span className="finding-title">{f.title}</span>
          <code className="location">{location}</code>
        </summary>
        <div className="finding-body">
          {f.evidence && <pre className="evidence"><code>{f.evidence}</code></pre>}
          {f.description && <p><strong>Problème.</strong> {f.description}</p>}
          {f.fix && <p className="fix"><strong>Piste de correction.</strong> {f.fix}</p>}
          <p className="hint">
            {f.source === 'agent' ? 'Signalé par un agent IA' : `Règle ${f.rule}, confirmée par l’audit`} · {f.id}
          </p>
        </div>
      </details>
    </li>
  )
}

const ScoreRing = ({ score }) => {
  const r = 26
  const c = 2 * Math.PI * r
  const tone = score >= 75 ? 'good' : score >= 40 ? 'mid' : 'bad'
  return (
    <svg className={`ring ${tone}`} viewBox="0 0 64 64" width="72" height="72" role="img" aria-label={`Score ${score} sur 100`}>
      <circle cx="32" cy="32" r={r} className="track" />
      <circle cx="32" cy="32" r={r} className="value" strokeDasharray={`${(score / 100) * c} ${c}`} transform="rotate(-90 32 32)" />
      <text x="32" y="37" textAnchor="middle">{score}</text>
    </svg>
  )
}

export default Report

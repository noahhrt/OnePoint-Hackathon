import { useEffect, useId, useRef, useState } from 'react'
import { getModels } from '../api/audits'
import { AXES } from '../labels'

const MAX_MB = 100

const UploadPanel = ({ onStart }) => {
  const [mode, setMode] = useState('zip')
  const [file, setFile] = useState(null)
  const [gitUrl, setGitUrl] = useState('')
  const [dragging, setDragging] = useState(false)
  const [models, setModels] = useState({ models: [], default: '', available: true })
  const [model, setModel] = useState('')
  const [llm, setLlm] = useState(true)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState(null)
  const inputRef = useRef(null)
  const ids = { file: useId(), git: useId(), model: useId(), llm: useId(), help: useId() }

  useEffect(() => {
    getModels()
      .then((data) => {
        setModels(data)
        setModel(data.models.includes(data.default) ? data.default : data.models[0] || data.default)
        if (!data.available) setLlm(false)
      })
      .catch(() => setModels({ models: [], default: '', available: false }))
  }, [])

  const pick = (candidate) => {
    setProblem(null)
    if (!candidate) return
    if (!candidate.name.toLowerCase().endsWith('.zip')) {
      setProblem('Choisissez une archive .zip du dépôt.')
      return
    }
    if (candidate.size > MAX_MB * 1024 * 1024) {
      setProblem(`Archive trop lourde (max ${MAX_MB} Mo). Retirez node_modules, dist, etc.`)
      return
    }
    setFile(candidate)
  }

  const onDrop = (e) => {
    e.preventDefault()
    setDragging(false)
    pick(e.dataTransfer.files?.[0])
  }

  const ready = mode === 'zip' ? Boolean(file) : /^https:\/\/\S+$/.test(gitUrl.trim())

  const submit = async (e) => {
    e.preventDefault()
    if (!ready || busy) return
    setBusy(true)
    await onStart(mode === 'zip' ? { file, model, llm } : { gitUrl: gitUrl.trim(), model, llm })
    setBusy(false)
  }

  return (
    <section className="panel upload" aria-labelledby="upload-title">
      <h1 id="upload-title">Auditer un dépôt de code</h1>
      <p className="lead">
        Des agents IA explorent le dépôt seuls, repèrent les mauvaises pratiques et rédigent un rapport classé
        par axe et par sévérité, avec une piste de correction pour chaque problème.
      </p>

      <ul className="axis-pills" aria-label="Axes audités">
        {Object.entries(AXES).map(([key, axis]) => (
          <li key={key} style={{ '--pill': axis.color }}><span aria-hidden="true">{axis.icon}</span> {axis.label}</li>
        ))}
      </ul>

      <form onSubmit={submit}>
        <div className="tabs" role="tablist" aria-label="Source du dépôt">
          {[['zip', 'Archive .zip'], ['git', 'URL Git']].map(([key, label]) => (
            <button key={key} type="button" role="tab" aria-selected={mode === key}
                    className={mode === key ? 'tab active' : 'tab'} onClick={() => setMode(key)}>
              {label}
            </button>
          ))}
        </div>

        {mode === 'zip' ? (
          <div
            className={`dropzone${dragging ? ' dragging' : ''}${file ? ' has-file' : ''}`}
            onDragOver={(e) => { e.preventDefault(); setDragging(true) }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
          >
            <input ref={inputRef} id={ids.file} type="file" accept=".zip,application/zip" className="visually-hidden"
                   aria-describedby={ids.help} onChange={(e) => pick(e.target.files?.[0])} />
            <span className="drop-icon" aria-hidden="true">⇪</span>
            {file ? (
              <p><strong>{file.name}</strong> · {(file.size / 1024 / 1024).toFixed(1)} Mo</p>
            ) : (
              <p>Glissez-déposez l’archive du dépôt ici</p>
            )}
            <label htmlFor={ids.file} className="button secondary">
              {file ? 'Choisir une autre archive' : 'Parcourir…'}
            </label>
            <p id={ids.help} className="hint">Zip du dossier du projet, {MAX_MB} Mo maximum.</p>
          </div>
        ) : (
          <div className="field">
            <label htmlFor={ids.git}>URL du dépôt (public, HTTPS)</label>
            <input id={ids.git} type="url" inputMode="url" placeholder="https://github.com/organisation/projet"
                   value={gitUrl} onChange={(e) => setGitUrl(e.target.value)} autoComplete="off" />
          </div>
        )}

        <fieldset className="options">
          <legend>Options</legend>
          <div className="option-row">
            <input id={ids.llm} type="checkbox" checked={llm} onChange={(e) => setLlm(e.target.checked)}
                   disabled={!models.available} />
            <label htmlFor={ids.llm}>
              Agents IA <span className="hint">(sinon : analyse statique seule, quelques secondes)</span>
            </label>
          </div>
          <div className="field inline">
            <label htmlFor={ids.model}>Modèle</label>
            <select id={ids.model} value={model} onChange={(e) => setModel(e.target.value)}
                    disabled={!llm || models.models.length === 0}>
              {models.models.length === 0 && <option value="">{models.default || 'aucun'}</option>}
              {models.models.map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
          </div>
          {!models.available && (
            <p className="hint warn" role="status">
              Ollama est injoignable : l’audit se fera par analyse statique. Lancez <code>ollama serve</code> pour
              activer les agents.
            </p>
          )}
        </fieldset>

        {problem && <p className="field-error" role="alert">{problem}</p>}

        <button type="submit" className="button primary big" disabled={!ready || busy}>
          {busy ? 'Envoi…' : 'Lancer l’audit'}
        </button>
      </form>
    </section>
  )
}

export default UploadPanel

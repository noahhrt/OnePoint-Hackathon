import { useEffect, useId, useRef, useState } from 'react'
import { getModels, getProviders } from '../api/audits'
import { AXES } from '../labels'

const MAX_MB = 100

const UploadPanel = ({ onStart }) => {
  const [mode, setMode] = useState('zip')
  const [file, setFile] = useState(null)
  const [gitUrl, setGitUrl] = useState('')
  const [dragging, setDragging] = useState(false)
  // Ticked: a hosted provider with the user's key. Unticked: a local model through Ollama.
  const [online, setOnline] = useState(true)
  const [local, setLocal] = useState(null)               // the Ollama provider entry
  const [localModels, setLocalModels] = useState([])
  const [localModel, setLocalModel] = useState('')
  const [localState, setLocalState] = useState({ status: 'idle', message: '' })
  const [providers, setProviders] = useState([])
  const [provider, setProvider] = useState('')
  // The key stays in this component's state only: never in localStorage, gone on reload.
  const [apiKey, setApiKey] = useState('')
  const [models, setModels] = useState([])          // models the key can use, once checked
  const [model, setModel] = useState('')
  const [keyState, setKeyState] = useState({ status: 'idle', message: '' })  // idle | checking | ok | error
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState(null)
  const inputRef = useRef(null)
  const ids = {
    file: useId(), git: useId(), model: useId(), llm: useId(), help: useId(), key: useId(), keyHelp: useId(),
  }

  const current = providers.find((p) => p.id === provider)
  const isCopilot = provider === 'copilot'  // a GitHub token rather than an API key

  useEffect(() => {
    getProviders()
      .then((data) => {
        const hosted = data.providers.filter((p) => p.needs_key)
        const ollama = data.providers.find((p) => !p.needs_key)
        setProviders(hosted)
        setLocal(ollama || null)
        if (ollama) setLocalModel(ollama.default_model)
        const first = hosted.find((p) => p.id === data.default) || hosted[0]
        if (first) { setProvider(first.id); setModel(first.default_model) }
      })
      .catch(() => setProblem('Serveur injoignable : impossible de charger les fournisseurs.'))
  }, [])

  // Unticked: list the models installed in Ollama (and find out whether it runs at all).
  useEffect(() => {
    if (online || !local) return
    setLocalState({ status: 'checking', message: 'Recherche des modèles locaux…' })
    getModels(local.id)
      .then((data) => {
        setLocalModels(data.models)
        setLocalModel((m) => (data.models.includes(m) ? m : data.models.includes(data.default) ? data.default
          : data.models[0] || m))
        setLocalState(data.models.length
          ? { status: 'ok', message: `${data.models.length} modèle(s) local(aux) installé(s).` }
          : { status: 'error', message: `Aucun modèle installé : lancez « ollama pull ${data.default} ».` })
      })
      .catch((e) => {
        setLocalModels([])
        setLocalState({ status: 'error', message: `${e.message} Sans modèle, l’audit se fera avec les règles seules.` })
      })
  }, [online, local])

  const chooseProvider = (id) => {
    if (id === provider) return
    const next = providers.find((p) => p.id === id)
    setProvider(id)
    setApiKey('')                       // a key belongs to one provider
    setModels([])
    setModel(next?.default_model || '')
    setKeyState({ status: 'idle', message: '' })
  }

  const checkKey = async () => {
    if (!apiKey.trim() || keyState.status === 'checking') return
    setKeyState({ status: 'checking', message: 'Vérification de la clé…' })
    try {
      const data = await getModels(provider, apiKey.trim())
      setModels(data.models)
      setModel((m) => (data.models.includes(m) ? m : data.models.includes(data.default) ? data.default : data.models[0] || m))
      setKeyState({ status: 'ok', message: `Clé valide : ${data.models.length} modèle(s) disponible(s).` })
    } catch (e) {
      setModels([])
      setKeyState({ status: 'error', message: e.message })
    }
  }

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

  const sourceReady = mode === 'zip' ? Boolean(file) : /^https:\/\/\S+$/.test(gitUrl.trim())
  const llmReady = online ? (provider && apiKey.trim() && model && keyState.status !== 'error') : Boolean(local)
  const ready = sourceReady && llmReady

  const submit = async (e) => {
    e.preventDefault()
    if (!ready || busy) return
    setBusy(true)
    const options = online
      ? { llm: true, provider, model, apiKey: apiKey.trim() }
      : { llm: true, provider: local.id, model: localModel }
    await onStart(mode === 'zip' ? { file, ...options } : { gitUrl: gitUrl.trim(), ...options })
    setBusy(false)
  }

  const modelChoices = models.length ? models : [model].filter(Boolean)
  const localChoices = localModels.length ? localModels : [localModel].filter(Boolean)

  return (
    <div className="upload">
      <section className="upload-intro" aria-labelledby="upload-title">
        <div>
          <h1 id="upload-title">Auditer un dépôt de code</h1>
          <p className="lead">
            Des agents IA explorent le dépôt, repèrent les mauvaises pratiques et rédigent un rapport classé par axe et
            par sévérité, avec un correctif pour chaque problème.
          </p>
        </div>

        <div>
          <h2 className="eyebrow">Quatre axes audités</h2>
          <ul className="axis-list">
            {Object.entries(AXES).map(([key, axis]) => (
              <li key={key} style={{ '--pill': axis.color }}>
                <span className="axis-badge" aria-hidden="true"><span className="axis-dot" /></span>
                <div>
                  <p className="axis-head"><span className="axis-name">{axis.label}</span>
                    <span className="axis-ref">{axis.reference}</span></p>
                  <p className="axis-desc">{axis.description}</p>
                </div>
              </li>
            ))}
          </ul>
        </div>

        <div>
          <h2 className="eyebrow">Comment ça marche</h2>
          <ol className="how">
            <li><span className="how-num" aria-hidden="true">1</span>
              <div><p className="how-title">Exploration</p>
                <p className="hint">Arborescence, langages, manifestes et configuration.</p></div></li>
            <li><span className="how-num" aria-hidden="true">2</span>
              <div><p className="how-title">Règles puis agents</p>
                <p className="hint">Les règles lèvent des alertes, les agents les vérifient et cherchent le reste.</p></div></li>
            <li><span className="how-num" aria-hidden="true">3</span>
              <div><p className="how-title">Rapport</p>
                <p className="hint">Classé par axe et sévérité, avec fichier, ligne et correctif.</p></div></li>
          </ol>
        </div>
      </section>

      <form className="upload-form" onSubmit={submit} aria-labelledby="upload-title">
        <fieldset className="form-step">
          <legend><span className="step-num">1.</span> Le dépôt</legend>
          <div className="segmented" role="tablist" aria-label="Source du dépôt">
            {[['zip', 'Archive .zip'], ['git', 'URL Git']].map(([key, label]) => (
              <button key={key} type="button" role="tab" aria-selected={mode === key}
                      className={mode === key ? 'segment active' : 'segment'} onClick={() => setMode(key)}>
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
              <svg className="drop-icon" aria-hidden="true" width="40" height="40" viewBox="0 0 24 24" fill="none"
                   stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 15V4" /><path d="m7 9 5-5 5 5" /><path d="M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4" />
              </svg>
              {file ? (
                <p><strong>{file.name}</strong> · {(file.size / 1024 / 1024).toFixed(1)} Mo</p>
              ) : (
                <p className="drop-title">Glissez-déposez l’archive du dépôt ici</p>
              )}
              <label htmlFor={ids.file} className="button secondary">
                {file ? 'Choisir une autre archive' : 'Parcourir…'}
              </label>
              <p id={ids.help} className="hint">Zip du dossier du projet, {MAX_MB} Mo maximum. Retirez node_modules et dist.</p>
            </div>
          ) : (
            <div className="field">
              <label htmlFor={ids.git}>URL du dépôt (public, HTTPS)</label>
              <input id={ids.git} type="url" inputMode="url" placeholder="https://github.com/organisation/projet"
                     value={gitUrl} onChange={(e) => setGitUrl(e.target.value)} autoComplete="off" />
            </div>
          )}
        </fieldset>

        <fieldset className="form-step">
          <legend><span className="step-num">2.</span> Le modèle d’IA</legend>
          <div className="switch-row">
            <button id={ids.llm} type="button" role="switch" aria-checked={online} className="switch"
                    aria-labelledby={`${ids.llm}-label`} aria-describedby={`${ids.llm}-hint`}
                    onClick={() => setOnline((v) => !v)}>
              <span className="knob" />
            </button>
            <div>
              <p id={`${ids.llm}-label`} className="switch-label">Modèle en ligne</p>
              <p id={`${ids.llm}-hint`} className="hint">
                Claude, ChatGPT, Gemini ou GitHub Copilot avec votre clé. Désactivé : modèle local via Ollama, le code
                ne quitte pas la machine.
              </p>
            </div>
          </div>

          {!online && local && (
            <div className="field">
              <label htmlFor={ids.model}>Modèle local (Ollama)</label>
              <select id={ids.model} value={localModel} onChange={(e) => setLocalModel(e.target.value)}
                      disabled={localModels.length === 0}>
                {localChoices.map((m) => <option key={m} value={m}>{m}</option>)}
              </select>
              {localState.message && (
                <p className={`key-status ${localState.status}`}
                   role={localState.status === 'error' ? 'alert' : 'status'}>{localState.message}</p>
              )}
              <p className="hint">
                Gratuit et confidentiel, mais plus lent et moins précis qu’un modèle en ligne.{' '}
                <a href="https://ollama.com" target="_blank" rel="noreferrer">Installer Ollama
                  <span className="visually-hidden"> (nouvel onglet)</span></a>
              </p>
            </div>
          )}

          {online && (
            <>
              <fieldset className="provider-choice">
                <legend>Fournisseur</legend>
                <div className="provider-grid">
                  {providers.map((p) => (
                    <label key={p.id} className={p.id === provider ? 'provider active' : 'provider'}>
                      <input type="radio" name="provider" value={p.id} checked={p.id === provider}
                             onChange={() => chooseProvider(p.id)} />
                      {p.label}
                    </label>
                  ))}
                </div>
              </fieldset>

              <div className="field">
                <label htmlFor={ids.key}>
                  {isCopilot ? 'Jeton GitHub (fine-grained, github_pat_…)' : `Clé API ${current?.label || ''}`}
                </label>
                <div className="key-row">
                  <input id={ids.key} type="password" value={apiKey}
                         placeholder={isCopilot ? 'Collez votre jeton GitHub' : 'Collez votre clé'}
                         autoComplete="off" spellCheck={false} aria-describedby={ids.keyHelp}
                         aria-invalid={keyState.status === 'error'}
                         onChange={(e) => { setApiKey(e.target.value); setKeyState({ status: 'idle', message: '' }) }}
                         onBlur={checkKey} />
                  <button type="button" className="button secondary" onClick={checkKey}
                          disabled={!apiKey.trim() || keyState.status === 'checking'}>
                    Vérifier
                  </button>
                </div>
                {keyState.message && (
                  <p className={`key-status ${keyState.status}`} role={keyState.status === 'error' ? 'alert' : 'status'}>
                    {keyState.message}
                  </p>
                )}
                <p id={ids.keyHelp} className="hint">
                  Utilisée pour cet audit uniquement : ni enregistrée, ni journalisée, oubliée au rechargement de la
                  page. Le code du dépôt est envoyé à {current?.label || 'ce fournisseur'}
                  {isCopilot
                    ? ', et l’usage compte dans votre forfait Copilot (abonnement actif nécessaire).'
                    : ', et l’usage est facturé sur votre compte.'}
                </p>
              </div>

              <div className="field">
                <label htmlFor={ids.model}>Modèle</label>
                <select id={ids.model} value={model} onChange={(e) => setModel(e.target.value)}>
                  {modelChoices.map((m) => <option key={m} value={m}>{m}</option>)}
                </select>
              </div>
            </>
          )}
        </fieldset>

        <div className="form-submit">
          {problem && <p className="field-error" role="alert">{problem}</p>}
          <button type="submit" className="button primary big" disabled={!ready || busy}>
            {busy ? 'Envoi…' : 'Lancer l’audit'}
            {!busy && (
              <svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                   strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M5 12h14" /><path d="m13 6 6 6-6 6" /></svg>
            )}
          </button>
        </div>
      </form>
    </div>
  )
}

export default UploadPanel

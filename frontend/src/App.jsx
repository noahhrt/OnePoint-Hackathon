import { useEffect, useRef, useState } from 'react'
import { followAudit, startGitAudit, startZipAudit } from './api/audits'
import UploadPanel from './components/UploadPanel'
import LiveRun from './components/LiveRun'
import Report from './components/Report'

const STEPS = [['upload', 'Dépôt'], ['running', 'Analyse'], ['report', 'Rapport']]

// Three screens: choose a repository -> watch the agents work -> read the report.
const App = () => {
  const [screen, setScreen] = useState('upload')
  const [job, setJob] = useState(null)        // { id, name }
  const [events, setEvents] = useState([])
  const [report, setReport] = useState(null)
  const [error, setError] = useState(null)
  const stopRef = useRef(null)
  const mainRef = useRef(null)

  useEffect(() => () => stopRef.current?.(), [])
  useEffect(() => { mainRef.current?.focus() }, [screen])  // move focus to the new screen

  const start = async ({ file, gitUrl, ...options }) => {  // options: llm, provider, model, apiKey
    setError(null)
    try {
      const created = file
        ? await startZipAudit(file, options)
        : await startGitAudit(gitUrl, options)
      setJob(created)
      setEvents([])
      setReport(null)
      setScreen('running')
      stopRef.current = followAudit(created.id, (event) => {
        setEvents((list) => [...list, event])
        if (event.type === 'report') {
          setReport(event.report)
          setScreen('report')
        } else if (event.type === 'error') {
          setError(event.message)
        }
      }, (e) => setError(e.message))
    } catch (e) {
      setError(e.message)
    }
  }

  const reset = () => {
    stopRef.current?.()
    setScreen('upload')
    setJob(null)
    setEvents([])
    setReport(null)
    setError(null)
  }

  return (
    <>
      <a className="skip-link" href="#main">Aller au contenu</a>
      <header className="topbar">
        <div className="topbar-inner">
          <button type="button" className="brand" onClick={reset} aria-label="Auditor, nouvel audit">
            <svg aria-hidden="true" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6z" /><path d="m9 12 2 2 4-4" />
            </svg>
            Auditor
          </button>
          <ol className="steps" aria-label="Étapes">
            {STEPS.map(([key, label]) => (
              <li key={key} aria-current={screen === key ? 'step' : undefined}>{label}</li>
            ))}
          </ol>
        </div>
      </header>

      <main id="main" ref={mainRef} tabIndex={-1} className={`screen-${screen}`}>
        {error && (
          <div className="alert" role="alert">
            <strong>Erreur :</strong> {error}
            {screen !== 'upload' && <button type="button" className="link-button" onClick={reset}>Recommencer</button>}
          </div>
        )}
        {screen === 'upload' && <UploadPanel onStart={start} />}
        {screen === 'running' && <LiveRun name={job?.name} events={events} />}
        {screen === 'report' && report && (
          <Report report={report} jobId={job.id} events={events} onNew={reset} />
        )}
      </main>

      <footer className="footer">
        Le code analysé n’est jamais exécuté et est supprimé du serveur à la fin de l’audit. Avec un modèle en
        ligne, il est envoyé au fournisseur choisi ; avec le modèle local, il ne quitte pas la machine.
      </footer>
    </>
  )
}

export default App

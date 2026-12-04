# 04: React and Vite frontend

## Context
The demo has to show a repository being submitted, the agents working live, then the report sorted by axis
and severity.

## Decision
- **React 19** with **Vite 8**; no UI or state-management library, hand-written CSS (`index.css`).
- Three components: `UploadPanel` (zip or Git URL; a "Modèle en ligne" checkbox: ticked → provider choice, API
  key field and model choice; unticked → local model choice and Ollama status), `LiveRun` (SSE stream of agent steps),
  `Report` (report, search and filters, Markdown / HTML / JSON downloads). API calls are grouped in
  `src/api/audits.js`, French labels in `src/labels.js`.
- In development, Vite proxies `/api` to port 8000 (no CORS); in production, `npm run build` and FastAPI
  serves `dist/`.

## Rationale
- **React**: known by the team, well suited to a UI that updates on every event.
- **Vite**: instant startup and hot reload, plus a static build that FastAPI can serve.
- **No UI library**: a light bundle that loads fast, consistent with the Green IT axis. An accessibility audit
  tool must itself be accessible: with hand-written semantic HTML we keep control over labels, contrast and
  keyboard navigation.
- **Vite proxy**: same origin in dev and prod, no CORS configuration.

## Alternatives considered
| Option | Why not |
|---|---|
| Next.js | SSR and routing are unnecessary for a single page served locally |
| Streamlit | Very fast to write, but limited live-stream rendering and layout |
| MUI, Chakra, Tailwind + components | Extra weight and dependencies for four screens |
| Vanilla HTML/JS | Doable, but managing SSE stream and report state quickly gets painful |

- **API key field**: a password input (`type="password"`, `autocomplete="off"`), kept in React state
  only and never saved to `localStorage`, so it doesn't survive a page reload or stay in the browser.

## Consequences
- The user has to paste their key for each session; that is the price of never storing it.
- Node 20.19+ or 22.12+ (required by Vite 8) is needed to build the UI, not to use it once built. CI builds
  with Node 22.

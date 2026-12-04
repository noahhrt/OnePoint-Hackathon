# 07: Report formats (JSON, Markdown, standalone HTML)

## Context
The report is read in the web interface during the demo, but it also has to leave the tool: attached to a
ticket, sent to a client, committed next to the code, or compared between two audits.

## Decision
- One **JSON document** built by `auditor/report.py` (`build_report`) is the single source of truth: findings
  sorted by axis and severity, counts, an indicative score per axis, the model's summary, agent notes,
  dismissed candidates, warnings (degraded mode, interrupted agent), the provider and model used, and the
  list of excluded files.
- Two renderings of that JSON:
  - **Markdown** (`to_markdown`): readable in a terminal, in a Git repository or in a pull request.
  - **Standalone HTML** (`to_html`): one file with its CSS inlined, no script and no external resource, that
    opens in any browser and prints cleanly.
- Available everywhere: CLI (`-o rapport.md --json rapport.json --html rapport.html`), API
  (`GET /api/audits/{id}/report.md`, `report.html`, `report.json`) and download buttons in the interface.
- **Indicative score** per axis: 100 minus 15 per critical, 5 per major and 1 per minor finding (floor 0).
- The summary is written by the model; without one (scanners only, provider failure), a deterministic summary
  is generated instead.

## Rationale
- **One model, several views**: the interface, the Markdown and the HTML can't drift apart.
- **Standalone HTML** is what a non-technical reader opens; no external resource means it works offline and
  leaks nothing when opened.
- **Security**: every text that comes from the audited repository (file names, code excerpts, the model's
  wording) is HTML-escaped, so a malicious repository can't inject script into the report.
- **Score kept simple**: easy to explain to a jury and to compare between runs; it is labelled "indicatif"
  because it counts issues, it doesn't measure them.

## Alternatives considered
| Option | Why not |
|---|---|
| PDF | Needs a rendering engine (a large dependency); the HTML page prints to PDF from any browser |
| HTML template engine (Jinja2) | One more dependency for a single page; plain f-strings with escaping are enough |
| Markdown only | Fine for developers, less so for the people who receive an audit |

## Consequences
- A change to the report structure has to be reflected in both renderers and in the interface
  (`frontend/src/components/Report.jsx`).
- `reports/` holds example reports produced on real repositories, kept for the demo.

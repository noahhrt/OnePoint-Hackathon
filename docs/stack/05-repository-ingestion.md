# 05: Ingesting the audited repository

## Context
The tool receives unknown, possibly malicious code. Fetching it must not put the auditing machine at risk.

## Decision
- Two inputs: a **`.zip` archive** or an **`https://` Git URL**.
- Zip: absolute paths and `..` segments rejected ("zip slip"), symlinks ignored, caps of 20,000 files and
  300 MB uncompressed.
- Git: shallow clone, hooks disabled (`core.hooksPath=/dev/null`), `file` protocol forbidden, URL validated by
  a regular expression.
- The repository is **never executed or installed** (no `npm install`, no build). Static analysis only.
- Ignored folders: `node_modules`, `vendor`, `dist`, `build`, `.git`…; files over 1 MB are not read.
- The working folder is deleted at the end of the audit.

## Rationale
- A security tool compromised by the repository it audits would lose all credibility.
- Static analysis is enough for the three required axes and stays fast.
- Skipping installed dependencies and build output keeps the agent focused on the team's own code and avoids
  saturating its context.

## Consequences
- No dynamic analysis (no Lighthouse or axe-core on the rendered page, no real page-weight measurement). This
  is a deliberate trade-off for safety and simplicity; dynamic analysis would require running the project in
  an isolated sandbox.

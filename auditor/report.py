"""The audit report: a JSON document (for the web UI) and its Markdown rendering."""
from __future__ import annotations

from collections import Counter
from datetime import datetime

from auditor.findings import AXES, SEVERITIES, SEVERITY_LABELS, Finding
from auditor.repo import human_size

PENALTY = {"critical": 15, "major": 5, "minor": 1}


def score(findings: list[Finding]) -> int:
    """Indicative score out of 100: each finding costs points by severity."""
    return max(0, 100 - sum(PENALTY[f.severity] for f in findings))


_COUNT_WORDS = {1: "le seul axe audité", 2: "les deux axes", 3: "les trois axes", 4: "les quatre axes",
                5: "les cinq axes"}


def fallback_summary(findings: list[Finding], axes: list[str] | None = None) -> str:
    if not findings:
        n = len(axes) if axes is not None else len(AXES)
        where = _COUNT_WORDS.get(n, f"les {n} axes")
        return f"Aucune mauvaise pratique n'a été détectée sur {where}."
    sev = Counter(f.severity for f in findings)
    worst = [f for f in findings if f.severity == "critical"][:3] or findings[:3]
    return (f"L'audit relève {len(findings)} problème(s) : {sev['critical']} critique(s), {sev['major']} majeur(s) "
            f"et {sev['minor']} mineur(s). À traiter en priorité : "
            + "; ".join(f"{f.title} ({f.location})" for f in worst) + ".")


def build_report(name: str, overview: dict, findings: list[Finding], summary: str, notes: dict[str, str],
                 warnings: list[str], model: str | None, dismissed, duration: float, llm_used: bool) -> dict:
    axes = {}
    for axis, label in AXES.items():
        mine = [f for f in findings if f.axis == axis]
        axes[axis] = {
            "label": label,
            "score": score(mine),
            "counts": {s: sum(1 for f in mine if f.severity == s) for s in SEVERITIES},
            "agent_notes": notes.get(axis, ""),
        }
    return {
        "name": name,
        "date": datetime.now().isoformat(timespec="seconds"),
        "duration_s": round(duration, 1),
        "model": model if llm_used else None,
        "llm_used": llm_used,
        "overview": overview,
        "summary": summary,
        "counts": {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES},
        "axes": axes,
        "findings": [f.to_dict() for f in findings],
        "dismissed": [{"id": c.id, "title": c.finding.title, "location": c.finding.location, "reason": c.dismissed}
                      for c in dismissed],
        "warnings": warnings,
    }


def _cell(text: str | None) -> str:
    return (text or "").replace("|", "\\|").replace("\n", " ")


def _excluded_line(overview: dict) -> list[str]:
    ex = overview.get("excluded") or {}
    if not ex.get("files"):
        return []
    groups = ", ".join(f"`{g}` ({n})" for g, n in ex.get("groups", {}).items())
    return ["", f"*{ex['files']} fichier(s) exclu(s) de l'audit (tests, fixtures, exemples) : {groups}. "
                "Pour les auditer aussi : `--all-files`, ou `\"default_exclude\": false` dans auditor.json.*"]


def to_markdown(report: dict) -> str:
    c = report["counts"]
    out = [
        f"# Rapport d'audit : {report['name']}",
        "",
        f"*Généré le {report['date'].replace('T', ' à ')} en {report['duration_s']:.0f} s"
        + (f", agents : `{report['model']}`" if report["model"] else ", scanners seuls (sans LLM)") + ".*",
        "",
        f"**{sum(c.values())} problèmes** : {c['critical']} critiques, {c['major']} majeurs, {c['minor']} mineurs "
        f"— {report['overview']['files']} fichiers analysés ({human_size(report['overview']['bytes'])}).",
        *_excluded_line(report["overview"]),
        "",
        "## Synthèse",
        "",
        report["summary"],
        "",
        "| Axe | Score indicatif | Critiques | Majeures | Mineures |",
        "|---|---|---|---|---|",
    ]
    for axis in report["axes"].values():
        k = axis["counts"]
        out.append(f"| {axis['label']} | {axis['score']}/100 | {k['critical']} | {k['major']} | {k['minor']} |")
    if report["warnings"]:
        out += ["", "> **Limites de cet audit**"] + [f"> - {w}" for w in report["warnings"]]

    for key, axis in report["axes"].items():
        mine = [f for f in report["findings"] if f["axis"] == key]
        out += ["", f"## {axis['label']}", ""]
        if axis["agent_notes"]:
            out += [f"*Note de l'agent : {axis['agent_notes']}*", ""]
        if not mine:
            out.append("Aucun problème détecté.")
            continue
        for sev in SEVERITIES:
            group = [f for f in mine if f["severity"] == sev]
            if not group:
                continue
            out += [f"### {SEVERITY_LABELS[sev]}s ({len(group)})", ""]
            for f in group:
                loc = f"{f['file']}:{f['line']}" if f["file"] and f["line"] else (f["file"] or "dépôt")
                origin = "agent" if f["source"] == "agent" else f"règle {f['rule']}"
                out.append(f"#### {f['id']} · {f['title']}")
                out.append("")
                out.append(f"- **Emplacement** : `{loc}` ({origin})")
                if f.get("evidence"):
                    out.append(f"- **Extrait** : `{f['evidence'].replace('`', '´')}`")
                if f["description"]:
                    out.append(f"- **Problème** : {f['description']}")
                if f["fix"]:
                    out.append(f"- **Piste de correction** : {f['fix']}")
                out.append("")
    if report["dismissed"]:
        out += ["## Alertes écartées par les agents", "", "| Alerte | Emplacement | Raison |", "|---|---|---|"]
        out += [f"| {_cell(d['title'])} | `{d['location']}` | {_cell(d['reason'])} |" for d in report["dismissed"]]
    return "\n".join(out).rstrip() + "\n"


# --- HTML export: one self-contained page (inline CSS, no script, no external resource) ---

_AXIS_COLORS = {"accessibility": "#6f42c1", "security": "#b3261e", "green": "#1e7a46", "privacy": "#c11574"}

_CSS = """
:root{--ink:#16181d;--muted:#555b66;--line:#dfe2e7;--bg:#f4f5f7;--critical:#b3261e;--critical-bg:#fdecea;
--major:#8a4b00;--major-bg:#fff3e0;--minor:#2f5d8a;--minor-bg:#e8f1fb}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);line-height:1.5;
font-family:Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1000px;margin:0 auto;padding:32px 20px 48px}
code{font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-size:.86em;background:#eef0f3;
padding:1px 5px;border-radius:4px;overflow-wrap:anywhere}
h1{font-size:1.7rem;line-height:1.2;margin:0 0 6px}
h2{font-size:1.25rem;margin:0 0 12px}
h3{font-size:1rem;margin:18px 0 8px}
.meta,.muted{color:var(--muted)}
.panel{background:#fff;border:1px solid var(--line);border-radius:14px;padding:22px;margin-top:18px}
.totals{display:flex;gap:14px;flex-wrap:wrap;margin-top:14px}
.total{font-size:1.1rem}
.sev{display:inline-block;font-size:.8rem;font-weight:600;padding:2px 9px;border-radius:999px}
.sev.critical{color:var(--critical);background:var(--critical-bg)}
.sev.major{color:var(--major);background:var(--major-bg)}
.sev.minor{color:var(--minor);background:var(--minor-bg)}
table{width:100%;border-collapse:collapse;margin-top:14px;font-size:.95rem}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}
.score{font-weight:700}
.limits{background:var(--major-bg);color:var(--major);border-radius:10px;padding:12px 16px;margin-top:16px}
.limits ul{margin:6px 0 0;padding-left:20px}
.axis{border-top:5px solid var(--axis)}
.axis h2{color:var(--axis)}
.note{font-style:italic;color:var(--muted)}
.finding{border:1px solid var(--line);border-left:4px solid var(--sevc);border-radius:10px;padding:12px 16px;margin:10px 0}
.finding h4{margin:0 0 6px;font-size:1rem}
.finding dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;margin:0}
.finding dt{color:var(--muted);font-weight:600}
.finding dd{margin:0}
footer{text-align:center;color:var(--muted);font-size:.85rem;margin-top:28px}
@media print{body{background:#fff}.panel{border:0;padding:0}.finding{break-inside:avoid}}
"""


def to_html(report: dict) -> str:
    """The report as a standalone HTML page. Every text from the audited repo is escaped."""
    from html import escape

    def e(text) -> str:
        return escape(str(text if text is not None else ""), quote=True)

    c = report["counts"]
    total = sum(c.values())
    generated = (f"Généré le {e(report['date'].replace('T', ' à '))} en {report['duration_s']:.0f} s"
                 + (f", agents : <code>{e(report['model'])}</code>" if report["model"] else ", scanners seuls (sans LLM)"))
    ov = report["overview"]
    out = [
        "<!DOCTYPE html>",
        '<html lang="fr">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>Rapport d'audit : {e(report['name'])}</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body>",
        "<main>",
        "<header>",
        f"<h1>Rapport d'audit : {e(report['name'])}</h1>",
        f'<p class="meta">{generated}.</p>',
        '<div class="totals">',
        f'<span class="total"><strong>{total} problèmes</strong></span>',
        *(f'<span class="sev {s}">{c[s]} {SEVERITY_LABELS[s].lower()}{"s" if c[s] > 1 else ""}</span>'
          for s in SEVERITIES),
        "</div>",
        f'<p class="muted">{e(ov["files"])} fichiers analysés ({e(human_size(ov["bytes"]))}).</p>',
    ]
    ex = ov.get("excluded") or {}
    if ex.get("files"):
        groups = ", ".join(f"<code>{e(g)}</code> ({e(n)})" for g, n in ex.get("groups", {}).items())
        out.append(f'<p class="muted">{e(ex["files"])} fichier(s) exclu(s) de l\'audit (tests, fixtures, '
                   f"exemples) : {groups}.</p>")
    out += [
        "</header>",
        '<section class="panel">',
        "<h2>Synthèse</h2>",
        f"<p>{e(report['summary'])}</p>",
        "<table>",
        "<thead><tr><th scope=\"col\">Axe</th><th scope=\"col\">Score indicatif</th><th scope=\"col\">Critiques</th>"
        "<th scope=\"col\">Majeures</th><th scope=\"col\">Mineures</th></tr></thead>",
        "<tbody>",
    ]
    for axis in report["axes"].values():
        k = axis["counts"]
        out.append(f'<tr><th scope="row">{e(axis["label"])}</th><td class="score">{axis["score"]}/100</td>'
                   f"<td>{k['critical']}</td><td>{k['major']}</td><td>{k['minor']}</td></tr>")
    out += ["</tbody>", "</table>"]
    if report["warnings"]:
        out += ['<div class="limits">', "<strong>Limites de cet audit</strong>", "<ul>"]
        out += [f"<li>{e(w)}</li>" for w in report["warnings"]]
        out += ["</ul>", "</div>"]
    out.append("</section>")

    sev_colors = {"critical": "var(--critical)", "major": "var(--major)", "minor": "var(--minor)"}
    for key, axis in report["axes"].items():
        mine = [f for f in report["findings"] if f["axis"] == key]
        out += [f'<section class="panel axis" style="--axis:{_AXIS_COLORS.get(key, "#3b2fc9")}">',
                f"<h2>{e(axis['label'])}</h2>"]
        if axis["agent_notes"]:
            out.append(f'<p class="note">Note de l\'agent : {e(axis["agent_notes"])}</p>')
        if not mine:
            out += ["<p>Aucun problème détecté.</p>", "</section>"]
            continue
        for sev in SEVERITIES:
            group = [f for f in mine if f["severity"] == sev]
            if not group:
                continue
            out.append(f'<h3><span class="sev {sev}">{SEVERITY_LABELS[sev]}s</span> ({len(group)})</h3>')
            for f in group:
                loc = f"{f['file']}:{f['line']}" if f["file"] and f["line"] else (f["file"] or "dépôt")
                origin = "agent" if f["source"] == "agent" else f"règle {f['rule']}"
                out += [f'<article class="finding" style="--sevc:{sev_colors[sev]}">',
                        f"<h4>{e(f['id'])} · {e(f['title'])}</h4>",
                        "<dl>",
                        f"<dt>Emplacement</dt><dd><code>{e(loc)}</code> ({e(origin)})</dd>"]
                if f.get("evidence"):
                    out.append(f"<dt>Extrait</dt><dd><code>{e(f['evidence'])}</code></dd>")
                if f["description"]:
                    out.append(f"<dt>Problème</dt><dd>{e(f['description'])}</dd>")
                if f["fix"]:
                    out.append(f"<dt>Piste de correction</dt><dd>{e(f['fix'])}</dd>")
                out += ["</dl>", "</article>"]
        out.append("</section>")

    if report["dismissed"]:
        out += ['<section class="panel">', "<h2>Alertes écartées par les agents</h2>", "<table>",
                '<thead><tr><th scope="col">Alerte</th><th scope="col">Emplacement</th>'
                '<th scope="col">Raison</th></tr></thead>', "<tbody>"]
        out += [f"<tr><td>{e(d['title'])}</td><td><code>{e(d['location'])}</code></td><td>{e(d['reason'])}</td></tr>"
                for d in report["dismissed"]]
        out += ["</tbody>", "</table>", "</section>"]
    out += ["<footer>Rapport généré par l'agent d'audit OnePoint.</footer>", "</main>", "</body>", "</html>"]
    return "\n".join(out) + "\n"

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


def fallback_summary(findings: list[Finding]) -> str:
    if not findings:
        return "Aucune mauvaise pratique n'a été détectée sur les trois axes."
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

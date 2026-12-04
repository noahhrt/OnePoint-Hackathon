#!/usr/bin/env python3
"""Évalue l'audit complet (scanners + agents) de samples/demo-shop contre tests/expected_demo_shop.json.

    python3 scripts/eval_demo.py                                  # 1 exécution, fournisseur et modèle de auditor.json
    python3 scripts/eval_demo.py --runs 3                         # moyenne et écart sur 3 exécutions
    python3 scripts/eval_demo.py --provider ollama --model qwen2.5:7b --model qwen3.5:4b --runs 2
    python3 scripts/eval_demo.py --provider anthropic --model claude-sonnet-5-5   # clé : ANTHROPIC_API_KEY
    python3 scripts/eval_demo.py --max-steps 35 --num-ctx 32768 --label steps35
    python3 scripts/eval_demo.py --from eval_runs/*.json          # ré-analyse des exécutions sauvegardées

Chaque exécution est sauvegardée dans eval_runs/ (rapport, candidats, étapes, durées, évaluation).
Les résultats d'un LLM varient d'une exécution à l'autre : comparer des moyennes sur plusieurs runs.
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from auditor.agents import Auditor  # noqa: E402
from auditor.config import Config, load_config  # noqa: E402
from auditor.findings import AXES  # noqa: E402
from auditor.llm import ENV_VARS, AuthError, LLMClient, LLMError, key_from_env, make_client  # noqa: E402
from auditor.repo import Repo, RepoError  # noqa: E402
from auditor.report import to_markdown  # noqa: E402

DEMO = ROOT / "samples" / "demo-shop"
EXPECTED = ROOT / "tests" / "expected_demo_shop.json"
RUNS_DIR = ROOT / "eval_runs"
BUDGET_NOTE = "Budget d'étapes atteint"
STUCK_NOTE = "Agent arrêté"

COLOR = sys.stdout.isatty()
def _c(code: str, text: str) -> str:  # noqa: E302
    return f"\033[{code}m{text}\033[0m" if COLOR else text
red, green, yellow, bold, dim = (lambda t, c=c: _c(c, t) for c in ("31", "32", "33", "1", "2"))


# =============================================================================================
# Running an audit
# =============================================================================================

def run_audit(config: Config, verbose: bool = True, client: LLMClient | None = None) -> dict:
    """One full audit of the demo. Returns everything the evaluation needs (JSON-serialisable)."""
    auditor = Auditor(Repo.load(DEMO), config, client, name="demo-shop")
    started = time.time()
    durations: dict[str, float] = {}
    candidates: dict[str, dict] = {}
    agents: dict[str, dict] = {}
    current, since = None, started
    report = None
    for event in auditor.run():
        d = event.data
        if event.type == "phase" and d["phase"] != current:
            if current:
                durations[current] = round(durations.get(current, 0) + time.time() - since, 1)
            current, since = d["phase"], time.time()
            if verbose:
                print(dim(f"  ▶ {d['message']}"), file=sys.stderr, flush=True)
        elif event.type == "candidates":
            for c in d["candidates"]:
                candidates[c["id"]] = c
        elif event.type == "agent_done":
            agents[d["axis"]] = {k: d[k] for k in ("reported", "dismissed", "steps", "summary")}
        elif event.type == "step" and verbose:
            print(dim(f"    [{d['axis'][:4]} {d['number']:>2}/{config.max_steps}] {d['action']} "
                      f"{(d['input'] or '')[:90]}"), file=sys.stderr, flush=True)
        elif event.type == "warning" and verbose:
            print(yellow(f"  ! {d['message']}"), file=sys.stderr, flush=True)
        elif event.type == "report":
            report = d["report"]
    if current:
        durations[current] = round(durations.get(current, 0) + time.time() - since, 1)
    return {
        "date": datetime.now().isoformat(timespec="seconds"),
        "model": client.model if client else config.resolved_model, "provider": config.provider,
        "max_steps": config.max_steps, "num_ctx": config.num_ctx if config.provider == "ollama" else None,
        "duration_s": round(time.time() - started, 1), "durations": durations,
        "agents": agents, "candidates": candidates, "report": report, "markdown": to_markdown(report),
    }


# =============================================================================================
# Comparing with the expectations
# =============================================================================================

def _distance(exp: dict, f: dict, tol: int) -> int | None:
    best = None
    for loc in exp["locations"]:
        if f.get("file") != loc["file"]:
            continue
        if loc.get("lines") is None:
            return 0
        if f.get("line") is None:
            continue
        a, b = loc["lines"]
        line = f["line"]
        if a - tol <= line <= b + tol:
            d = 0 if a <= line <= b else min(abs(line - a), abs(line - b))
            best = d if best is None else min(best, d)
    return best


def _text(f: dict) -> str:
    return f"{f.get('title', '')} {f.get('description', '')}".lower()


def match(exp: dict, f: dict, tol: int) -> int | None:
    """Distance if the finding is this expected problem, else None.

    Location within the tolerance, then: a scanner finding (with a rule) must have the expected
    rule; any finding must contain one of the expectation's keywords, so that a neighbour on the
    same rule (lodash at line 5, jquery at line 7) is not taken for it.
    """
    if f.get("axis") != exp["axis"]:
        return None
    d = _distance(exp, f, tol)
    if d is None:
        return None
    if f.get("rule") and f["rule"] != exp.get("rule"):
        return None
    keywords = exp.get("keywords") or []
    if keywords and not any(k.lower() in _text(f) for k in keywords):
        return None
    return d


def _words(title: str) -> set[str]:
    return {w for w in re.findall(r"[\wàâäéèêëîïôöùûüç.-]+", title.lower()) if len(w) > 3}


def _similar(a: dict, b: dict) -> bool:
    """Same problem reported twice. Two scanner findings never are: the store already merges them."""
    if a.get("file") != b.get("file") or (a.get("source") == "scanner" and b.get("source") == "scanner"):
        return False
    wa, wb = _words(a["title"]), _words(b["title"])
    close = a.get("line") is not None and b.get("line") is not None and abs(a["line"] - b["line"]) <= 2
    same = bool(wa and wb) and len(wa & wb) / len(wa | wb) >= 0.5
    return same or (close and bool(wa & wb))


FR = {"le", "la", "les", "des", "du", "une", "un", "est", "et", "pour", "dans", "sur", "pas", "qui", "que",
      "avec", "ce", "cette", "sont", "ne", "au", "aux", "il", "elle", "par", "plus", "ou", "en", "être", "peut"}
EN = {"the", "is", "are", "and", "for", "with", "this", "that", "of", "to", "in", "on", "not", "be", "it",
      "should", "which", "from", "an", "by", "or", "can", "has", "have", "use", "using"}
UNIT = re.compile(r"\d+(?:[.,]\d+)?\s*(?:ko|kb|mo|mb|go|octets?|bytes?|o\b|req|requêtes?|requests?|/\s*min|"
                  r"par (?:minute|seconde|heure)|fois|ms\b|s\b|secondes?|minutes?|%|px|×|x\b|appels?|paquets?|colonnes?|"
                  r"fonctions?|graisses?|familles?|éléments?|ressources?)", re.I)


def english(text: str) -> bool:
    text = re.sub(r"```.*?```|`[^`]*`|<[^>]*>|\S*[(){}=;/\\_]\S*", " ", text or "", flags=re.S)
    words = re.findall(r"[a-zà-ÿ']+", text.lower())
    return len(words) >= 4 and sum(w in EN for w in words) > sum(w in FR for w in words)


def check_report(run: dict, repo: Repo) -> dict[str, list[str]]:
    """Report quality: language, title length, description and fix, figures in Green IT, real locations."""
    report = run["report"]
    issues: dict[str, list[str]] = {"langue": [], "titre": [], "description": [], "correction": [],
                                    "chiffres green": [], "emplacement": []}
    if english(report.get("summary", "")):
        issues["langue"].append(f"synthèse : « {report['summary'][:90]}… »")
    for axis, data in report["axes"].items():
        if english(data.get("agent_notes", "")):
            issues["langue"].append(f"note de l'agent {axis} : « {data['agent_notes'][:90]} »")
    for f in report["findings"]:
        where = f"{f['id']} {f['file']}:{f['line']} ({f['source']})"
        for key in ("title", "description", "fix"):
            if english(f.get(key, "")):
                issues["langue"].append(f"{where} {key} : « {f[key][:80]} »")
        if len(f["title"].split()) >= 10:
            issues["titre"].append(f"{where} : {len(f['title'].split())} mots « {f['title']} »")
        if len((f.get("description") or "").strip()) < 20:
            issues["description"].append(f"{where} : « {f.get('description', '')} »")
        fix = (f.get("fix") or "").strip()
        if (len(fix) < 20 and not re.search(r"[<>=:({]|\b(?:npm|pip|yarn|pnpm|git)\s", fix)) or re.fullmatch(r"(?i)(corriger|vérifier|revoir|fix|à corriger|améliorer)\b.{0,40}", fix):
            issues["correction"].append(f"{where} : « {fix} »")
        if f["axis"] == "green" and not UNIT.search(f"{f['title']} {f.get('description', '')}"):
            issues["chiffres green"].append(f"{where} : {f['title']}")
        if f.get("file"):
            try:
                target = repo.resolve(f["file"])
                ok = target.is_file()
            except RepoError:
                ok = False
            if not ok:
                issues["emplacement"].append(f"{where} : fichier inexistant")
            elif f.get("line") and f["line"] > len(target.read_text(encoding="utf-8", errors="replace").splitlines()):
                issues["emplacement"].append(f"{where} : ligne inexistante")
    return issues


def evaluate(run: dict, spec: dict, repo: Repo) -> dict:
    tol = spec.get("tolerance", 2)
    report = run["report"]
    findings = report["findings"]
    pairs = sorted(((d, i, j) for i, exp in enumerate(spec["expected"]) for j, f in enumerate(findings)
                    if (d := match(exp, f, tol)) is not None))
    exp_to_f: dict[int, int] = {}
    f_to_exp: dict[int, int] = {}
    for d, i, j in pairs:
        if i not in exp_to_f and j not in f_to_exp:
            exp_to_f[i], f_to_exp[j] = j, i

    out = {}
    dismissed = {d["id"]: d for d in report["dismissed"]}
    for axis in AXES:
        exps = [(i, e) for i, e in enumerate(spec["expected"]) if e["axis"] == axis]
        mine = [(j, f) for j, f in enumerate(findings) if f["axis"] == axis]
        found = [(i, e) for i, e in exps if i in exp_to_f]

        def recall(source=None):
            pool = [i for i, e in exps if source is None or e["source"] == source]
            return [sum(1 for i in pool if i in exp_to_f), len(pool)]

        duplicates, off = [], []
        for j, f in mine:
            if j in f_to_exp:
                continue
            twins = [i for i, e in exps if match(e, f, tol) is not None and i in exp_to_f]
            if twins:
                duplicates.append({"finding": _brief(f), "of": spec["expected"][twins[0]]["id"]})
            else:
                off.append((j, f))
        for k, (j, f) in enumerate(off):          # the same off-list problem reported twice
            for _, g in off[:k]:
                if _similar(f, g):
                    duplicates.append({"finding": _brief(f), "of": _brief(g)})
                    break
        negatives = [_brief(f) for _, f in mine for n in spec.get("not_expected", [])
                     if n["axis"] == axis and n["file"] == f.get("file") and n["line"] == f.get("line")]

        wrongly, dismissed_here = [], []
        prefix = axis[0].upper()
        for cid, d in dismissed.items():
            if not cid.startswith(prefix):
                continue
            cand = run["candidates"].get(cid, {})
            hit = next((e["id"] for _, e in exps if cand and match(e, cand, 0) is not None), None)
            entry = {"id": cid, "title": d["title"], "location": d["location"], "reason": d["reason"], "expected": hit}
            dismissed_here.append(entry)
            if hit:
                wrongly.append(entry)

        severities = []
        for i, e in found:
            f = findings[exp_to_f[i]]
            if f["severity"] != e["severity"]:
                severities.append({"id": e["id"], "location": f"{f['file']}:{f['line']}", "expected": e["severity"],
                                   "got": f["severity"], "source": f["source"]})

        agent = run["agents"].get(axis, {})
        notes = report["axes"][axis].get("agent_notes", "")
        out[axis] = {
            "recall": recall(), "recall_scanner": recall("scanner"), "recall_agent": recall("agent"),
            "found": [e["id"] for _, e in found],
            "missed": [{"id": e["id"], "location": _loc(e), "title": e["title"], "source": e["source"]}
                       for i, e in exps if i not in exp_to_f],
            "off_list": [_brief(f) for _, f in off],
            "not_expected_hits": negatives,
            "dismissed": dismissed_here, "wrongly_dismissed": wrongly,
            "severity_mismatch": severities, "duplicates": duplicates,
            "agent_findings": sum(1 for _, f in mine if f["source"] == "agent"),
            "steps": agent.get("steps", 0), "max_steps": run["max_steps"],
            "budget_hit": notes.startswith(BUDGET_NOTE),
            "stuck": notes.startswith(STUCK_NOTE),
            "duration_s": run["durations"].get(axis, 0.0),
        }
    out["_report"] = check_report(run, repo)
    return out


def _loc(e: dict) -> str:
    return " + ".join(f"{l['file']}" + ("" if l["lines"] is None else
                                       f":{l['lines'][0]}" + (f"-{l['lines'][1]}" if l["lines"][1] != l["lines"][0] else ""))
                      for l in e["locations"])


def _brief(f: dict) -> dict:
    return {"location": f"{f.get('file')}:{f.get('line')}", "title": f.get("title"), "severity": f.get("severity"),
            "source": f.get("source"), "rule": f.get("rule")}


# =============================================================================================
# Display
# =============================================================================================

def _ratio(r: list[int]) -> str:
    return f"{r[0]}/{r[1]}" if r[1] else "–"


def _off(a: dict, source: str) -> int:
    return sum(1 for f in a["off_list"] if f["source"] == source)


def show_run(ev: dict, run: dict) -> None:
    print(bold(f"\n=== {run['model']} · max_steps {run['max_steps']} · num_ctx {run['num_ctx']} · "
               f"{run['duration_s']:.0f} s · {run['date']}"))
    print(f"{'Axe':<15}{'Rappel':>8}{'scanner':>9}{'agent':>7}{'hors liste ag/sc':>18}{'doublons':>10}"
          f"{'écartés':>9}{'à tort':>8}{'sévérité ≠':>12}{'étapes':>9}{'durée':>8}")
    for axis in AXES:
        a = ev[axis]
        steps = f"{a['steps']}/{a['max_steps']}" + ("*" if a["budget_hit"] else "!" if a.get("stuck") else "")
        wrong = str(len(a["wrongly_dismissed"]))
        print(f"{AXES[axis]:<15}{_ratio(a['recall']):>8}{_ratio(a['recall_scanner']):>9}{_ratio(a['recall_agent']):>7}"
              f"{_off(a, 'agent'):>11}/{_off(a, 'scanner'):<6}{len(a['duplicates']):>10}{len(a['dismissed']):>9}"
              f"{(red(wrong.rjust(8)) if a['wrongly_dismissed'] else wrong.rjust(8))}"
              f"{len(a['severity_mismatch']):>12}{steps:>9}{a['duration_s']:>7.0f}s")
    print(dim("* budget d'étapes atteint   ! agent arrêté : il répétait la même action"))
    for axis in AXES:
        a = ev[axis]
        lines = []
        for m in a["missed"]:
            lines.append(f"  manqué      {m['location']:<34} {m['title']} ({m['source']})")
        for d in a["dismissed"]:
            text = f"  écarté      {d['location']:<34} {d['id']} {d['title']} — « {d['reason']} »"
            lines.append(red(text + f"  ← attendu {d['expected']}") if d["expected"] else text)
        for s in a["severity_mismatch"]:
            lines.append(f"  sévérité    {s['location']:<34} {s['id']} : attendu {s['expected']}, obtenu {s['got']} ({s['source']})")
        for f in a["off_list"]:
            lines.append(f"  hors liste  {f['location']:<34} [{f['severity']}] {f['title']} ({f['rule'] or f['source']})")
        for f in a["not_expected_hits"]:
            lines.append(red(f"  faux positif {f['location']:<33} {f['title']} (emplacement listé comme correct)"))
        for dup in a["duplicates"]:
            other = dup["of"] if isinstance(dup["of"], str) else f"{dup['of']['location']} {dup['of']['title']}"
            lines.append(f"  doublon     {dup['finding']['location']:<34} {dup['finding']['title']}  = {other}")
        if lines:
            print(bold(f"\n{AXES[axis]}"))
            print("\n".join(lines))
    issues = ev["_report"]
    total = sum(len(v) for v in issues.values())
    print(bold(f"\nQualité du rapport : {total} remarque(s)"))
    for key, items in issues.items():
        for item in items:
            print(f"  {key:<16}{item}")


def _mean(values: list[float]) -> str:
    if not values:
        return "–"
    m = statistics.mean(values)
    sd = statistics.stdev(values) if len(values) > 1 else 0.0
    return f"{m:.1f}±{sd:.1f}" if sd else f"{m:.1f}"


def _pct(r: list[int]) -> float:
    return 100 * r[0] / r[1] if r[1] else 0.0


def show_aggregate(group: str, evs: list[tuple[dict, dict]], spec: dict) -> None:
    n = len(evs)
    print(bold(f"\n### {group} — moyenne sur {n} exécution(s) (moyenne±écart-type)"))
    print(f"{'Axe':<15}{'Rappel %':>11}{'scanner %':>11}{'agent %':>10}{'hors l. agent':>15}{'doublons':>10}"
          f"{'à tort':>8}{'sév. ≠':>8}{'étapes':>10}{'budg/boucle':>12}{'durée s':>10}")
    for axis in AXES:
        rows = [ev[axis] for ev, _ in evs]
        print(f"{AXES[axis]:<15}{_mean([_pct(r['recall']) for r in rows]):>11}"
              f"{_mean([_pct(r['recall_scanner']) for r in rows]):>11}{_mean([_pct(r['recall_agent']) for r in rows]):>10}"
              f"{_mean([_off(r, 'agent') for r in rows]):>15}{_mean([len(r['duplicates']) for r in rows]):>10}"
              f"{_mean([len(r['wrongly_dismissed']) for r in rows]):>8}{_mean([len(r['severity_mismatch']) for r in rows]):>8}"
              f"{_mean([r['steps'] for r in rows]):>10}{sum(r['budget_hit'] for r in rows):>4}/{sum(r.get('stuck', False) for r in rows)}/{n}"
              f"{_mean([r['duration_s'] for r in rows]):>10}")
    print(f"{'Total':<15}{'':>11}{'':>11}{'':>10}{'':>15}{'':>10}{'':>8}{'':>8}{'':>10}{'':>12}"
          f"{_mean([run['duration_s'] for _, run in evs]):>10}")
    print(bold("\nAttendus trouvés par exécution"))
    for e in spec["expected"]:
        hits = sum(e["id"] in ev[e["axis"]]["found"] for ev, _ in evs)
        if hits < n:
            mark = red if hits == 0 else yellow
            print(mark(f"  {hits}/{n}  {e['axis']:<14}{_loc(e):<44} {e['title']} ({e['source']})"))
    print(dim(f"  (les {sum(1 for e in spec['expected'] if all(e['id'] in ev[e['axis']]['found'] for ev, _ in evs))} "
              "autres attendus sont trouvés à chaque exécution)"))


# =============================================================================================

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--provider", help="anthropic, openai, gemini ou ollama (défaut : auditor.json)")
    p.add_argument("--model", action="append", help="modèle du fournisseur (répétable pour comparer)")
    p.add_argument("--runs", type=int, default=1, help="nombre d'exécutions par modèle")
    p.add_argument("--max-steps", type=int, help="étapes par agent (défaut : auditor.json)")
    p.add_argument("--num-ctx", type=int, help="contexte du modèle local Ollama (défaut : auditor.json)")
    p.add_argument("--axes", help="axes à évaluer, ex. security,accessibility")
    p.add_argument("--label", default="", help="étiquette de la variante (ex. mission-v2), reprise dans le nom des fichiers")
    p.add_argument("--from", dest="from_files", nargs="+", type=Path, help="évaluer des exécutions déjà sauvegardées")
    p.add_argument("-q", "--quiet", action="store_true", help="ne pas afficher les étapes des agents")
    args = p.parse_args(argv)

    spec = json.loads(EXPECTED.read_text(encoding="utf-8"))
    repo = Repo.load(DEMO)
    groups: dict[str, list[tuple[dict, dict]]] = {}

    if args.from_files:
        for path in args.from_files:
            saved = json.loads(path.read_text(encoding="utf-8"))
            run = saved["run"]
            ev = evaluate(run, spec, repo)
            show_run(ev, run)
            key = f"{run['model']} · max_steps {run['max_steps']}" + (f" · {saved.get('label')}" if saved.get("label") else "")
            groups.setdefault(key, []).append((ev, run))
    else:
        base = load_config(ROOT / "auditor.json", provider=args.provider)
        RUNS_DIR.mkdir(exist_ok=True)
        for model in args.model or [base.resolved_model]:
            config = load_config(ROOT / "auditor.json", provider=args.provider, model=model,
                                 max_steps=args.max_steps, num_ctx=args.num_ctx,
                                 axes=args.axes.split(",") if args.axes else None)
            try:
                client = make_client(config.provider, key_from_env(config.provider), model, **config.client_options())
                client.check()
            except AuthError as e:
                env = ENV_VARS.get(config.provider)
                print(red(f"{e} Définissez {env}." if env else str(e)), file=sys.stderr)
                return 1
            except LLMError as e:
                print(red(f"{e} L'évaluation a besoin des agents."), file=sys.stderr)
                return 1
            key = f"{model} · max_steps {config.max_steps}" + (f" · {args.label}" if args.label else "")
            for i in range(1, args.runs + 1):
                print(bold(f"\n▶ {key} — exécution {i}/{args.runs}"), file=sys.stderr, flush=True)
                run = run_audit(config, verbose=not args.quiet, client=client)
                if not run["report"]["llm_used"]:
                    print(red("Les agents n'ont pas tourné : " + "; ".join(run["report"]["warnings"])), file=sys.stderr)
                    return 1
                ev = evaluate(run, spec, repo)
                stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
                name = re.sub(r"[^\w.-]+", "-", f"{stamp}_{model}_steps{config.max_steps}"
                              + (f"_{args.label}" if args.label else "") + f"_run{i}")
                path = RUNS_DIR / f"{name}.json"
                path.write_text(json.dumps({"label": args.label, "run": run, "evaluation": ev},
                                           ensure_ascii=False, indent=1), encoding="utf-8")
                show_run(ev, run)
                print(dim(f"  sauvegardé : {path.relative_to(ROOT)}"))
                groups.setdefault(key, []).append((ev, run))

            client.close()

    for key, evs in groups.items():
        show_aggregate(key, evs, spec)
    return 0


if __name__ == "__main__":
    sys.exit(main())

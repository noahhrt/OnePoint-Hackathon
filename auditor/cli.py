"""Command line: python -m auditor <folder | archive.zip | https://git-url> [options].

The API key is read from the provider's environment variable (ANTHROPIC_API_KEY,
OPENAI_API_KEY or GEMINI_API_KEY), never from an argument: arguments end up in the
shell history and in the process list. --provider ollama uses a local model, no key.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from auditor.agents import Auditor
from auditor.config import ConfigError, load_config
from auditor.findings import AXES
from auditor.llm import ENV_VARS, PROVIDERS, AuthError, key_from_env, make_client
from auditor.repo import Repo, RepoError, clone, extract_zip
from auditor.report import to_html, to_markdown

DIM, BOLD, RED, YELLOW, RESET = "\033[2m", "\033[1m", "\033[31m", "\033[33m", "\033[0m"


def open_repo(target: str, workdir: Path) -> tuple[Repo, str]:
    if target.startswith("https://"):
        return Repo.load(clone(target, workdir / "repo")), target.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
    path = Path(target).expanduser()
    if path.suffix.lower() == ".zip" and path.is_file():
        return Repo.load(extract_zip(path, workdir / "repo")), path.stem
    return Repo.load(path), path.resolve().name


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="auditor", description="Audit d'un dépôt : accessibilité, sécurité, Green IT, vie privée.")
    p.add_argument("target", help="dossier, archive .zip ou URL https:// d'un dépôt Git")
    p.add_argument("--provider", choices=list(PROVIDERS), help="fournisseur du modèle (défaut : anthropic)")
    p.add_argument("--model", help="modèle du fournisseur (défaut : le modèle recommandé du fournisseur)")
    p.add_argument("--config", type=Path, help="fichier de configuration JSON")
    p.add_argument("--no-llm", action="store_true", help="sans agent (scanners des axes seuls)")
    p.add_argument("--axes", help="axes à auditer, ex. security,privacy")
    p.add_argument("--max-steps", type=int, help="étapes maximum par agent")
    p.add_argument("--exclude", action="append", metavar="MOTIF",
                   help="exclure de l'audit, en plus des tests et exemples : 'legacy/' (dossier), '*.gen.js' "
                        "(fichiers) ; répétable")
    p.add_argument("--all-files", action="store_true",
                   help="auditer aussi les tests, fixtures et exemples (exclus par défaut)")
    p.add_argument("-o", "--output", type=Path, default=Path("audit-report.md"), help="rapport Markdown")
    p.add_argument("--json", type=Path, help="écrire aussi le rapport JSON")
    p.add_argument("--html", type=Path, help="écrire aussi le rapport HTML (page autonome)")
    p.add_argument("-q", "--quiet", action="store_true", help="ne pas afficher les étapes des agents")
    args = p.parse_args(argv)

    try:
        config = load_config(args.config, provider=args.provider, model=args.model, max_steps=args.max_steps,
                             axes=args.axes.split(",") if args.axes else None)
    except ConfigError as e:
        print(f"Erreur de configuration : {e}", file=sys.stderr)
        return 2
    config.llm = config.llm and not args.no_llm
    config.exclude = [*config.exclude, *(args.exclude or [])]
    config.default_exclude = config.default_exclude and not args.all_files
    bad = [a for a in config.axes if a not in AXES]
    if bad:
        print(f"Axe(s) inconnu(s) : {', '.join(bad)} (choix : {', '.join(AXES)})", file=sys.stderr)
        return 2

    client = None
    if config.llm:
        try:
            client = make_client(config.provider, key_from_env(config.provider), config.model,
                                 **config.client_options())
        except AuthError:
            env = ENV_VARS[config.provider]
            print(f"Clé API manquante : définissez la variable d'environnement {env} (ex. export {env}=...), "
                  "utilisez le modèle local (--provider ollama), ou --no-llm.", file=sys.stderr)
            return 2
        print(f"{DIM}Agents : {client.label} · {client.model}{RESET}")

    with tempfile.TemporaryDirectory(prefix="auditor-") as tmp:
        try:
            repo, name = open_repo(args.target, Path(tmp))
        except RepoError as e:
            print(f"Erreur : {e}", file=sys.stderr)
            return 1
        report = None
        try:
            for event in Auditor(repo, config, client, name=name).run():
                report = _show(event, args.quiet) or report
        except KeyboardInterrupt:
            print("\nAudit interrompu.", file=sys.stderr)
            return 130
        finally:
            if client is not None:
                client.close()

    args.output.write_text(to_markdown(report), encoding="utf-8")
    if args.json:
        args.json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.html:
        args.html.write_text(to_html(report), encoding="utf-8")
    c = report["counts"]
    print(f"\n{BOLD}{sum(c.values())} problèmes{RESET} : {RED}{c['critical']} critiques{RESET}, "
          f"{YELLOW}{c['major']} majeurs{RESET}, {c['minor']} mineurs. Rapport : {args.output}")
    return 0


def _show(event, quiet: bool):
    d = event.data
    if event.type == "phase":
        print(f"\n{BOLD}▶ {d['message']}{RESET}")
    elif event.type == "candidates":
        print(f"  {d['count']} alerte(s) des scanners")
    elif event.type == "warning":
        print(f"  {YELLOW}⚠ {d['message']}{RESET}")
    elif event.type == "step" and not quiet:
        print(f"  {DIM}{d['number']:>2}. {d['thought']}{RESET}")
        if d["action"] != "answer":
            print(f"      → {d['action']}({d['input'][:100]})" + (f" {RED}✗{RESET}" if d["failed"] else ""))
    elif event.type == "finding":
        f = d["finding"]
        print(f"  ✚ [{f['severity']}] {f['title']} ({f['file']}:{f['line']})")
    elif event.type == "dismissed" and not quiet:
        print(f"  ✕ {d['id']} écarté : {d['reason']}")
    elif event.type == "agent_done":
        print(f"  agent terminé : {d['reported']} ajout(s), {d['dismissed']} alerte(s) écartée(s), {d['steps']} étapes")
    elif event.type == "report":
        return d["report"]
    return None

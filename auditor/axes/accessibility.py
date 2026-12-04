"""Axe : Accessibilité.

TODO (pistes du sujet) : images sans attribut alt, champs de formulaire sans label, hiérarchie de titres incohérente, contrastes insuffisants, éléments inutilisables au clavier.
"""
from __future__ import annotations

from auditor.findings import Finding
from auditor.repo import Repo

LABEL = "Accessibilité"

# TODO: detail what the agent must look for on this axis.
MISSION = "You are a accessibility (WCAG 2.1 AA) auditor."


def scan(repo: Repo) -> list[Finding]:
    """Deterministic checks for this axis. TODO: return Finding(..., source="scanner") objects."""
    return []

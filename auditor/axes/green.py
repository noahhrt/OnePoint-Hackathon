"""Axe : Green IT.

TODO (pistes du sujet) : images et assets trop lourds, dépendances obèses pour trois fonctions, requêtes réseau inutiles ou répétées, boucles et traitements coûteux, polices et scripts tiers superflus.
"""
from __future__ import annotations

from auditor.findings import Finding
from auditor.repo import Repo

LABEL = "Green IT"

# TODO: detail what the agent must look for on this axis.
MISSION = "You are a Green IT (eco-design) auditor."


def scan(repo: Repo) -> list[Finding]:
    """Deterministic checks for this axis. TODO: return Finding(..., source="scanner") objects."""
    return []

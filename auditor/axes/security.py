"""Axe : Sécurité.

TODO (pistes du sujet) : secrets et clés d'API commités, dépendances vulnérables ou abandonnées, entrées utilisateur non validées, injections (SQL, commandes, XSS), configurations trop permissives.
"""
from __future__ import annotations

from auditor.findings import Finding
from auditor.repo import Repo

LABEL = "Sécurité"

# TODO: detail what the agent must look for on this axis.
MISSION = "You are a application security auditor."


def scan(repo: Repo) -> list[Finding]:
    """Deterministic checks for this axis. TODO: return Finding(..., source="scanner") objects."""
    return []

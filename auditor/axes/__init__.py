"""The audit axes. Each module is a plug-in with:

    LABEL     name shown in the report
    MISSION   what the axis agent looks for (added to its system prompt)
    scan()    optional deterministic checks: repo -> list[Finding] (scanner candidates
              that the agent triages). Return [] to rely on the agent alone.

To add an axis: create a module here and register it in AXES.
"""
from auditor.axes import accessibility, green, privacy, security

AXES = {
    "accessibility": accessibility,
    "security": security,
    "green": green,
    "privacy": privacy,
}

__all__ = ["AXES"]

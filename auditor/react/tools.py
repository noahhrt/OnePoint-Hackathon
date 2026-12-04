"""A Tool is a name, a description the model reads, and a function from one string to one string.

One string in, one string out keeps the step format small enough for a 7B model to follow
reliably; tools that need structured arguments take a JSON object as input.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class Tool:
    name: str
    description: str  # what it does and what to give it, read by the model
    run: Callable[[str], str]

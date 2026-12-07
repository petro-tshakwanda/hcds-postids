"""Shared types for the HCD-S model (manuscript Section IV)."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional


class ParseState(str, Enum):
    """q_f(x) in {C, A, U} (manuscript Eq. for the parse state)."""
    C = "C"  # canonical structure, logical boundary resolved
    A = "A"  # non-canonical but admissible, no residual to adjudicate
    U = "U"  # insufficiently resolved structure


class Verdict(str, Enum):
    """v_f(x) in {L, S, I}: validator outcome on a canonical residual."""
    L = "L"  # admissible residual
    S = "S"  # anomaly under the policy
    I = "I"  # insufficiently resolved interpretation


@dataclass
class Parse:
    state: ParseState
    end: Optional[int]               # E_f(x), offset just after logical termination
    reason: str                      # machine-readable reason code
    context: Dict[str, Any] = field(default_factory=dict)  # sigma_f(x)


class ParseError(Exception):
    """Raised internally when a structure cannot be resolved (-> state U)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason

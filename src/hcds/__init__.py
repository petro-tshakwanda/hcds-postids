"""HCD-S: Hidden-Content Detection--Structural.

Deterministic four-state adjudicator of post-terminal residual content (JPEG, PNG, GIF; and,
under policy v2, WebP, HEIF/AVIF and PDF). Reference implementation of the manuscript's model.
"""
from .adjudicate import Decision, Result, adjudicate, adjudicate_bytes  # noqa: F401
from .policy import V1, V2, Policy  # noqa: F401

__version__ = "2.2.0"
POLICY_ID = V2.policy_id

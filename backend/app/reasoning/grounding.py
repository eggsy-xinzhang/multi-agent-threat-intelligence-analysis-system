from __future__ import annotations

from typing import Any

from app.models import Claim
from app.reasoning.evidence_claims import build_source_claims


def check_claims(claims: list[Claim], valid_ids: set[str]) -> list[Claim]:
    """Drop claims with empty evidence_refs or any ref not in valid_ids."""
    return [
        c for c in claims
        if c.evidence_refs and all(r in valid_ids for r in c.evidence_refs)
    ]


def claim_floor(summaries: list[dict[str, Any]]) -> list[Claim]:
    """One templated Claim per successful source, grounded by construction (D7).

    Because each claim is built directly from real evidence rows, the refs are
    valid by construction — no external check needed.
    """
    return build_source_claims(summaries)


def merge(floor: list[Claim], kept: list[Claim]) -> list[Claim]:
    """Floor-first merge: floor is always present; deduped kept claims are appended.

    Dedup key is (text, frozenset(evidence_refs)).  The floor is unconditional —
    this is never `kept or floor`; it is always `floor + deduped(kept)` (D7).
    """
    seen: set[tuple[str, frozenset[str]]] = set()
    result: list[Claim] = []
    for c in floor + kept:
        key = (c.text, frozenset(c.evidence_refs))
        if key not in seen:
            seen.add(key)
            result.append(c)
    return result

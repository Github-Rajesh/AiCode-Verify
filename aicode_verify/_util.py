from __future__ import annotations

from difflib import get_close_matches


SEVERITY_ORDER = {"critical": 0, "error": 1, "high": 2, "medium": 3, "warning": 4}
SEVERITY_ICONS = {"critical": "x", "error": "x", "high": "!", "medium": "!", "warning": "."}


def closest_match(name: str, candidates: list[str]) -> str | None:
    matches = get_close_matches(name, candidates, n=1, cutoff=0.6)
    return matches[0] if matches else None

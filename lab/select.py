"""Pick fixture rows with small Sigma-style rules.

A rule is a mapping of field conditions; a row matches when every condition
matches. A selection matches when any of its rules matches.

    {"EventID": 10, "TargetImage|endswith": "\\lsass.exe"}

Modifiers: none (equals), |endswith, |startswith, |contains. A list value means
"any of these". Text comparisons ignore case, as Windows paths do.
"""

from __future__ import annotations

from collections.abc import Iterable


def _match_one(actual, expected, modifier: str) -> bool:
    if modifier == "" and isinstance(expected, int):
        return actual == expected
    a, e = str(actual).lower(), str(expected).lower()
    if modifier == "":
        return a == e
    if modifier == "endswith":
        return a.endswith(e)
    if modifier == "startswith":
        return a.startswith(e)
    if modifier == "contains":
        return e in a
    raise ValueError(f"unknown modifier '{modifier}'")


def row_matches(row: dict, rule: dict) -> bool:
    for key, expected in rule.items():
        field, _, modifier = key.partition("|")
        actual = row.get(field, row.get("EventData", {}).get(field, ""))
        options = expected if isinstance(expected, list) else [expected]
        if not any(_match_one(actual, option, modifier) for option in options):
            return False
    return True


def select(rows: Iterable[dict], rules: list[dict]) -> list[dict]:
    return [r for r in rows if any(row_matches(r, rule) for rule in rules)]


def every_nth(rows: list[dict], limit: int) -> list[dict]:
    """Deterministic spread-out sample (same result every run)."""
    if limit <= 0 or len(rows) <= limit:
        return rows
    step = len(rows) / limit
    return [rows[int(i * step)] for i in range(limit)]

"""Execution evidence shared by the suite entry points. Never include payloads or credentials."""

import json
from collections import Counter
from dataclasses import asdict, dataclass
from typing import Literal

type Status = Literal["pass", "fail", "error", "skip", "unsupported", "xfail", "xpass", "harness"]


@dataclass(frozen=True, slots=True)
class Result:
    """One assertion or an explicit non-execution, not a protocol coverage claim."""

    suite: str
    sdk: str
    case: str
    status: Status
    path: str
    reason: str = ""


def verdict(passed: bool, *, infrastructure: bool = False, unsupported: bool = False, harness: bool = False) -> Status:
    """An error or failed assertion always wins over a coverage label."""
    if infrastructure:
        return "error"
    if not passed:
        return "fail"
    if unsupported:
        return "unsupported"
    if harness:
        return "harness"
    return "pass"


def summary(rows: list[Result]) -> dict[str, object]:
    """Do not mix assertion counts with whole flows or client/server scenarios."""
    counts: dict[str, dict[str, Counter[str]]] = {}
    for row in rows:
        counts.setdefault(row.suite, {}).setdefault(row.sdk, Counter())[row.status] += 1
    return {"counts": counts, "results": [asdict(row) for row in rows]}


def compute_diff(expected: object, actual: object) -> str:
    """Compare JSON structurally. Array order, multiplicity and scalar types matter."""
    try:
        want = json.dumps(expected, sort_keys=True, allow_nan=False)
        got = json.dumps(actual, sort_keys=True, allow_nan=False)
    except ValueError:
        return "Comparison failed: expected and actual must both be valid JSON"
    return "" if want == got else f"expected: {want}\nactual: {got}"

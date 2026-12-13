from __future__ import annotations

import copy
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Literal, TypedDict


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return slug or "unnamed"


class SpecReference(TypedDict):
    """A specification a check covers."""

    id: str


class ConformanceCheck(TypedDict):
    """One check of a runner's JSON report, in the shared conformance check format."""

    id: str
    name: str
    description: str
    status: Literal["SUCCESS", "FAILURE"]
    timestamp: str
    specReferences: list[SpecReference]
    details: dict[str, object]
    errorMessage: str | None


def make_check(
    *,
    id_parts: Sequence[str],
    name: str,
    description: str,
    passed: bool,
    spec_ref: str | None = None,
    details: Mapping[str, object] | None = None,
    error: str | None = None,
) -> ConformanceCheck:
    """Build a check with a stable id from id_parts and the current time.

    details holds JSON-serializable values; the check keeps its own copy.
    """
    return {
        "id": "mpp-" + "-".join(_slug(part) for part in id_parts),
        "name": name,
        "description": description,
        "status": "SUCCESS" if passed else "FAILURE",
        "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "specReferences": [{"id": spec_ref}] if spec_ref else [],
        "details": copy.deepcopy(dict(details or {})),
        "errorMessage": error,
    }

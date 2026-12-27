"""Shared flow eligibility for the runner and the stdlib-only CI artifact tools."""

import json
from pathlib import Path


def deferred_client(adapter: str) -> bool:
    """Only explicitly deferred clients may be absent. Never infer this from skips."""
    if adapter not in {"java", "ruby"}:
        return False
    manifest = Path(__file__).resolve().parents[1] / "adapters" / adapter / "adapter.json"
    return "http.payment_request" not in json.loads(manifest.read_text())["capabilities"]

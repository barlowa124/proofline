from __future__ import annotations

import json
from pathlib import Path
from typing import Any


MACHINE_HINTS = ("proof", "finite-state", "model check", "invariant", "type system", "formal spec")
DYNAMIC_HINTS = ("fuzz", "test", "runtime", "scan", "telemetry", "canary")
OPERATIONAL_HINTS = ("deploy", "configuration", "user", "operator", "key custody", "incident", "training")


def classify_claim(claim: dict[str, Any]) -> dict[str, Any]:
    text = " ".join(str(claim.get(key, "")) for key in ("evidence", "scope", "mechanism", "text")).lower()
    if any(hint in text for hint in OPERATIONAL_HINTS):
        category = "operational-evidence-required"
        reason = "the claim depends on deployment, user behavior, or operating procedure"
    elif any(hint in text for hint in MACHINE_HINTS):
        category = "machine-checkable"
        reason = "the claim is bounded by an explicit machine-checkable artifact"
    elif any(hint in text for hint in DYNAMIC_HINTS):
        category = "dynamic-evidence-required"
        reason = "the claim depends on runtime behavior or empirical testing"
    else:
        category = "unclassified"
        reason = "the evidence type is not specific enough to route"
    return {
        "id": claim.get("id"),
        "claim": claim.get("text"),
        "scope": claim.get("scope"),
        "classification": category,
        "reason": reason,
        "certificateable": category == "machine-checkable",
    }


def classify_file(path: str | Path) -> dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        raw = json.load(handle)
    claims = raw.get("claims", []) if isinstance(raw, dict) else []
    results = [classify_claim(claim) for claim in claims]
    counts: dict[str, int] = {}
    for item in results:
        counts[item["classification"]] = counts.get(item["classification"], 0) + 1
    return {"claim_count": len(results), "counts": counts, "claims": results}

from __future__ import annotations

import hashlib
import json
from typing import Any

from . import __version__
from .model import Model, parse_model, verify_model

SCHEMA_VERSION = "proofline.certificate.v1"


class CertificateError(ValueError):
    pass


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def hash_chain(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    chain: list[dict[str, Any]] = []
    previous = "0" * 64
    for index, record in enumerate(records):
        body = {"index": index, "previous": previous, "record": record}
        entry = {**body, "record_hash": digest(body)}
        chain.append(entry)
        previous = entry["record_hash"]
    return chain


def build_certificate(model: Model) -> dict[str, Any]:
    result = verify_model(model)
    model_dict = model.to_dict()
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": "proofline",
        "tool_version": __version__,
        "semantics": "finite-state reachability over the embedded abstraction",
        "model": model_dict,
        "result": result,
    }
    checks = [
        {"check": "model_sha256", "value": digest(model_dict)},
        {"check": "result_sha256", "value": digest(result)},
        {"check": "reachable_state_count", "value": result["reachable_state_count"]},
        {"check": "status", "value": result["status"]},
    ]
    chain = hash_chain(checks)
    certificate = {**payload, "checks": checks, "chain": chain}
    certificate["certificate_hash"] = digest({"payload": payload, "checks": checks, "chain": chain})
    return certificate


def _differences(left: Any, right: Any, path: str = "") -> list[str]:
    if type(left) is not type(right):
        return [path or "$"]
    if isinstance(left, dict):
        keys = set(left) | set(right)
        out: list[str] = []
        for key in sorted(keys):
            child = f"{path}.{key}" if path else str(key)
            if key not in left or key not in right:
                out.append(child)
            else:
                out.extend(_differences(left[key], right[key], child))
        return out
    if isinstance(left, list):
        if len(left) != len(right):
            return [path or "$"]
        out = []
        for index, (a, b) in enumerate(zip(left, right)):
            out.extend(_differences(a, b, f"{path}[{index}]"))
        return out
    return [] if left == right else [path or "$"]


def verify_certificate(certificate: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(certificate, dict):
        raise CertificateError("certificate must be a JSON object")
    if certificate.get("schema_version") != SCHEMA_VERSION:
        raise CertificateError("unsupported certificate schema")
    if not isinstance(certificate.get("model"), dict):
        raise CertificateError("certificate does not embed a model")
    model = parse_model(certificate["model"])
    recomputed = build_certificate(model)
    mismatches = _differences(certificate, recomputed)
    result = recomputed["result"]
    return {
        "valid": not mismatches,
        "mismatches": mismatches,
        "certificate_hash": recomputed["certificate_hash"],
        "status": result["status"],
        "reachable_state_count": result["reachable_state_count"],
        "verification": "recomputed from embedded model",
    }

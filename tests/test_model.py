import json

import pytest

from proofline.model import ModelError, load_model, parse_model, verify_model


def test_v1_finds_counterexample():
    model = load_model("examples/key_release_v1.json")
    result = verify_model(model)
    assert result["status"] == "violation"
    assert result["failed_invariants"] == ["key-release-requires-mfa"]
    violation = result["invariants"][0]["violation"]
    assert violation["state"] == "released_weak"
    assert [step["name"] for step in violation["path"]] == ["password_ok", "release_without_mfa"]


def test_v2_verifies_without_vacuity():
    model = load_model("examples/key_release_v2.json")
    result = verify_model(model)
    assert result["status"] == "verified"
    assert result["failed_invariants"] == []
    assert "key-release-requires-mfa" not in result["vacuously_true_invariants"]


def test_vacuity_is_reported():
    model = load_model("examples/key_release_v2.json")
    raw = model.to_dict()
    raw["invariants"] = [{"id": "never-admin", "type": "never", "fact": "admin"}]
    result = verify_model(parse_model(raw))
    assert result["status"] == "verified"
    assert result["vacuously_true_invariants"] == ["never-admin"]


def test_unknown_transition_state_rejected():
    raw = json.loads(open("examples/key_release_v2.json", encoding="utf-8").read())
    raw["transitions"][0]["to"] = "missing"
    with pytest.raises(ModelError):
        parse_model(raw)

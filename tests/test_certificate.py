import copy

from proofline.certificate import build_certificate, digest, verify_certificate
from proofline.model import load_model


def test_certificate_recomputes_valid():
    model = load_model("examples/key_release_v2.json")
    certificate = build_certificate(model)
    result = verify_certificate(certificate)
    assert result["valid"] is True
    assert result["status"] == "verified"
    assert result["certificate_hash"] == certificate["certificate_hash"]


def test_tampered_certificate_is_invalid():
    model = load_model("examples/key_release_v2.json")
    certificate = build_certificate(model)
    tampered = copy.deepcopy(certificate)
    tampered["result"]["status"] = "violation"
    result = verify_certificate(tampered)
    assert result["valid"] is False
    assert any(path.startswith("result.status") for path in result["mismatches"])


def test_hash_chain_links_records():
    model = load_model("examples/key_release_v2.json")
    certificate = build_certificate(model)
    chain = certificate["chain"]
    assert len(chain) == 4
    assert chain[0]["previous"] == "0" * 64
    for left, right in zip(chain, chain[1:]):
        assert right["previous"] == left["record_hash"]
    assert certificate["checks"][0]["value"] == digest(certificate["model"])

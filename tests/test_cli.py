import json
import subprocess
import sys


def run_cli(*args):
    return subprocess.run([sys.executable, "-m", "proofline.cli", *args], text=True, capture_output=True)


def test_cli_check_and_verify(tmp_path):
    cert = tmp_path / "certificate.json"
    insecure = run_cli("check", "examples/key_release_v1.json", "--json", str(cert), "--expect", "violation")
    assert insecure.returncode == 0, insecure.stderr
    verification = run_cli("verify", str(cert))
    assert verification.returncode == 0, verification.stderr
    payload = json.loads(verification.stdout)
    assert payload["valid"] is True
    assert payload["status"] == "violation"


def test_cli_fixed_model_exits_zero(tmp_path):
    cert = tmp_path / "certificate.json"
    fixed = run_cli("check", "examples/key_release_v2.json", "--json", str(cert))
    assert fixed.returncode == 0, fixed.stderr


def test_boundary_classification():
    result = run_cli("boundary", "examples/security_claims.json")
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["counts"]["machine-checkable"] == 1
    assert payload["counts"]["dynamic-evidence-required"] == 1
    assert payload["counts"]["operational-evidence-required"] == 1

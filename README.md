# proofline

proofline checks finite-state security claims. It writes a certificate that can be recomputed from the embedded model.

The project demonstrates one part of a post-proof cybersecurity workflow. A long-horizon AI system may propose a protocol transition or patch. The output still needs a checkable artifact. Proofline supplies that artifact for small state machines.

A failing model returns a counterexample path. A passing model returns a hash-bound certificate. The certificate scope ends at the embedded abstraction. Deployed-system security needs separate evidence.

## Demo result

The `examples/key_release_v1.json` controller allows this path:

```text
start -> password_auth -> released_weak
```

That path violates the invariant requiring `mfa` whenever `key_released` is present. Proofline reports the exact transition path. It exits nonzero unless `--expect violation` is used.

The `examples/key_release_v2.json` controller removes the weak release transition. The same invariant passes. Committed artifacts are in `artifacts/`.

The certificate records the complete embedded model. It records reachability counts and invariant outcomes. It also records vacuity and counterexample paths. A hash chain binds the covered values.

Vacuity is reported because a passing invariant that never triggers is weak evidence. This distinction matters when reviewing machine-generated proof artifacts.

## Install

```bash
python -m pip install -e .
```

Python 3.11 or newer is required. Runtime code uses only the standard library.

## Commands

Check the insecure controller and require the expected violation:

```bash
proofline check examples/key_release_v1.json \
  --json artifacts/key-release-v1.certificate.json \
  --expect violation
```

Check the fixed controller:

```bash
proofline check examples/key_release_v2.json \
  --json artifacts/key-release-v2.certificate.json
```

Verify either certificate by recomputing the embedded model:

```bash
proofline verify artifacts/key-release-v2.certificate.json
```

Classify security claims by evidence type:

```bash
proofline boundary examples/security_claims.json
```

The boundary command separates finite-state claims from dynamic-test claims and operational claims. Its output is routing guidance for evidence collection.

## Model format

A model declares states. Each state owns facts. Transitions connect states. Invariants constrain reachable states.

```json
{
  "name": "key-release-v2",
  "initial": "start",
  "states": {
    "start": [],
    "strong_auth": ["authenticated", "mfa"]
  },
  "transitions": [
    {"name": "mfa_ok", "from": "start", "to": "strong_auth"}
  ],
  "invariants": [
    {"id": "key-release-requires-mfa", "type": "requires", "fact": "key_released", "requires": "mfa"}
  ]
}
```

| Invariant type | Meaning |
|---|---|
| `never` | a fact must stay absent from reachable states |
| `requires` | one fact requires another fact in the same state |
| `mutex` | two facts must stay separated |

The verifier enumerates the finite graph. It uses no external solver. This keeps the proof artifact small enough to inspect and recompute.

## Security scope

proofline is local review tooling. It has no network scanner and no exploit logic.

| In scope | Out of scope |
|---|---|
| finite-state reachability | implementation conformance |
| counterexample production | cryptographic primitive strength |
| certificate tamper detection | hardware behavior |
| vacuity reporting | operator behavior |
| claim-boundary routing | whole-system security approval |

The central residual risk is abstraction mismatch. A correct finite-state result can still be irrelevant when the implementation differs from the model.

## Tests

```bash
python -m pytest -q
```

The suite covers counterexamples and fixed models. Certificate tests cover recomputation and tamper detection. Boundary tests cover claim classification.

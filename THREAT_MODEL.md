# Threat model

proofline checks finite-state abstractions supplied by the operator. The artifact risks are tampering and unsupported reuse.

The defender is the operator reviewing a machine-generated patch or protocol transition. An attacker may alter a certificate. An attacker may hide a counterexample. An attacker may also reuse a valid certificate outside its model boundary.

The certificate hash covers the embedded model and verification result. It also covers the checks and chain. Verification rebuilds those values from the embedded model. A mismatch marks the certificate invalid.

The central residual risk is abstraction mismatch. A correct finite-state result can be irrelevant when the implementation differs from the model. Deployment configuration needs separate evidence. Hardware behavior is outside scope. Operator behavior is outside scope. Side channels and cryptographic primitive selection need their own review artifacts.

proofline performs no network access. It runs no exploit logic. Input models should be treated as local review artifacts.

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .boundary import classify_file
from .certificate import CertificateError, build_certificate, verify_certificate
from .model import ModelError, load_model


def write_json(value: object, path: str | None) -> None:
    text = json.dumps(value, indent=2, sort_keys=True) + "\n"
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def cmd_check(args: argparse.Namespace) -> int:
    try:
        model = load_model(args.model)
    except (OSError, json.JSONDecodeError, ModelError) as exc:
        print(f"proofline: {exc}", file=sys.stderr)
        return 2
    certificate = build_certificate(model)
    write_json(certificate, args.json)
    status = certificate["result"]["status"]
    if args.expect:
        return 0 if status == args.expect else 2
    return 0 if status == "verified" else 1


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        with open(args.certificate, encoding="utf-8") as handle:
            certificate = json.load(handle)
        result = verify_certificate(certificate)
    except (OSError, json.JSONDecodeError, CertificateError, ModelError) as exc:
        print(f"proofline: {exc}", file=sys.stderr)
        return 2
    write_json(result, args.json)
    return 0 if result["valid"] else 1


def cmd_boundary(args: argparse.Namespace) -> int:
    try:
        result = classify_file(args.claims)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"proofline: {exc}", file=sys.stderr)
        return 2
    write_json(result, args.json)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="proofline")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check", help="verify a finite-state security model")
    check.add_argument("model")
    check.add_argument("--json", help="write the certificate to this path")
    check.add_argument("--expect", choices=("verified", "violation"))
    check.set_defaults(func=cmd_check)

    verify = subparsers.add_parser("verify", help="recompute a certificate from its embedded model")
    verify.add_argument("certificate")
    verify.add_argument("--json", help="write verification output to this path")
    verify.set_defaults(func=cmd_verify)

    boundary = subparsers.add_parser("boundary", help="classify which security claims are machine-checkable")
    boundary.add_argument("claims")
    boundary.add_argument("--json", help="write classification output to this path")
    boundary.set_defaults(func=cmd_boundary)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

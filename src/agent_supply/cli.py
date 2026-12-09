"""Command-line interface and exit-code contract for agent-supply V3."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .audit import audit_manifest
from .dependencies import (
    DependencyAuditor,
    build_cyclonedx_sbom,
    load_requirements,
)
from .keys import KeyFileError, load_public_key, write_keypair
from .mcp import McpServer, audit_mcp
from .models import AuditReport, PayloadError
from .parse import load_payload, parse_payload_bytes
from .signing import (
    SignatureFormatError,
    SigningError,
    load_signature,
    sign_payload,
    verify_envelope,
    verify_payload,
)
from .transparency import (
    LogIntegrityError,
    TransparencyError,
    TransparencyLog,
)
from .util import atomic_write_text, sha256_digest
from .version import __version__

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2
DEFAULT_LOG_PATH = ".agent-supply/transparency.log"
DEFAULT_PRIVATE_KEY = "agent-supply.key"
DEFAULT_PUBLIC_KEY = "agent-supply.pub"


def _add_json(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="emit machine-readable JSON",
    )


def _add_type(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--type",
        dest="payload_type",
        choices=("manifest", "mcp"),
        default=None,
        help="force the signed payload type",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-supply",
        description=(
            "Agent supply-chain security standard: Ed25519 signing, SBOM, "
            "dependency audit, and Merkle transparency logs. Static only."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    keygen = subparsers.add_parser(
        "keygen",
        help="generate an Ed25519 key pair",
        description="Generate a private seed key and a publishable public key.",
    )
    keygen.add_argument(
        "--private-key", default=DEFAULT_PRIVATE_KEY, help="private key output path"
    )
    keygen.add_argument(
        "--public-key", default=None, help="public key output path (default: .pub sibling)"
    )
    keygen.add_argument("--force", action="store_true", help="overwrite existing key files")
    _add_json(keygen)

    sign = subparsers.add_parser(
        "sign",
        help="Ed25519-sign a manifest or MCP descriptor and append to the log",
        description="Sign exact bytes, write <payload>.sig, and append a Merkle log entry.",
    )
    sign.add_argument("payload", help="manifest.json, server.json, or YAML equivalent")
    sign.add_argument("--private-key", required=True, help="Ed25519 private key file")
    sign.add_argument("--sig", default=None, help="signature output path (default: <payload>.sig)")
    sign.add_argument("--log", default=DEFAULT_LOG_PATH, help="transparency log path")
    sign.add_argument("--force", action="store_true", help="overwrite an existing signature")
    _add_type(sign)
    _add_json(sign)

    verify = subparsers.add_parser(
        "verify",
        help="verify an Ed25519 signature with a public key",
        description="Verify exact payload bytes against a published public key.",
    )
    verify.add_argument("payload", help="signed manifest or MCP descriptor")
    verify.add_argument("--sig", required=True, help="path to the .sig file")
    verify.add_argument("--public-key", required=True, help="Ed25519 public key file")
    _add_type(verify)
    _add_json(verify)

    audit = subparsers.add_parser(
        "audit",
        help="audit a skill manifest or MCP server descriptor",
        description="Static permission, MCP policy, and supply-chain metadata audit.",
    )
    audit.add_argument("payload", help="manifest or server.json")
    _add_type(audit)
    _add_json(audit)

    sbom = subparsers.add_parser(
        "sbom",
        help="generate a CycloneDX-style SBOM from requirements.txt",
        description="Parse requirements.txt and emit a deterministic CycloneDX JSON SBOM.",
    )
    sbom.add_argument("requirements", help="requirements.txt")
    sbom.add_argument("--output", default=None, help="write the SBOM to this path")
    _add_json(sbom)

    audit_deps = subparsers.add_parser(
        "audit-deps",
        help="audit requirements.txt for dependency confusion and malicious packages",
        description="Static dependency risk audit with a built-in malicious-package mock DB.",
    )
    audit_deps.add_argument("requirements", help="requirements.txt")
    _add_json(audit_deps)

    verify_log = subparsers.add_parser(
        "verify-log",
        help="prove a signature is present in the transparency log",
        description="Verify a Merkle inclusion proof, optionally anchored to an external root.",
    )
    verify_log.add_argument("--log", required=True, help="transparency log path")
    verify_log.add_argument("--manifest", required=True, help="signed payload path")
    verify_log.add_argument("--sig", required=True, help="signature file path")
    verify_log.add_argument("--public-key", default=None, help="also verify the Ed25519 signature")
    verify_log.add_argument("--root", default=None, help="externally published root hash")
    verify_log.add_argument("--index", type=int, default=None, help="specific log index")
    _add_json(verify_log)

    return parser


def _print_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))


def _emit_error(command: str, json_output: bool, exc: Exception, exit_code: int) -> int:
    if json_output:
        _print_json(
            {
                "command": command,
                "ok": False,
                "exit_code": exit_code,
                "error": {"type": type(exc).__name__, "message": str(exc)},
            }
        )
    else:
        prefix = "TAMPERED" if exit_code == EXIT_FINDINGS else "ERROR"
        print(f"{prefix}: {exc}", file=sys.stderr)
    return exit_code


def _format_audit(report: AuditReport, path: str) -> str:
    suffix = f"@{report.version}" if report.version else ""
    summary = report.summary()
    lines = [
        f"Audit: {report.name}{suffix} ({path}) [{report.subject_type}]",
        (
            f"Summary: {summary['errors']} error(s), "
            f"{summary['warnings']} warning(s), {summary['info']} info"
        ),
    ]
    for finding in report.findings:
        location = f" [{finding.field}]" if finding.field else ""
        lines.append(f"  [{finding.severity.upper()}] {finding.code}: {finding.message}{location}")
    lines.append(f"Result: {'PASS' if report.ok else 'FAIL'}")
    return "\n".join(lines)


def _cmd_keygen(args: argparse.Namespace) -> int:
    result = write_keypair(
        args.private_key,
        args.public_key,
        force=args.force,
    )
    if args.json_output:
        _print_json(
            {
                "command": "keygen",
                "ok": True,
                "algorithm": "ed25519",
                "key_id": result.private_key.key_id,
                "private_key": str(result.private_key_path),
                "public_key": str(result.public_key_path),
            }
        )
    else:
        print(f"Private key: {result.private_key_path}")
        print(f"Public key: {result.public_key_path}")
        print(f"Key ID: {result.private_key.key_id}")
    return EXIT_OK


def _cmd_sign(args: argparse.Namespace) -> int:
    result = sign_payload(
        args.payload,
        args.private_key,
        signature_path=args.sig,
        log_path=args.log,
        payload_type=args.payload_type,
        force=args.force,
    )
    if args.json_output:
        _print_json({"command": "sign", "ok": True, **result.to_dict()})
    else:
        print(f"Signed: {result.payload_path}")
        print(f"Signature: {result.signature_path}")
        print(f"Key ID: {result.envelope.key_id}")
        print(f"Digest: {result.envelope.digest}")
        print(
            f"Log: index={result.log.entry.seq} "
            f"tree_size={result.log.tree_size} root={result.log.root_hash}"
        )
    return EXIT_OK


def _cmd_verify(args: argparse.Namespace) -> int:
    result = verify_payload(
        args.payload,
        args.sig,
        args.public_key,
        payload_type=args.payload_type,
    )
    if args.json_output:
        _print_json(
            {
                "command": "verify",
                "ok": result.valid,
                "payload": args.payload,
                "signature_file": args.sig,
                **result.to_dict(),
                "exit_code": EXIT_OK if result.valid else EXIT_FINDINGS,
            }
        )
    elif result.valid:
        print(f"OK: signature matches {args.payload}")
    else:
        print(f"FAILED: {result.reason}")
    return EXIT_OK if result.valid else EXIT_FINDINGS


def _cmd_audit(args: argparse.Namespace) -> int:
    payload = load_payload(args.payload, payload_type=args.payload_type)
    report = audit_mcp(payload) if isinstance(payload, McpServer) else audit_manifest(payload)
    if args.json_output:
        _print_json(
            {
                "command": "audit",
                "payload": args.payload,
                **report.to_dict(),
                "exit_code": report.exit_code,
            }
        )
    else:
        print(_format_audit(report, args.payload))
    return report.exit_code


def _cmd_sbom(args: argparse.Namespace) -> int:
    requirements = load_requirements(args.requirements)
    sbom = build_cyclonedx_sbom(requirements, source_name=args.requirements)
    text = json.dumps(sbom, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output:
        try:
            atomic_write_text(args.output, text)
        except OSError as exc:
            raise SigningError(f"cannot write SBOM {args.output}: {exc}") from exc
        if not args.json_output:
            print(f"SBOM: {args.output}")
            return EXIT_OK
    print(text, end="")
    return EXIT_OK


def _cmd_audit_deps(args: argparse.Namespace) -> int:
    requirements = load_requirements(args.requirements)
    report = DependencyAuditor().audit(requirements, source=args.requirements)
    if args.json_output:
        _print_json(
            {
                "command": "audit-deps",
                "requirements": args.requirements,
                **report.to_dict(),
                "exit_code": report.exit_code,
            }
        )
    else:
        print(_format_audit(report, args.requirements))
    return report.exit_code


def _cmd_verify_log(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    try:
        raw = manifest_path.read_bytes()
    except OSError as exc:
        raise SigningError(f"cannot read payload {manifest_path}: {exc}") from exc
    try:
        signature_raw = Path(args.sig).read_bytes()
    except OSError as exc:
        raise SignatureFormatError(f"cannot read signature {args.sig}: {exc}") from exc
    envelope = load_signature(args.sig)
    parse_payload_bytes(raw, source=str(manifest_path), payload_type=envelope.payload_type)
    manifest_digest = sha256_digest(raw)
    if envelope.digest != manifest_digest:
        mismatch = ValueError("signature envelope digest does not match the payload")
        return _emit_error("verify-log", args.json_output, mismatch, EXIT_FINDINGS)
    signature_digest = sha256_digest(signature_raw)
    log = TransparencyLog(args.log)
    try:
        entry = log.find(
            manifest_digest=manifest_digest,
            signature_digest=signature_digest,
            index=args.index,
        )
        if entry is None:
            missing = ValueError("signature is not present at the requested log index")
            return _emit_error("verify-log", args.json_output, missing, EXIT_FINDINGS)
        if entry.key_id != envelope.key_id:
            mismatch = ValueError("log entry key_id does not match the signature")
            return _emit_error("verify-log", args.json_output, mismatch, EXIT_FINDINGS)
        inclusion = log.verify_inclusion(entry.seq, trusted_root=args.root)
    except LogIntegrityError as exc:
        return _emit_error("verify-log", args.json_output, exc, EXIT_FINDINGS)
    signature_result = None
    if args.public_key is not None:
        public_key = load_public_key(args.public_key)
        signature_result = verify_envelope(raw, envelope, public_key)
    ok = inclusion.valid and (signature_result is None or signature_result.valid)
    if args.json_output:
        _print_json(
            {
                "command": "verify-log",
                "ok": ok,
                "manifest": args.manifest,
                "signature_file": args.sig,
                "inclusion": inclusion.to_dict(),
                "signature": signature_result.to_dict() if signature_result else None,
                "exit_code": EXIT_OK if ok else EXIT_FINDINGS,
            }
        )
    else:
        status = "VALID" if inclusion.valid else "INVALID"
        print(f"Inclusion: {status} (index={entry.seq} tree_size={inclusion.tree_size})")
        print(f"Root: {inclusion.root_hash}")
        if signature_result is None:
            print("Signature: NOT CHECKED (no --public-key)")
        elif signature_result.valid:
            print(f"Signature: VERIFIED ({signature_result.key_id})")
        else:
            print(f"Signature: INVALID ({signature_result.reason})")
    return EXIT_OK if ok else EXIT_FINDINGS


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_ERROR

    command: str = args.command
    json_output: bool = getattr(args, "json_output", False)
    try:
        if command == "keygen":
            return _cmd_keygen(args)
        if command == "sign":
            return _cmd_sign(args)
        if command == "verify":
            return _cmd_verify(args)
        if command == "audit":
            return _cmd_audit(args)
        if command == "sbom":
            return _cmd_sbom(args)
        if command == "audit-deps":
            return _cmd_audit_deps(args)
        return _cmd_verify_log(args)
    except (
        PayloadError,
        KeyFileError,
        SignatureFormatError,
        SigningError,
        TransparencyError,
        OSError,
    ) as exc:
        return _emit_error(command, json_output, exc, EXIT_ERROR)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

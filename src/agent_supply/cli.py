"""Command-line interface for agent-supply V5."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .advisories import load_advisory_feed
from .ast_audit import PermissionMismatchError, SkillAuditError, audit_skill_dir
from .attestation import (
    AttestationError,
    build_supply_attestation,
    load_attestation,
    sign_supply_attestation,
    verify_supply_attestation,
    write_attestation,
)
from .dataflow import DataflowError, DataflowResult, analyze_dataflow, build_call_graph
from .dependencies import DependencyAuditor, build_cyclonedx_sbom, load_requirements
from .keys import KeyFileError, write_keypair
from .mcp import audit_mcp
from .models import AuditReport, PayloadError, SkillManifest
from .parse import load_payload
from .receipt import ReceiptError, verify_receipt_file
from .signing import SigningError, sign_payload, verify_payload
from .trust import TrustPolicyError, load_trust_policy
from .typosquat import TyposquattingError
from .util import atomic_write_text
from .version import __version__

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2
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
            "AST policy engine and typosquatting detector for MCP/Skill supply chains. "
            "Ed25519 is a reference implementation; production should use Sigstore/cosign."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    keygen = subparsers.add_parser("keygen", help="generate a reference Ed25519 key pair")
    keygen.add_argument("--private-key", default=DEFAULT_PRIVATE_KEY, help="private key path")
    keygen.add_argument("--public-key", default=None, help="public key path")
    keygen.add_argument("--force", action="store_true", help="overwrite existing key files")
    _add_json(keygen)

    sign = subparsers.add_parser(
        "sign",
        help="sign a JSON manifest/MCP descriptor and write a local Receipt",
        description="Sign exact bytes with Ed25519, bind publisher DID, write .sig and Receipt.",
    )
    sign.add_argument("payload", help="manifest or server JSON")
    sign.add_argument("--private-key", required=True, help="Ed25519 private key file")
    sign.add_argument("--sig", default=None, help="signature path (default: <payload>.sig)")
    sign.add_argument(
        "--receipt", default=None, help="receipt path (default: <payload>.receipt.json)"
    )
    sign.add_argument("--force", action="store_true", help="overwrite existing .sig/receipt")
    _add_type(sign)
    _add_json(sign)

    verify = subparsers.add_parser(
        "verify",
        help="verify signature, publisher DID, and trust policy",
        description="Verify exact bytes, Ed25519 envelope, publisher DID, and DID allowlist.",
    )
    verify.add_argument("payload", help="signed JSON payload")
    verify.add_argument("--sig", required=True, help="path to the .sig file")
    verify.add_argument("--public-key", required=True, help="Ed25519 public key file")
    verify.add_argument("--trust-policy", required=True, help="DID allowlist JSON")
    _add_type(verify)
    _add_json(verify)

    verify_receipt = subparsers.add_parser(
        "verify-receipt",
        help="verify a local Receipt against its payload and trust policy",
        description=(
            "Validate receipt binding, publisher DID, Ed25519 signature, and DID allowlist."
        ),
    )
    verify_receipt.add_argument("--receipt", required=True, help="local receipt JSON")
    verify_receipt.add_argument("--payload", required=True, help="signed JSON payload")
    verify_receipt.add_argument("--public-key", required=True, help="Ed25519 public key file")
    verify_receipt.add_argument("--trust-policy", required=True, help="DID allowlist JSON")
    _add_json(verify_receipt)

    audit = subparsers.add_parser(
        "audit",
        help="code-level AST audit for a skill directory, or declaration audit for a file",
        description=(
            "For a directory: parse manifest.json and all Python sources, comparing AST "
            "capabilities with declared permissions. For a file: declaration-only audit."
        ),
    )
    audit.add_argument("payload", help="skill directory, manifest.json, or server.json")
    _add_type(audit)
    _add_json(audit)

    sbom = subparsers.add_parser("sbom", help="generate a CycloneDX-style SBOM")
    sbom.add_argument("requirements", help="requirements.txt")
    sbom.add_argument("--output", default=None, help="write SBOM to this path")
    _add_json(sbom)

    audit_deps = subparsers.add_parser(
        "audit-deps",
        help="typosquatting and dependency-confusion audit",
        description="Levenshtein typosquatting detection plus index/pinning policy.",
    )
    dataflow_parser = subparsers.add_parser(
        "dataflow",
        help="static taint/dataflow analysis of a skill directory",
        description=(
            "Parse all Python sources under a directory and report static taint flows "
            "(untrusted input reaching dynamic code, shell, network, file writes or "
            "unsafe deserialization) plus dynamically constructed sink targets. "
            "Skill code is never imported or executed."
        ),
    )
    dataflow_parser.add_argument("payload", help="skill directory")
    dataflow_parser.add_argument(
        "--call-graph",
        action="store_true",
        help="also print the local call graph in text mode",
    )
    _add_json(dataflow_parser)

    callgraph = subparsers.add_parser(
        "callgraph",
        help="build the local cross-file call graph for a directory",
        description="Resolve local imports and print a deterministic function call graph.",
    )
    callgraph.add_argument("payload", help="skill directory")
    _add_json(callgraph)

    attest = subparsers.add_parser(
        "attest",
        help="build an unsigned Supply Attestation (v1) for a skill directory",
        description=(
            "Audit a skill directory and emit a deterministic, UNSIGNED Supply Attestation "
            "(attestationVersion 1). The attestationDigest is sha256 of the canonical JSON "
            "body; guard events and receipt chains commit to that digest."
        ),
    )
    attest.add_argument("path", help="skill directory")
    attest.add_argument(
        "--issued-at",
        default=None,
        metavar="ISO",
        help="fixed ISO 8601 timestamp (UTC normalized) for deterministic output; default: now",
    )
    attest.add_argument(
        "--out",
        default=None,
        metavar="FILE",
        help="write the attestation JSON to this path",
    )
    attest.add_argument(
        "--signing-key",
        default=None,
        metavar="FILE",
        help=(
            "sign the attestation with this agent-supply Ed25519 private key file "
            "(reference-grade crypto; signature is added without changing the digest)"
        ),
    )
    _add_json(attest)

    verify_attestation = subparsers.add_parser(
        "verify-attestation",
        help="verify a Supply Attestation's digest and Ed25519 signature",
        description=(
            "Check that an attestation's digest matches its body and that its Ed25519 "
            "signature verifies under the pinned public key file. Unsigned or invalid "
            "attestations exit 1; malformed files/keys exit 2."
        ),
    )
    verify_attestation.add_argument("attestation", help="attestation JSON file")
    verify_attestation.add_argument(
        "--public-key", required=True, help="pinned agent-supply Ed25519 public key file"
    )
    _add_json(verify_attestation)

    audit_deps.add_argument("requirements", help="requirements.txt")
    audit_deps.add_argument(
        "--advisories",
        default=None,
        metavar="FILE",
        help=(
            "offline user-supplied OSV/compact advisory snapshot to match pinned versions "
            "against (never fetched from a network service)"
        ),
    )
    unknown = audit_deps.add_mutually_exclusive_group()
    unknown.add_argument(
        "--ignore-unknown",
        action="store_true",
        help="suppress unknown-package-baseline warnings",
    )
    unknown.add_argument(
        "--fail-on-unknown",
        action="store_true",
        help="treat packages outside the baseline as errors (strict CI gate)",
    )
    _add_json(audit_deps)

    return parser


def _print_json(payload: dict[str, Any]) -> None:
    # ASCII-only JSON is valid JSON and its parsed object (and therefore every
    # digest) is identical to the UTF-8 form. It also keeps machine output
    # writable on consoles with legacy code pages (for example cp936 on
    # Windows): no non-ASCII bytes are emitted, so redirection cannot corrupt
    # the document or raise UnicodeEncodeError.
    print(json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=True))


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
        prefix = "FINDINGS" if exit_code == EXIT_FINDINGS else "ERROR"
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
    result = write_keypair(args.private_key, args.public_key, force=args.force)
    if args.json_output:
        _print_json(
            {
                "command": "keygen",
                "ok": True,
                "algorithm": "ed25519-reference",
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
        receipt_path=args.receipt,
        payload_type=args.payload_type,
        force=args.force,
    )
    if args.json_output:
        _print_json({"command": "sign", "ok": True, **result.to_dict()})
    else:
        print(f"Signed: {result.payload_path}")
        print(f"Signature: {result.signature_path}")
        print(f"Receipt: {result.receipt_path}")
        print(f"Publisher DID: {result.envelope.publisher_did}")
        print(f"Key ID: {result.envelope.key_id}")
        print(f"Digest: {result.envelope.digest}")
    return EXIT_OK


def _cmd_verify(args: argparse.Namespace) -> int:
    policy = load_trust_policy(args.trust_policy)
    result = verify_payload(
        args.payload,
        args.sig,
        args.public_key,
        trust_policy=policy,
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
        print(f"OK: signature and publisher DID verified ({result.publisher_did})")
    else:
        print(f"FAILED: {result.reason}")
    return EXIT_OK if result.valid else EXIT_FINDINGS


def _cmd_verify_receipt(args: argparse.Namespace) -> int:
    policy = load_trust_policy(args.trust_policy)
    result = verify_receipt_file(
        args.receipt,
        args.payload,
        args.public_key,
        policy,
    )
    if args.json_output:
        _print_json(
            {
                "command": "verify-receipt",
                "ok": result.valid,
                "receipt": args.receipt,
                "payload": args.payload,
                **result.to_dict(),
                "exit_code": EXIT_OK if result.valid else EXIT_FINDINGS,
            }
        )
    elif result.valid:
        print(f"OK: receipt verified ({result.receipt.publisher_did})")
    else:
        print(f"FAILED: {result.reason}")
    return EXIT_OK if result.valid else EXIT_FINDINGS


def _cmd_audit(args: argparse.Namespace) -> int:
    path = Path(args.payload)
    if path.is_dir():
        try:
            report = audit_skill_dir(path)
        except PermissionMismatchError as exc:
            if args.json_output:
                _print_json(
                    {
                        "command": "audit",
                        "payload": args.payload,
                        **exc.report.to_dict(),
                        "mismatches": [finding.to_dict() for finding in exc.mismatches],
                        "exit_code": EXIT_FINDINGS,
                    }
                )
            else:
                print(_format_audit(exc.report, args.payload))
            return EXIT_FINDINGS
    else:
        payload = load_payload(args.payload, payload_type=args.payload_type)
        if isinstance(payload, SkillManifest):
            raise SkillAuditError(
                "refusing declaration-only skill audit; pass the skill directory "
                "so .py sources can be parsed"
            )
        report = audit_mcp(payload)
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


def _format_dataflow(result: DataflowResult, path: str, *, show_call_graph: bool = False) -> str:
    summary = result.summary()
    graph = result.call_graph
    lines = [
        f"Dataflow: {path} ({len(result.files)} source file(s))",
        (
            f"Summary: {summary['errors']} error(s), "
            f"{summary['warnings']} warning(s), {summary['info']} info"
        ),
    ]
    for finding in result.findings:
        location = f" [{finding.field}]" if finding.field else ""
        lines.append(f"  [{finding.severity.upper()}] {finding.code}: {finding.message}{location}")
    lines.append(f"Call graph: {len(graph.nodes)} node(s), {len(graph.edges)} edge(s)")
    if show_call_graph:
        for node in graph.nodes:
            callees = ", ".join(node.callees) if node.callees else "-"
            lines.append(f"  {node.name} ({node.file}:{node.line}) -> {callees}")
    lines.append(f"Result: {'PASS' if result.ok else 'FAIL'}")
    return "\n".join(lines)


def _cmd_dataflow(args: argparse.Namespace) -> int:
    result = analyze_dataflow(args.payload)
    exit_code = EXIT_OK if result.ok else EXIT_FINDINGS
    if args.json_output:
        _print_json(
            {
                "command": "dataflow",
                "payload": args.payload,
                **result.to_dict(),
                "exit_code": exit_code,
            }
        )
    else:
        print(_format_dataflow(result, args.payload, show_call_graph=args.call_graph))
    return exit_code


def _cmd_callgraph(args: argparse.Namespace) -> int:
    graph = build_call_graph(args.payload)
    if args.json_output:
        _print_json({"command": "callgraph", "payload": args.payload, **graph.to_dict()})
    else:
        print(
            f"Call graph: {args.payload} ({len(graph.nodes)} node(s), {len(graph.edges)} edge(s))"
        )
        for node in graph.nodes:
            callees = ", ".join(node.callees) if node.callees else "-"
            print(f"  {node.name} ({node.file}:{node.line}) -> {callees}")
    return EXIT_OK


def _cmd_sbom(args: argparse.Namespace) -> int:
    requirements = load_requirements(args.requirements)
    sbom = build_cyclonedx_sbom(requirements, source_name=args.requirements)
    file_text = json.dumps(sbom, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output:
        try:
            atomic_write_text(args.output, file_text)
        except OSError as exc:
            raise SigningError(f"cannot write SBOM {args.output}: {exc}") from exc
        if not args.json_output:
            print(f"SBOM: {args.output}")
            return EXIT_OK
    # stdout is ASCII-only JSON for the same legacy-console reason as _print_json;
    # the --output file stays UTF-8.
    print(json.dumps(sbom, ensure_ascii=True, indent=2, sort_keys=True))
    return EXIT_OK


def _format_attestation(attestation: dict[str, Any], path: str) -> str:
    skill = attestation["skill"]
    summary = attestation["summary"]
    verdict = str(attestation["verdict"]).upper()
    files = ", ".join(entry["path"] for entry in skill["files"])
    signature = attestation.get("signature")
    if isinstance(signature, dict):
        signature_line = (
            f"  Signature: {signature.get('alg')} {signature.get('keyId')} "
            "(reference-grade; pin the public key when verifying)"
        )
    else:
        signature_line = (
            "  Signature: none (unsigned; the digest is what guard events/receipt chains "
            "commit to; pass --signing-key to sign)"
        )
    lines = [
        f"Attestation: {path}",
        f"  Skill: {skill['name']}@{skill['version']}",
        f"  Issued at: {attestation['issuedAt']}",
        f"  Files: {len(skill['files'])} ({files})",
        (
            f"  Summary: {summary['errors']} error(s), {summary['warnings']} warning(s), "
            f"{summary['info']} info"
        ),
        f"  Verdict: {verdict}",
        f"  Digest: {attestation['attestationDigest']}",
        signature_line,
    ]
    return "\n".join(lines)


def _cmd_attest(args: argparse.Namespace) -> int:
    attestation = build_supply_attestation(args.path, issued_at=args.issued_at)
    if args.signing_key:
        attestation = sign_supply_attestation(attestation, args.signing_key)
    if args.out:
        write_attestation(attestation, args.out)
    if args.json_output:
        _print_json(attestation)
    else:
        print(_format_attestation(attestation, args.path))
        if args.out:
            print(f"Written: {args.out}")
    return EXIT_OK if attestation["verdict"] == "pass" else EXIT_FINDINGS


def _cmd_verify_attestation(args: argparse.Namespace) -> int:
    attestation = load_attestation(args.attestation)
    result = verify_supply_attestation(attestation, args.public_key)
    exit_code = EXIT_OK if result.valid else EXIT_FINDINGS
    if args.json_output:
        _print_json(
            {
                "command": "verify-attestation",
                "ok": result.valid,
                "attestation": args.attestation,
                "public_key": args.public_key,
                **result.to_dict(),
                "exit_code": exit_code,
            }
        )
    elif result.valid:
        print(f"OK: attestation digest and Ed25519 signature verified ({result.key_id})")
    else:
        print(f"FAILED: {result.reason}")
    return exit_code


def _format_advisory_provenance(feed: Any) -> str:
    provenance = feed.to_provenance()
    retrieved = provenance["retrieved_at"] if provenance["retrieved_at"] else "unknown"
    return (
        f"Advisory feed: source={provenance['source']} retrieved_at={retrieved} "
        f"digest={provenance['digest']} ({provenance['advisory_count']} advisory record(s); "
        "offline user-supplied snapshot, not live threat intelligence)"
    )


def _cmd_audit_deps(args: argparse.Namespace) -> int:
    requirements = load_requirements(args.requirements)
    feed = load_advisory_feed(args.advisories) if args.advisories else None
    try:
        report = DependencyAuditor().audit(
            requirements,
            source=args.requirements,
            ignore_unknown=args.ignore_unknown,
            fail_on_unknown=args.fail_on_unknown,
            advisories=feed,
        )
    except TyposquattingError as exc:
        report = exc.report
    if args.json_output:
        payload: dict[str, Any] = {
            "command": "audit-deps",
            "requirements": args.requirements,
            **report.to_dict(),
            "exit_code": report.exit_code,
        }
        if feed is not None:
            payload["advisory_feed"] = feed.to_provenance()
        _print_json(payload)
    else:
        print(_format_audit(report, args.requirements))
        if feed is not None:
            print(_format_advisory_provenance(feed))
    return report.exit_code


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
        if command == "verify-receipt":
            return _cmd_verify_receipt(args)
        if command == "audit":
            return _cmd_audit(args)
        if command == "dataflow":
            return _cmd_dataflow(args)
        if command == "callgraph":
            return _cmd_callgraph(args)
        if command == "attest":
            return _cmd_attest(args)
        if command == "verify-attestation":
            return _cmd_verify_attestation(args)
        if command == "sbom":
            return _cmd_sbom(args)
        if command == "audit-deps":
            return _cmd_audit_deps(args)
        return EXIT_ERROR
    except (
        PayloadError,
        KeyFileError,
        SigningError,
        ReceiptError,
        TrustPolicyError,
        SkillAuditError,
        DataflowError,
        AttestationError,
        OSError,
    ) as exc:
        return _emit_error(command, json_output, exc, EXIT_ERROR)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

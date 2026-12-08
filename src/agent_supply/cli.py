"""Command-line interface and exit-code contract."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from typing import Any

from . import __version__
from .audit import audit_manifest
from .crypto import (
    SignatureFormatError,
    SigningError,
    sign_manifest,
    verify_manifest,
)
from .models import AuditReport
from .parse import ManifestError, load_manifest

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-supply",
        description=(
            "Audit AI-agent skill manifests and verify HMAC signatures. "
            "Static checks only: no runtime interception or network access."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    audit_parser = subparsers.add_parser(
        "audit",
        help="audit declared permissions and supply-chain metadata",
        description="Audit a JSON/YAML skill manifest.",
    )
    audit_parser.add_argument("manifest", help="path to manifest.json or manifest.yaml")
    audit_parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="emit machine-readable JSON",
    )

    sign_parser = subparsers.add_parser(
        "sign",
        help="create a .skill.sig HMAC signature",
        description="Sign the exact bytes of a validated manifest.",
    )
    sign_parser.add_argument("manifest", help="path to manifest.json or manifest.yaml")
    sign_parser.add_argument("--key", required=True, help="shared HMAC secret")
    sign_parser.add_argument(
        "--sig",
        default=None,
        help="signature output path (default: <manifest>.skill.sig)",
    )
    sign_parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="emit machine-readable JSON",
    )

    verify_parser = subparsers.add_parser(
        "verify",
        help="verify a manifest against a .skill.sig signature",
        description="Verify exact manifest bytes and a stored HMAC signature.",
    )
    verify_parser.add_argument("manifest", help="path to manifest.json or manifest.yaml")
    verify_parser.add_argument("--sig", required=True, help="path to the .skill.sig file")
    verify_parser.add_argument("--key", required=True, help="shared HMAC secret")
    verify_parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="emit machine-readable JSON",
    )

    return parser


def _print_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))


def _emit_error(command: str, json_output: bool, exc: Exception) -> int:
    if json_output:
        _print_json(
            {
                "command": command,
                "ok": False,
                "exit_code": EXIT_ERROR,
                "error": {
                    "type": type(exc).__name__,
                    "message": str(exc),
                },
            }
        )
    else:
        print(f"ERROR: {exc}", file=sys.stderr)
    return EXIT_ERROR


def _format_audit(report: AuditReport, manifest_path: str) -> str:
    manifest = report.manifest
    summary = report.summary()
    lines = [
        f"Audit: {manifest.name}@{manifest.version} ({manifest_path})",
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


def _cmd_audit(manifest_path: str, json_output: bool) -> int:
    manifest = load_manifest(manifest_path)
    report = audit_manifest(manifest)
    if json_output:
        _print_json(
            {
                "command": "audit",
                "manifest_path": manifest_path,
                **report.to_dict(),
                "exit_code": report.exit_code,
            }
        )
    else:
        print(_format_audit(report, manifest_path))
    return report.exit_code


def _cmd_sign(manifest_path: str, key: str, sig_path: str | None, json_output: bool) -> int:
    result = sign_manifest(manifest_path, key, sig_path)
    if json_output:
        _print_json(
            {
                "command": "sign",
                "ok": True,
                **result.to_dict(),
            }
        )
    else:
        print(f"Signed: {result.manifest_path}")
        print(f"Signature: {result.signature_path}")
        print(f"Digest: {result.signature.digest}")
    return EXIT_OK


def _cmd_verify(
    manifest_path: str,
    signature_path: str,
    key: str,
    json_output: bool,
) -> int:
    result = verify_manifest(manifest_path, signature_path, key)
    if json_output:
        _print_json(
            {
                "command": "verify",
                "ok": result.valid,
                "manifest_path": manifest_path,
                "signature_file": signature_path,
                **result.to_dict(),
                "exit_code": EXIT_OK if result.valid else EXIT_FINDINGS,
            }
        )
    elif result.valid:
        print(f"OK: signature matches {manifest_path}")
    else:
        print(f"FAILED: {result.reason}")
    return EXIT_OK if result.valid else EXIT_FINDINGS


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_ERROR

    command: str = args.command
    json_output: bool = args.json_output
    try:
        if command == "audit":
            return _cmd_audit(args.manifest, json_output)
        if command == "sign":
            return _cmd_sign(args.manifest, args.key, args.sig, json_output)
        return _cmd_verify(args.manifest, args.sig, args.key, json_output)
    except (ManifestError, SignatureFormatError, SigningError, OSError) as exc:
        return _emit_error(command, json_output, exc)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

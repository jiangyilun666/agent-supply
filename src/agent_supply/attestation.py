"""Unsigned Supply Attestation (``attestationVersion`` 1) for skill audits.

The attestation is a deterministic JSON document::

    {
      "attestationVersion": 1,
      "kind": "agent-supply.skill-audit",
      "issuedAt": "2026-12-17T00:00:00.000Z",
      "skill": {"name": "...", "version": "...", "files": [{"path": "...", "sha256": "..."}]},
      "verdict": "pass" | "fail",
      "summary": {"errors": 0, "warnings": 0, "info": 0},
      "findings": [{"severity": "...", "code": "...", "message": "...", "field": "..."}],
      "attestationDigest": "<64 hex>"
    }

``attestationDigest`` is ``sha256_hex(canonical_json(body))`` where ``body`` is
every field except ``attestationDigest`` and ``canonical_json`` is
``json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))``.

The builder NFC-normalizes strings and replaces control characters (``< 0x20``)
with a space before hashing; the digest itself is computed over the stored body
without further normalization, so any tampering (including sneaking control
characters back in) changes the digest.

**The attestation is unsigned.**  Its digest is what an external guard event or
receipt chain commits to; authenticity has to come from that surrounding signed
evidence, not from this document.
"""

from __future__ import annotations

import json
import re
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ast_audit import PermissionMismatchError, _iter_source_files, audit_skill_dir
from .models import AuditFinding, AuditReport, PayloadError
from .parse import load_manifest
from .util import atomic_write_text, canonical_json, sha256_hex

ATTESTATION_VERSION = 1
ATTESTATION_KIND = "agent-supply.skill-audit"

_ISO_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|z|[+-]\d{2}:\d{2})?")


class AttestationError(PayloadError):
    """Raised when an attestation cannot be built or digested."""


def normalize_attestation_text(value: str) -> str:
    """NFC-normalize ``value`` and replace control characters (``< 0x20``) with spaces."""

    normalized = unicodedata.normalize("NFC", value)
    return "".join(" " if ord(character) < 0x20 else character for character in normalized)


def _normalize_json(value: Any) -> Any:
    if isinstance(value, str):
        return normalize_attestation_text(value)
    if isinstance(value, list):
        return [_normalize_json(item) for item in value]
    if isinstance(value, dict):
        return {
            normalize_attestation_text(key) if isinstance(key, str) else key: _normalize_json(item)
            for key, item in value.items()
        }
    return value


def _parse_issued_at(issued_at: str | datetime | None) -> datetime:
    if issued_at is None:
        return datetime.now(timezone.utc)
    if isinstance(issued_at, datetime):
        moment = issued_at
    elif isinstance(issued_at, str):
        text = issued_at.strip()
        if not text:
            raise AttestationError("issued_at must not be empty")
        match = _ISO_RE.fullmatch(text)
        if match is not None:
            head, fraction, zone = match.groups()
            padded = (fraction or "0")[:6].ljust(6, "0")
            normalized_zone = "+00:00" if zone in (None, "Z", "z") else zone
            text = f"{head}.{padded}{normalized_zone}"
        try:
            moment = datetime.fromisoformat(text)
        except ValueError as exc:
            raise AttestationError(
                f"issued_at is not a valid ISO 8601 timestamp: {issued_at!r}"
            ) from exc
    else:
        raise AttestationError("issued_at must be an ISO 8601 string, a datetime, or None")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def format_issued_at(issued_at: str | datetime | None) -> str:
    """Return the canonical ``YYYY-MM-DDTHH:MM:SS.mmmZ`` UTC form of ``issued_at``."""

    moment = _parse_issued_at(issued_at)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def attestation_digest(attestation: dict[str, Any]) -> str:
    """SHA-256 hex of the canonical JSON body (all fields except ``attestationDigest``)."""

    if not isinstance(attestation, dict):
        raise AttestationError("attestation must be a JSON object")
    body = {key: value for key, value in attestation.items() if key != "attestationDigest"}
    try:
        canonical = canonical_json(body)
    except (TypeError, ValueError) as exc:
        raise AttestationError(f"attestation is not JSON-serializable: {exc}") from exc
    return sha256_hex(canonical.encode("utf-8"))


def _audited_files(root: Path) -> list[dict[str, str]]:
    relative_paths = ["manifest.json"]
    relative_paths.extend(path.relative_to(root).as_posix() for path in _iter_source_files(root))
    entries: list[dict[str, str]] = []
    for relative in sorted(set(relative_paths)):
        path = root / relative
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise AttestationError(f"cannot read audited file {relative}: {exc}") from exc
        entries.append({"path": normalize_attestation_text(relative), "sha256": sha256_hex(raw)})
    return entries


def _finding_dicts(findings: tuple[AuditFinding, ...]) -> list[dict[str, str]]:
    return [
        {
            "severity": finding.severity,
            "code": finding.code,
            "message": finding.message,
            "field": finding.field,
        }
        for finding in findings
    ]


def build_supply_attestation(
    skill_path: str | Path, issued_at: str | datetime | None = None
) -> dict[str, Any]:
    """Audit ``skill_path`` and return an unsigned Supply Attestation (version 1).

    A permission mismatch (``PermissionMismatchError``) is not raised: its report
    becomes a ``fail`` verdict with the mismatch findings included.  Other audit
    errors (missing or malformed manifest, unparsable source, unreadable files)
    propagate as their normal exception types.
    """

    root = Path(skill_path)
    issued = format_issued_at(issued_at)
    try:
        report: AuditReport = audit_skill_dir(root)
    except PermissionMismatchError as exc:
        report = exc.report
    manifest = load_manifest(root / "manifest.json")
    summary = report.summary()
    body: dict[str, Any] = {
        "attestationVersion": ATTESTATION_VERSION,
        "kind": ATTESTATION_KIND,
        "issuedAt": issued,
        "skill": {
            "name": manifest.name,
            "version": manifest.version,
            "files": _audited_files(root),
        },
        "verdict": "pass" if not report.errors else "fail",
        "summary": {
            "errors": summary["errors"],
            "warnings": summary["warnings"],
            "info": summary["info"],
        },
        "findings": _finding_dicts(report.findings),
    }
    body = _normalize_json(body)
    attestation: dict[str, Any] = dict(body)
    attestation["attestationDigest"] = attestation_digest(body)
    return attestation


def write_attestation(attestation: dict[str, Any], path: str | Path) -> Path:
    """Write an attestation as pretty, sorted JSON (the digest is over canonical JSON)."""

    text = json.dumps(attestation, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    try:
        return atomic_write_text(path, text)
    except OSError as exc:
        raise AttestationError(f"cannot write attestation {path}: {exc}") from exc


__all__ = [
    "ATTESTATION_KIND",
    "ATTESTATION_VERSION",
    "AttestationError",
    "attestation_digest",
    "build_supply_attestation",
    "format_issued_at",
    "normalize_attestation_text",
    "write_attestation",
]

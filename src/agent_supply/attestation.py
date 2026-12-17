"""Supply Attestation (``attestationVersion`` 1), optionally Ed25519-signed.

The attestation is a deterministic JSON document::

    {
      "attestationVersion": 1,
      "kind": "agent-supply.skill-audit",
      "issuedAt": "2026-12-17T00:00:00.000Z",
      "skill": {"name": "...", "version": "...", "files": [{"path": "...", "sha256": "..."}]},
      "verdict": "pass" | "fail",
      "summary": {"errors": 0, "warnings": 0, "info": 0},
      "findings": [{"severity": "...", "code": "...", "message": "...", "field": "..."}],
      "attestationDigest": "<64 hex>",
      "signature": {"alg": "Ed25519", "keyId": "<key_id>", "value": "<base64url>"}
    }

``signature`` is optional.  ``attestationDigest`` is
``sha256_hex(canonical_json(body))`` where ``body`` is every field except
``attestationDigest`` **and** ``signature``; signing therefore never changes the
digest / supply digest / evidence id.  ``canonical_json`` is
``json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))``.

When signed, the Ed25519 signature covers the UTF-8 bytes of
``"agent-supply-v1:attestation:" + attestationDigest`` and ``value`` is the
unpadded base64url encoding of the 64-byte signature.  Keys use the existing
agent-supply JSON key files (``keygen``).  Ed25519 here is the repository's
reference implementation: **not constant-time, not production-grade crypto**;
use cosign/HSM-backed keys for real deployments.

The builder NFC-normalizes strings and replaces control characters (``< 0x20``)
with a space before hashing; the digest itself is computed over the stored body
without further normalization, so any tampering (including sneaking control
characters back in) changes the digest.

A signature proves possession of the private key whose public half the verifier
pinned, and that the signed digest matches this body.  It does **not** prove
that the audit result is honest or complete, and an unsigned attestation is
still accepted by the builder (verification reports it as unsigned/invalid).
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ast_audit import PermissionMismatchError, _iter_source_files, audit_skill_dir
from .ed25519 import SIGNATURE_SIZE
from .ed25519 import sign as _ed25519_sign
from .ed25519 import verify as _ed25519_verify
from .keys import load_private_key, load_public_key
from .models import AuditFinding, AuditReport, PayloadError
from .parse import load_manifest
from .util import (
    DuplicateKeyError,
    EncodingError,
    atomic_write_text,
    b64url_decode,
    b64url_encode,
    canonical_json,
    loads_strict,
    sha256_hex,
)

ATTESTATION_VERSION = 1
ATTESTATION_KIND = "agent-supply.skill-audit"
ATTESTATION_SIGNATURE_ALG = "Ed25519"
ATTESTATION_SIGNING_PREFIX = "agent-supply-v1:attestation:"

_ISO_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|z|[+-]\d{2}:\d{2})?")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")
_SIGNATURE_FIELDS = frozenset({"alg", "keyId", "value"})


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
    """SHA-256 hex of the canonical JSON body.

    The body is every field except ``attestationDigest`` and ``signature``.
    """

    if not isinstance(attestation, dict):
        raise AttestationError("attestation must be a JSON object")
    body = {
        key: value
        for key, value in attestation.items()
        if key not in {"attestationDigest", "signature"}
    }
    try:
        canonical = canonical_json(body)
    except (TypeError, ValueError) as exc:
        raise AttestationError(f"attestation is not JSON-serializable: {exc}") from exc
    return sha256_hex(canonical.encode("utf-8"))


def _signing_message_for_digest(digest: str) -> bytes:
    return (ATTESTATION_SIGNING_PREFIX + digest).encode("utf-8")


def attestation_signing_message(attestation: dict[str, Any]) -> bytes:
    """Return the domain-separated UTF-8 bytes signed for ``attestation``."""

    return _signing_message_for_digest(attestation_digest(attestation))


def load_attestation(path: str | Path) -> dict[str, Any]:
    """Load an attestation JSON file (strict JSON: duplicate keys are rejected)."""

    attestation_path = Path(path)
    try:
        raw = attestation_path.read_bytes()
    except OSError as exc:
        raise AttestationError(f"cannot read attestation {attestation_path}: {exc}") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AttestationError(f"attestation is not valid UTF-8: {attestation_path}") from exc
    try:
        data = loads_strict(text)
    except DuplicateKeyError as exc:
        raise AttestationError(f"{attestation_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise AttestationError(
            f"{attestation_path}: invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    if not isinstance(data, dict):
        raise AttestationError(f"{attestation_path}: attestation root must be a JSON object")
    return data


def sign_supply_attestation(
    attestation: dict[str, Any], private_key_path: str | Path
) -> dict[str, Any]:
    """Return a signed copy of ``attestation``; the input mapping is not mutated.

    The signature is an Ed25519 signature over
    ``"agent-supply-v1:attestation:" + attestationDigest`` stored as a top-level
    ``signature`` member ``{alg, keyId, value}``.  The digest is computed over
    the body excluding both ``attestationDigest`` and ``signature``, so signing
    does not change it.  If the input carries an ``attestationDigest`` it must
    match the body; a missing one is filled in on the returned copy.
    """

    if not isinstance(attestation, dict):
        raise AttestationError("attestation must be a JSON object")
    digest = attestation_digest(attestation)
    if "attestationDigest" in attestation and attestation["attestationDigest"] != digest:
        raise AttestationError("attestationDigest does not match the attestation body")
    key = load_private_key(private_key_path)
    signature = _ed25519_sign(key.seed, _signing_message_for_digest(digest))
    signed: dict[str, Any] = dict(attestation)
    signed["attestationDigest"] = digest
    signed["signature"] = {
        "alg": ATTESTATION_SIGNATURE_ALG,
        "keyId": key.key_id,
        "value": b64url_encode(signature),
    }
    return signed


@dataclass(frozen=True)
class AttestationVerificationResult:
    """Outcome of checking an attestation digest and Ed25519 signature.

    ``signed`` is True when the attestation carries a well-formed Ed25519
    signature member; ``valid`` is True only when the digest matches the body
    and that signature verifies under the supplied public key.
    """

    valid: bool
    signed: bool
    reason: str
    digest: str
    key_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "signed": self.signed,
            "reason": self.reason,
            "digest": self.digest,
            "key_id": self.key_id,
        }


def verify_supply_attestation(
    attestation: dict[str, Any], public_key_path: str | Path
) -> AttestationVerificationResult:
    """Verify an attestation's digest and optional Ed25519 signature.

    Returns a result with ``valid=False`` for a tampered digest, a bad or
    wrong-key signature, or an unsigned attestation (``signed=False`` with a
    reason that says so).  Malformed key files raise :class:`KeyFileError`;
    non-object attestations raise :class:`AttestationError`.
    """

    if not isinstance(attestation, dict):
        raise AttestationError("attestation must be a JSON object")
    digest = attestation_digest(attestation)
    stored = attestation.get("attestationDigest")
    digest_ok = isinstance(stored, str) and _DIGEST_RE.fullmatch(stored) is not None
    digest_ok = digest_ok and stored == digest
    key = load_public_key(public_key_path)

    def make_result(
        valid: bool, signed: bool, reason: str, key_id: str | None = None
    ) -> AttestationVerificationResult:
        return AttestationVerificationResult(
            valid=valid, signed=signed, reason=reason, digest=digest, key_id=key_id
        )

    signature = attestation.get("signature")
    if signature is None:
        if digest_ok:
            return make_result(
                False,
                False,
                "attestation is unsigned (no signature member); its digest is "
                "self-consistent but unauthenticated",
            )
        return make_result(
            False,
            False,
            "attestation is unsigned (no signature member) and its attestationDigest "
            "does not match the body",
        )
    if not isinstance(signature, dict):
        return make_result(False, False, "invalid signature member: expected an object")
    key_id_value = signature.get("keyId")
    claimed_key_id = key_id_value if isinstance(key_id_value, str) else None
    structure_problems: list[str] = []
    if set(signature) != _SIGNATURE_FIELDS:
        structure_problems.append("signature member must contain exactly alg, keyId and value")
    if signature.get("alg") != ATTESTATION_SIGNATURE_ALG:
        structure_problems.append(
            f"unsupported signature algorithm: {signature.get('alg')!r} "
            f"(expected {ATTESTATION_SIGNATURE_ALG!r})"
        )
    if claimed_key_id is None or not claimed_key_id:
        structure_problems.append("signature keyId must be a non-empty string")
    value = signature.get("value")
    signature_bytes: bytes | None = None
    if not isinstance(value, str) or not value:
        structure_problems.append("signature value must be a non-empty base64url string")
    else:
        try:
            signature_bytes = b64url_decode(value)
        except EncodingError:
            structure_problems.append("signature value is not valid unpadded base64url")
        else:
            if len(signature_bytes) != SIGNATURE_SIZE:
                structure_problems.append(f"signature value must decode to {SIGNATURE_SIZE} bytes")
    if structure_problems:
        if not digest_ok:
            structure_problems.append("attestationDigest does not match the attestation body")
        return make_result(False, False, "; ".join(structure_problems), claimed_key_id)

    signature_problems: list[str] = []
    if claimed_key_id != key.key_id:
        signature_problems.append(
            f"signature keyId {claimed_key_id!r} does not match the supplied public key "
            f"({key.key_id!r})"
        )
    if not digest_ok:
        signature_problems.append("attestationDigest does not match the attestation body")
    if isinstance(stored, str) and _DIGEST_RE.fullmatch(stored) and not signature_problems:
        message = _signing_message_for_digest(stored)
        if signature_bytes is None or not _ed25519_verify(key.public_key, message, signature_bytes):
            signature_problems.append("Ed25519 signature verification failed")
    valid = not signature_problems
    reason = (
        "attestation digest and Ed25519 signature verified"
        if valid
        else "; ".join(signature_problems)
    )
    return make_result(valid, True, reason, claimed_key_id)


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
    "ATTESTATION_SIGNATURE_ALG",
    "ATTESTATION_SIGNING_PREFIX",
    "ATTESTATION_VERSION",
    "AttestationError",
    "AttestationVerificationResult",
    "attestation_digest",
    "attestation_signing_message",
    "build_supply_attestation",
    "format_issued_at",
    "load_attestation",
    "normalize_attestation_text",
    "sign_supply_attestation",
    "verify_supply_attestation",
    "write_attestation",
]

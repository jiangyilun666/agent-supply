"""Minimal symmetric signing and verification.

This is a mock/symmetric implementation for supply-chain metadata, not a
replacement for Sigstore or Ed25519.  The HMAC key is shared between the
publisher and verifier, so the security model is "both sides already trust
each other with the key".  The signature covers the exact manifest bytes on
disk; any whitespace or byte change invalidates it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import SkillManifest, compute_manifest_digest
from .parse import ManifestError, parse_manifest_bytes

SIGNATURE_VERSION = 1
SIGNATURE_ALGORITHM = "hmac-sha256"
_HEX_RE = re.compile(r"[0-9a-fA-F]{64}\Z")
_SIGNATURE_FIELDS = frozenset({"version", "algorithm", "digest", "signature"})


class SignatureFormatError(ValueError):
    """The signature file is missing, malformed, or unsupported."""


class SigningError(ValueError):
    """A manifest or key cannot be signed/verified for a local reason."""


class _DuplicateKeyError(ValueError):
    pass


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKeyError(f"duplicate key: {key!r}")
        result[key] = value
    return result


def _key_bytes(key: str) -> bytes:
    if not isinstance(key, str):
        raise SigningError("key must be a string")
    if not key:
        raise SigningError("key must not be empty")
    return key.encode("utf-8")


def _validate_hex(value: Any, field: str, source: str) -> str:
    if not isinstance(value, str) or not _HEX_RE.fullmatch(value):
        raise SignatureFormatError(f"{source}: {field} must be a 64-character hexadecimal value")
    return value.lower()


@dataclass(frozen=True)
class Signature:
    digest: str
    signature: str
    version: int = SIGNATURE_VERSION
    algorithm: str = SIGNATURE_ALGORITHM

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "algorithm": self.algorithm,
            "digest": self.digest,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: Any, *, source: str = "<memory>") -> Signature:
        if not isinstance(data, Mapping):
            raise SignatureFormatError(f"{source}: signature root must be an object")
        for key in data:
            if not isinstance(key, str):
                raise SignatureFormatError(f"{source}: signature keys must be strings")
        unknown = sorted(set(data) - _SIGNATURE_FIELDS)
        if unknown:
            raise SignatureFormatError(
                f"{source}: unknown signature field(s): {', '.join(unknown)}"
            )
        missing = sorted(_SIGNATURE_FIELDS - set(data))
        if missing:
            raise SignatureFormatError(
                f"{source}: missing signature field(s): {', '.join(missing)}"
            )
        version = data["version"]
        if type(version) is not int or version != SIGNATURE_VERSION:
            raise SignatureFormatError(f"{source}: unsupported signature version: {version!r}")
        algorithm = data["algorithm"]
        if algorithm != SIGNATURE_ALGORITHM:
            raise SignatureFormatError(f"{source}: unsupported signature algorithm: {algorithm!r}")
        return cls(
            digest=_validate_hex(data["digest"], "digest", source),
            signature=_validate_hex(data["signature"], "signature", source),
            version=version,
            algorithm=algorithm,
        )


@dataclass(frozen=True)
class SigningResult:
    manifest_path: Path
    signature_path: Path
    signature: Signature

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest": str(self.manifest_path),
            "signature_file": str(self.signature_path),
            **self.signature.to_dict(),
        }


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    reason: str
    digest: str
    declared_digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "match": self.valid,
            "reason": self.reason,
            "digest": self.digest,
            "declared_digest": self.declared_digest,
        }


def create_signature(data: bytes, key: str) -> Signature:
    """HMAC-SHA256 sign an exact manifest byte string."""

    if not isinstance(data, bytes):
        raise SigningError("manifest payload must be bytes")
    key_bytes = _key_bytes(key)
    return Signature(
        digest=hashlib.sha256(data).hexdigest(),
        signature=hmac.new(key_bytes, data, hashlib.sha256).hexdigest(),
    )


def verify_signature(data: bytes, signature: Signature, key: str) -> bool:
    """Constant-time comparison of digest and HMAC."""

    expected = create_signature(data, key)
    digest_ok = hmac.compare_digest(expected.digest, signature.digest)
    mac_ok = hmac.compare_digest(expected.signature, signature.signature)
    return digest_ok and mac_ok


def load_signature(path: str | Path) -> Signature:
    signature_path = Path(path)
    try:
        raw = signature_path.read_bytes()
    except OSError as exc:
        raise SignatureFormatError(f"cannot read signature {signature_path}: {exc}") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SignatureFormatError(f"{signature_path}: signature is not valid UTF-8") from exc
    try:
        data = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except _DuplicateKeyError as exc:
        raise SignatureFormatError(f"{signature_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SignatureFormatError(
            f"{signature_path}: invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    return Signature.from_dict(data, source=str(signature_path))


def write_signature(path: str | Path, signature: Signature) -> Path:
    signature_path = Path(path)
    payload = json.dumps(
        signature.to_dict(),
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )
    try:
        signature_path.write_text(payload + "\n", encoding="utf-8")
    except OSError as exc:
        raise SigningError(f"cannot write signature {signature_path}: {exc}") from exc
    return signature_path


def default_signature_path(manifest_path: str | Path) -> Path:
    manifest = Path(manifest_path)
    return manifest.with_name(manifest.name + ".skill.sig")


def _read_manifest_bytes(path: str | Path) -> bytes:
    manifest_path = Path(path)
    try:
        return manifest_path.read_bytes()
    except OSError as exc:
        raise ManifestError(f"cannot read manifest {manifest_path}: {exc}") from exc


def _check_declared_digest(manifest: SkillManifest, *, source: str) -> None:
    if manifest.digest is None:
        return
    actual = compute_manifest_digest(manifest)
    if not hmac.compare_digest(manifest.digest, actual):
        raise SigningError(
            f"{source}: refusing to act on a manifest whose declared digest "
            "does not match its canonical content"
        )


def sign_manifest(
    manifest_path: str | Path,
    key: str,
    signature_path: str | Path | None = None,
) -> SigningResult:
    """Validate a manifest, sign its exact bytes, and write ``.skill.sig``."""

    raw = _read_manifest_bytes(manifest_path)
    manifest = parse_manifest_bytes(raw, source=str(manifest_path))
    _check_declared_digest(manifest, source=str(manifest_path))
    signature = create_signature(raw, key)
    target = (
        Path(signature_path)
        if signature_path is not None
        else default_signature_path(manifest_path)
    )
    write_signature(target, signature)
    return SigningResult(
        manifest_path=Path(manifest_path),
        signature_path=target,
        signature=signature,
    )


def verify_manifest(
    manifest_path: str | Path,
    signature_path: str | Path,
    key: str,
) -> VerificationResult:
    """Verify exact manifest bytes, the HMAC, and any declared digest."""

    raw = _read_manifest_bytes(manifest_path)
    manifest = parse_manifest_bytes(raw, source=str(manifest_path))
    signature = load_signature(signature_path)
    expected = create_signature(raw, key)

    digest_ok = hmac.compare_digest(expected.digest, signature.digest)
    mac_ok = hmac.compare_digest(expected.signature, signature.signature)
    declared_ok = manifest.digest is None or hmac.compare_digest(
        manifest.digest, compute_manifest_digest(manifest)
    )

    if not digest_ok:
        reason = "manifest bytes do not match the signature digest"
    elif not mac_ok:
        reason = "HMAC signature does not match the manifest and key"
    elif not declared_ok:
        reason = "declared manifest digest does not match canonical content"
    else:
        reason = "signature matches"

    return VerificationResult(
        valid=digest_ok and mac_ok and declared_ok,
        reason=reason,
        digest=expected.digest,
        declared_digest=manifest.digest,
    )

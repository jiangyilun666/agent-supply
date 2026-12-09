"""Ed25519 signature envelopes for manifests, MCP descriptors, and any signed payload."""

from __future__ import annotations

import contextlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .ed25519 import PUBLIC_KEY_SIZE, SIGNATURE_SIZE
from .ed25519 import verify as ed25519_verify
from .keys import PrivateKey, PublicKey, load_private_key, load_public_key
from .models import PayloadError, SkillManifest, compute_manifest_digest
from .parse import Payload, parse_payload_bytes, payload_type_of
from .transparency import AppendResult, TransparencyLog
from .util import (
    DuplicateKeyError,
    EncodingError,
    atomic_write_bytes,
    b64url_decode,
    b64url_encode,
    loads_strict,
    sha256_digest,
    sha256_hex,
)

SIGNATURE_VERSION = 1
SIGNATURE_ALGORITHM = "ed25519"
PAYLOAD_TYPES = frozenset({"manifest", "mcp"})
_ENVELOPE_FIELDS = frozenset(
    {
        "version",
        "algorithm",
        "key_id",
        "public_key",
        "digest",
        "signature",
        "payload_type",
    }
)


class SignatureFormatError(PayloadError):
    """The signature file is missing, malformed, or unsupported."""


class SigningError(ValueError):
    """The payload cannot be signed or verified locally."""


@dataclass(frozen=True)
class SignatureEnvelope:
    key_id: str
    public_key: bytes
    digest: str
    signature: bytes
    payload_type: str
    version: int = SIGNATURE_VERSION
    algorithm: str = SIGNATURE_ALGORITHM

    def __post_init__(self) -> None:
        if self.version != SIGNATURE_VERSION:
            raise SignatureFormatError("unsupported signature version")
        if self.algorithm != SIGNATURE_ALGORITHM:
            raise SignatureFormatError("unsupported signature algorithm")
        if self.payload_type not in PAYLOAD_TYPES:
            raise SignatureFormatError("unsupported payload_type")
        _require_digest(self.key_id, "key_id")
        _require_digest(self.digest, "digest")
        if len(self.public_key) != PUBLIC_KEY_SIZE:
            raise SignatureFormatError("public key must be 32 bytes")
        if len(self.signature) != SIGNATURE_SIZE:
            raise SignatureFormatError("signature must be 64 bytes")
        expected_key_id = "sha256:" + sha256_hex(self.public_key)
        if self.key_id != expected_key_id:
            raise SignatureFormatError("key_id does not match the embedded public key")

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "public_key": b64url_encode(self.public_key),
            "digest": self.digest,
            "signature": b64url_encode(self.signature),
            "payload_type": self.payload_type,
        }

    @classmethod
    def from_dict(cls, data: Any, *, source: str = "<memory>") -> SignatureEnvelope:
        if not isinstance(data, Mapping):
            raise SignatureFormatError(f"{source}: signature root must be an object")
        for key in data:
            if not isinstance(key, str):
                raise SignatureFormatError(f"{source}: signature keys must be strings")
        unknown = sorted(set(data) - _ENVELOPE_FIELDS)
        missing = sorted(_ENVELOPE_FIELDS - set(data))
        if unknown or missing:
            raise SignatureFormatError(f"{source}: signature has missing or unknown fields")
        if type(data["version"]) is not int or data["version"] != SIGNATURE_VERSION:
            raise SignatureFormatError(f"{source}: unsupported signature version")
        if data["algorithm"] != SIGNATURE_ALGORITHM:
            raise SignatureFormatError(f"{source}: unsupported signature algorithm")
        try:
            public_key = b64url_decode(data["public_key"])
        except EncodingError as exc:
            raise SignatureFormatError(f"{source}: invalid public_key: {exc}") from exc
        try:
            signature = b64url_decode(data["signature"])
        except EncodingError as exc:
            raise SignatureFormatError(f"{source}: invalid signature: {exc}") from exc
        if len(public_key) != PUBLIC_KEY_SIZE:
            raise SignatureFormatError(f"{source}: public key must be 32 bytes")
        if len(signature) != SIGNATURE_SIZE:
            raise SignatureFormatError(f"{source}: signature must be 64 bytes")
        payload_type = data["payload_type"]
        if not isinstance(payload_type, str) or payload_type not in PAYLOAD_TYPES:
            raise SignatureFormatError(f"{source}: unsupported payload_type")
        return cls(
            key_id=_require_digest(data["key_id"], "key_id", source),
            public_key=public_key,
            digest=_require_digest(data["digest"], "digest", source),
            signature=signature,
            payload_type=payload_type,
            version=data["version"],
            algorithm=data["algorithm"],
        )


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    reason: str
    digest: str
    key_id: str
    payload_type: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "match": self.valid,
            "reason": self.reason,
            "digest": self.digest,
            "key_id": self.key_id,
            "payload_type": self.payload_type,
        }


@dataclass(frozen=True)
class SigningResult:
    payload_path: Path
    signature_path: Path
    envelope: SignatureEnvelope
    log: AppendResult

    def to_dict(self) -> dict[str, Any]:
        return {
            "payload": str(self.payload_path),
            "signature_file": str(self.signature_path),
            "signature": self.envelope.to_dict(),
            "log": self.log.to_dict(),
        }


def _require_digest(value: Any, label: str, source: str = "<memory>") -> str:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        raise SignatureFormatError(f"{source}: {label} must use sha256:<hex>")
    hex_part = value[7:]
    if len(hex_part) != 64:
        raise SignatureFormatError(f"{source}: {label} must use sha256:<64 hex>")
    try:
        int(hex_part, 16)
    except ValueError as exc:
        raise SignatureFormatError(f"{source}: {label} must use sha256:<64 hex>") from exc
    return "sha256:" + hex_part.lower()


def create_envelope(data: bytes, private_key: PrivateKey, payload_type: str) -> SignatureEnvelope:
    from .ed25519 import sign as ed25519_sign

    digest = sha256_digest(data)
    return SignatureEnvelope(
        key_id=private_key.key_id,
        public_key=private_key.public_key,
        digest=digest,
        signature=ed25519_sign(private_key.seed, data),
        payload_type=payload_type,
    )


def verify_envelope(
    data: bytes, envelope: SignatureEnvelope, public_key: PublicKey
) -> VerificationResult:
    if envelope.key_id != public_key.key_id:
        return VerificationResult(
            False,
            "signature key_id does not match the supplied public key",
            envelope.digest,
            envelope.key_id,
            envelope.payload_type,
        )
    actual_digest = sha256_digest(data)
    if envelope.digest != actual_digest:
        return VerificationResult(
            False,
            "payload digest does not match the signature",
            actual_digest,
            envelope.key_id,
            envelope.payload_type,
        )
    valid = ed25519_verify(public_key.public_key, data, envelope.signature)
    return VerificationResult(
        valid,
        "signature matches" if valid else "Ed25519 signature does not verify",
        actual_digest,
        envelope.key_id,
        envelope.payload_type,
    )


def default_signature_path(payload_path: str | Path) -> Path:
    payload = Path(payload_path)
    return Path(str(payload) + ".sig")


def serialize_envelope(envelope: SignatureEnvelope) -> bytes:
    return (
        json.dumps(envelope.to_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


def load_signature(path: str | Path) -> SignatureEnvelope:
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
        data = loads_strict(text)
    except DuplicateKeyError as exc:
        raise SignatureFormatError(f"{signature_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SignatureFormatError(
            f"{signature_path}: invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    return SignatureEnvelope.from_dict(data, source=str(signature_path))


def write_signature(path: str | Path, envelope: SignatureEnvelope) -> Path:
    target = Path(path)
    try:
        atomic_write_bytes(target, serialize_envelope(envelope), mode=0o644)
    except OSError as exc:
        raise SigningError(f"cannot write signature {target}: {exc}") from exc
    return target


def sign_payload(
    payload_path: str | Path,
    private_key_path: str | Path,
    *,
    signature_path: str | Path | None = None,
    log_path: str | Path,
    payload_type: str | None = None,
    force: bool = False,
) -> SigningResult:
    """Validate, sign exact bytes, write ``.sig``, and append to the log."""

    payload_file = Path(payload_path)
    target = (
        Path(signature_path) if signature_path is not None else default_signature_path(payload_file)
    )
    if target.exists() and not force:
        raise SigningError(f"refusing to overwrite existing signature: {target}")
    try:
        raw = payload_file.read_bytes()
    except OSError as exc:
        raise SigningError(f"cannot read payload {payload_file}: {exc}") from exc
    payload: Payload = parse_payload_bytes(raw, source=str(payload_file), payload_type=payload_type)
    selected_type = payload_type_of(payload)
    if (
        isinstance(payload, SkillManifest)
        and payload.digest is not None
        and payload.digest != compute_manifest_digest(payload)
    ):
        raise SigningError(
            "refusing to sign a manifest whose declared digest does not match its canonical content"
        )
    private_key = load_private_key(private_key_path)
    envelope = create_envelope(raw, private_key, selected_type)
    encoded_signature = serialize_envelope(envelope)

    backup: bytes | None = None
    if target.exists():
        backup = target.read_bytes()
    try:
        atomic_write_bytes(target, encoded_signature, mode=0o644)
    except OSError as exc:
        raise SigningError(f"cannot write signature {target}: {exc}") from exc

    try:
        log_result = TransparencyLog(log_path).append(
            manifest_digest=sha256_digest(raw),
            signature_digest=sha256_digest(encoded_signature),
            key_id=envelope.key_id,
        )
    except Exception:
        if backup is None:
            target.unlink(missing_ok=True)
        else:
            with contextlib.suppress(OSError):
                atomic_write_bytes(target, backup, mode=0o644)
        raise
    return SigningResult(
        payload_path=payload_file,
        signature_path=target,
        envelope=envelope,
        log=log_result,
    )


def verify_payload(
    payload_path: str | Path,
    signature_path: str | Path,
    public_key_path: str | Path,
    *,
    payload_type: str | None = None,
) -> VerificationResult:
    """Verify exact bytes against a public key and a parsed payload schema."""

    payload_file = Path(payload_path)
    try:
        raw = payload_file.read_bytes()
    except OSError as exc:
        raise SigningError(f"cannot read payload {payload_file}: {exc}") from exc
    envelope = load_signature(signature_path)
    if payload_type is not None and payload_type != envelope.payload_type:
        raise SignatureFormatError("requested payload type does not match the signature envelope")
    payload = parse_payload_bytes(raw, source=str(payload_file), payload_type=envelope.payload_type)
    if (
        isinstance(payload, SkillManifest)
        and payload.digest is not None
        and payload.digest != compute_manifest_digest(payload)
    ):
        return VerificationResult(
            False,
            "declared manifest digest does not match canonical content",
            envelope.digest,
            envelope.key_id,
            envelope.payload_type,
        )
    public_key = load_public_key(public_key_path)
    return verify_envelope(raw, envelope, public_key)


def verify_signature_file(
    data: bytes, signature_path: str | Path, public_key_path: str | Path
) -> VerificationResult:
    envelope = load_signature(signature_path)
    public_key = load_public_key(public_key_path)
    return verify_envelope(data, envelope, public_key)


def signature_digest_for_file(path: str | Path) -> str:
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise SigningError(f"cannot read signature {path}: {exc}") from exc
    return sha256_digest(raw)


__all__ = [
    "SignatureEnvelope",
    "SignatureFormatError",
    "SigningError",
    "SigningResult",
    "VerificationResult",
    "create_envelope",
    "default_signature_path",
    "load_signature",
    "serialize_envelope",
    "sign_payload",
    "verify_envelope",
    "verify_payload",
]

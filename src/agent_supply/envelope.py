"""Ed25519 signature envelopes with mandatory publisher DID binding."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .ed25519 import PUBLIC_KEY_SIZE, SIGNATURE_SIZE
from .ed25519 import verify as ed25519_verify
from .identity import PublisherIdentityError, validate_publisher_did
from .keys import PrivateKey, PublicKey
from .models import PayloadError
from .util import (
    DuplicateKeyError,
    EncodingError,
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
        "publisher_did",
    }
)


class SignatureFormatError(PayloadError):
    """The signature file is missing, malformed, or unsupported."""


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


@dataclass(frozen=True)
class SignatureEnvelope:
    key_id: str
    public_key: bytes
    digest: str
    signature: bytes
    payload_type: str
    publisher_did: str
    version: int = SIGNATURE_VERSION
    algorithm: str = SIGNATURE_ALGORITHM

    def __post_init__(self) -> None:
        if type(self.version) is not int or self.version != SIGNATURE_VERSION:
            raise SignatureFormatError("unsupported signature version")
        if self.algorithm != SIGNATURE_ALGORITHM:
            raise SignatureFormatError("unsupported signature algorithm")
        if self.payload_type not in PAYLOAD_TYPES:
            raise SignatureFormatError("unsupported payload_type")
        try:
            validate_publisher_did(self.publisher_did)
        except PublisherIdentityError as exc:
            raise SignatureFormatError(str(exc)) from exc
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
            "publisher_did": self.publisher_did,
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
            publisher_did=data["publisher_did"],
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
    publisher_did: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "match": self.valid,
            "reason": self.reason,
            "digest": self.digest,
            "key_id": self.key_id,
            "payload_type": self.payload_type,
            "publisher_did": self.publisher_did,
        }


def create_envelope(
    data: bytes, private_key: PrivateKey, payload_type: str, publisher_did: str
) -> SignatureEnvelope:
    from .ed25519 import sign as ed25519_sign

    return SignatureEnvelope(
        key_id=private_key.key_id,
        public_key=private_key.public_key,
        digest=sha256_digest(data),
        signature=ed25519_sign(private_key.seed, data),
        payload_type=payload_type,
        publisher_did=publisher_did,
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
            envelope.publisher_did,
        )
    actual_digest = sha256_digest(data)
    if envelope.digest != actual_digest:
        return VerificationResult(
            False,
            "payload digest does not match the signature",
            actual_digest,
            envelope.key_id,
            envelope.payload_type,
            envelope.publisher_did,
        )
    valid = ed25519_verify(public_key.public_key, data, envelope.signature)
    return VerificationResult(
        valid,
        "signature matches" if valid else "Ed25519 signature does not verify",
        actual_digest,
        envelope.key_id,
        envelope.payload_type,
        envelope.publisher_did,
    )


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


__all__ = [
    "PAYLOAD_TYPES",
    "SIGNATURE_ALGORITHM",
    "SIGNATURE_VERSION",
    "SignatureEnvelope",
    "SignatureFormatError",
    "VerificationResult",
    "create_envelope",
    "load_signature",
    "serialize_envelope",
    "verify_envelope",
]

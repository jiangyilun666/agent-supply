"""Sigstore-oriented local Receipt generation and validation.

This module intentionally does **not** implement a Merkle transparency log.
The receipt carries an Ed25519 signature envelope over the artifact and an
explicit ``transparency`` section that points to Rekor as the external log.
Integrating Rekor is a deployment/CI step; local verification checks the
artifact signature, publisher DID, receipt binding, and trust policy.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .envelope import (
    SignatureEnvelope,
    VerificationResult,
    verify_envelope,
)
from .identity import PublisherIdentityError, validate_publisher_did
from .keys import PublicKey, load_public_key
from .trust import TrustPolicy
from .util import (
    DuplicateKeyError,
    atomic_write_text,
    loads_strict,
    sha256_digest,
    utc_timestamp,
)

RECEIPT_VERSION = 1
RECEIPT_KIND = "agent-supply-receipt"
TRANSPARENCY_PROVIDER = "sigstore-rekor"
TRANSPARENCY_LOG_HINT = "Submit this to Sigstore Rekor or a SCITT transparency service"
_RECEIPT_FIELDS = frozenset(
    {
        "version",
        "kind",
        "created_at",
        "payload",
        "signature",
        "transparency",
    }
)
_PAYLOAD_FIELDS = frozenset({"type", "digest", "publisher_did"})
_TRANSPARENCY_FIELDS = frozenset({"provider", "integrated", "note", "transparency_log_hint"})


class ReceiptError(ValueError):
    """Raised when a local receipt is malformed or cannot be read."""


@dataclass(frozen=True)
class Receipt:
    payload_type: str
    payload_digest: str
    publisher_did: str
    created_at: str
    signature: SignatureEnvelope

    def __post_init__(self) -> None:
        if self.signature.payload_type != self.payload_type:
            raise ReceiptError("receipt payload_type does not match signature")
        if self.signature.digest != self.payload_digest:
            raise ReceiptError("receipt payload_digest does not match signature")
        if self.signature.publisher_did != self.publisher_did:
            raise ReceiptError("receipt publisher_did does not match signature")
        try:
            validate_publisher_did(self.publisher_did)
        except PublisherIdentityError as exc:
            raise ReceiptError(str(exc)) from exc
        _require_digest(self.payload_digest)
        if not isinstance(self.created_at, str) or not self.created_at:
            raise ReceiptError("receipt created_at must be a non-empty ISO timestamp")
        try:
            datetime.fromisoformat(self.created_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ReceiptError("receipt created_at must be an ISO timestamp") from exc

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": RECEIPT_VERSION,
            "kind": RECEIPT_KIND,
            "created_at": self.created_at,
            "payload": {
                "type": self.payload_type,
                "digest": self.payload_digest,
                "publisher_did": self.publisher_did,
            },
            "signature": self.signature.to_dict(),
            "transparency": {
                "provider": TRANSPARENCY_PROVIDER,
                "integrated": False,
                "note": (
                    "Publish this receipt and its signature to Sigstore Rekor "
                    "for external transparency."
                ),
                "transparency_log_hint": TRANSPARENCY_LOG_HINT,
            },
        }

    @classmethod
    def from_dict(cls, data: Any, *, source: str = "<memory>") -> Receipt:
        if not isinstance(data, Mapping):
            raise ReceiptError(f"{source}: receipt root must be an object")
        if set(data) != _RECEIPT_FIELDS:
            raise ReceiptError(f"{source}: receipt has missing or unknown fields")
        if type(data["version"]) is not int or data["version"] != RECEIPT_VERSION:
            raise ReceiptError(f"{source}: unsupported receipt version")
        if data["kind"] != RECEIPT_KIND:
            raise ReceiptError(f"{source}: unsupported receipt kind")
        payload = data["payload"]
        if not isinstance(payload, Mapping) or set(payload) != _PAYLOAD_FIELDS:
            raise ReceiptError(f"{source}: receipt payload has missing or unknown fields")
        transparency = data["transparency"]
        if not isinstance(transparency, Mapping) or set(transparency) != _TRANSPARENCY_FIELDS:
            raise ReceiptError(f"{source}: receipt transparency has missing or unknown fields")
        if transparency["provider"] != TRANSPARENCY_PROVIDER:
            raise ReceiptError(f"{source}: unsupported transparency provider")
        if transparency["transparency_log_hint"] != TRANSPARENCY_LOG_HINT:
            raise ReceiptError(f"{source}: invalid transparency_log_hint")
        if transparency["integrated"] is not False:
            raise ReceiptError(f"{source}: integrated Rekor receipts are not produced by this MVP")
        signature = SignatureEnvelope.from_dict(data["signature"], source=source)
        return cls(
            payload_type=payload["type"],
            payload_digest=payload["digest"],
            publisher_did=payload["publisher_did"],
            created_at=data["created_at"],
            signature=signature,
        )


@dataclass(frozen=True)
class ReceiptVerificationResult:
    valid: bool
    reason: str
    receipt: Receipt
    signature: VerificationResult

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "reason": self.reason,
            "publisher_did": self.receipt.publisher_did,
            "signature": self.signature.to_dict(),
        }


def _require_digest(value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("sha256:") or len(value) != 71:
        raise ReceiptError("receipt payload_digest must use sha256:<64 hex>")
    try:
        int(value[7:], 16)
    except ValueError as exc:
        raise ReceiptError("receipt payload_digest must use sha256:<64 hex>") from exc
    return value


def build_receipt(
    data: bytes,
    envelope: SignatureEnvelope,
    *,
    created_at: str | None = None,
) -> Receipt:
    return Receipt(
        payload_type=envelope.payload_type,
        payload_digest=sha256_digest(data),
        publisher_did=envelope.publisher_did,
        created_at=created_at or utc_timestamp(),
        signature=envelope,
    )


def default_receipt_path(payload_path: str | Path) -> Path:
    return Path(str(payload_path) + ".receipt.json")


def serialize_receipt(receipt: Receipt) -> bytes:
    return (
        json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


def write_receipt(path: str | Path, receipt: Receipt) -> Path:
    target = Path(path)
    try:
        atomic_write_text(target, serialize_receipt(receipt).decode("utf-8"), mode=0o644)
    except OSError as exc:
        raise ReceiptError(f"cannot write receipt {target}: {exc}") from exc
    return target


def load_receipt(path: str | Path) -> Receipt:
    receipt_path = Path(path)
    try:
        raw = receipt_path.read_bytes()
    except OSError as exc:
        raise ReceiptError(f"cannot read receipt {receipt_path}: {exc}") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ReceiptError(f"{receipt_path}: receipt is not valid UTF-8") from exc
    try:
        data = loads_strict(text)
    except DuplicateKeyError as exc:
        raise ReceiptError(f"{receipt_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ReceiptError(
            f"{receipt_path}: invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    return Receipt.from_dict(data, source=str(receipt_path))


def verify_receipt_local(
    receipt: Receipt,
    data: bytes,
    public_key: PublicKey,
    policy: TrustPolicy,
) -> ReceiptVerificationResult:
    if policy.expired():
        signature = verify_envelope(data, receipt.signature, public_key)
        return ReceiptVerificationResult(
            False,
            "trust policy has expired",
            receipt,
            signature,
        )
    if not policy.allows(receipt.publisher_did):
        signature = verify_envelope(data, receipt.signature, public_key)
        return ReceiptVerificationResult(
            False,
            "publisher DID is not allowed by the trust policy",
            receipt,
            signature,
        )
    actual_digest = sha256_digest(data)
    if receipt.payload_digest != actual_digest:
        signature = verify_envelope(data, receipt.signature, public_key)
        return ReceiptVerificationResult(
            False,
            "receipt payload digest does not match the artifact",
            receipt,
            signature,
        )
    signature = verify_envelope(data, receipt.signature, public_key)
    return ReceiptVerificationResult(
        signature.valid,
        signature.reason,
        receipt,
        signature,
    )


def verify_receipt_file(
    receipt_path: str | Path,
    payload_path: str | Path,
    public_key_path: str | Path,
    policy: TrustPolicy,
) -> ReceiptVerificationResult:
    receipt = load_receipt(receipt_path)
    try:
        data = Path(payload_path).read_bytes()
    except OSError as exc:
        raise ReceiptError(f"cannot read payload {payload_path}: {exc}") from exc
    public_key = load_public_key(public_key_path)
    return verify_receipt_local(receipt, data, public_key, policy)


__all__ = [
    "RECEIPT_KIND",
    "RECEIPT_VERSION",
    "TRANSPARENCY_LOG_HINT",
    "TRANSPARENCY_PROVIDER",
    "Receipt",
    "ReceiptError",
    "ReceiptVerificationResult",
    "build_receipt",
    "default_receipt_path",
    "load_receipt",
    "serialize_receipt",
    "verify_receipt_file",
    "verify_receipt_local",
    "write_receipt",
]

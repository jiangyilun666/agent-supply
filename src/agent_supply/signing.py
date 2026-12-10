"""Ed25519 signing orchestration with DID trust policy and local Receipts."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

from .envelope import (
    PAYLOAD_TYPES,
    SignatureEnvelope,
    SignatureFormatError,
    VerificationResult,
    create_envelope,
    load_signature,
    serialize_envelope,
    verify_envelope,
)
from .keys import PublicKey, load_private_key, load_public_key
from .models import SkillManifest, compute_manifest_digest
from .parse import Payload, parse_payload_bytes, payload_type_of
from .receipt import Receipt, build_receipt, default_receipt_path, write_receipt
from .trust import TrustPolicy
from .util import atomic_write_bytes, sha256_digest


class SigningError(ValueError):
    """The payload cannot be signed or verified locally."""


class SigstoreUnavailableError(NotImplementedError):
    """Raised by the Sigstore integration stub."""


@dataclass(frozen=True)
class SigningResult:
    payload_path: Path
    signature_path: Path
    receipt_path: Path
    envelope: SignatureEnvelope
    receipt: Receipt

    def to_dict(self) -> dict[str, Any]:
        return {
            "payload": str(self.payload_path),
            "signature_file": str(self.signature_path),
            "receipt_file": str(self.receipt_path),
            "signature": self.envelope.to_dict(),
            "receipt": self.receipt.to_dict(),
        }


def default_signature_path(payload_path: str | Path) -> Path:
    return Path(str(payload_path) + ".sig")


def write_signature(path: str | Path, envelope: SignatureEnvelope) -> Path:
    target = Path(path)
    try:
        atomic_write_bytes(target, serialize_envelope(envelope), mode=0o644)
    except OSError as exc:
        raise SigningError(f"cannot write signature {target}: {exc}") from exc
    return target


def _read_payload(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise SigningError(f"cannot read payload {path}: {exc}") from exc


def _safe_exists(path: Path) -> bool:
    try:
        return path.exists()
    except OSError:
        return False


def _check_manifest_digest(payload: Payload) -> None:
    if (
        isinstance(payload, SkillManifest)
        and payload.digest is not None
        and payload.digest != compute_manifest_digest(payload)
    ):
        raise SigningError(
            "refusing to sign a manifest whose declared digest does not match its canonical content"
        )


def sign_payload(
    payload_path: str | Path,
    private_key_path: str | Path,
    *,
    signature_path: str | Path | None = None,
    receipt_path: str | Path | None = None,
    payload_type: str | None = None,
    force: bool = False,
) -> SigningResult:
    """Validate, sign exact bytes, write ``.sig`` and a local Receipt."""

    payload_file = Path(payload_path)
    target_signature = (
        Path(signature_path) if signature_path is not None else default_signature_path(payload_file)
    )
    target_receipt = (
        Path(receipt_path) if receipt_path is not None else default_receipt_path(payload_file)
    )
    if not force and _safe_exists(target_signature):
        raise SigningError(f"refusing to overwrite existing signature: {target_signature}")
    if not force and _safe_exists(target_receipt):
        raise SigningError(f"refusing to overwrite existing receipt: {target_receipt}")
    raw = _read_payload(payload_file)
    payload: Payload = parse_payload_bytes(raw, source=str(payload_file), payload_type=payload_type)
    selected_type = payload_type_of(payload)
    _check_manifest_digest(payload)
    private_key = load_private_key(private_key_path)
    envelope = create_envelope(raw, private_key, selected_type, payload.publisher_did)
    receipt = build_receipt(raw, envelope)
    signature_backup = target_signature.read_bytes() if _safe_exists(target_signature) else None
    receipt_backup = target_receipt.read_bytes() if _safe_exists(target_receipt) else None
    try:
        write_signature(target_signature, envelope)
        write_receipt(target_receipt, receipt)
    except BaseException:
        if signature_backup is None:
            with contextlib.suppress(OSError):
                target_signature.unlink(missing_ok=True)
        else:
            with contextlib.suppress(OSError):
                atomic_write_bytes(target_signature, signature_backup, mode=0o644)
        if receipt_backup is None:
            with contextlib.suppress(OSError):
                target_receipt.unlink(missing_ok=True)
        else:
            with contextlib.suppress(OSError):
                atomic_write_bytes(target_receipt, receipt_backup, mode=0o644)
        raise
    return SigningResult(
        payload_path=payload_file,
        signature_path=target_signature,
        receipt_path=target_receipt,
        envelope=envelope,
        receipt=receipt,
    )


def verify_payload(
    payload_path: str | Path,
    signature_path: str | Path,
    public_key_path: str | Path,
    *,
    trust_policy: TrustPolicy,
    payload_type: str | None = None,
) -> VerificationResult:
    """Verify exact bytes, Ed25519 signature, payload DID, and trust policy."""

    payload_file = Path(payload_path)
    try:
        raw = payload_file.read_bytes()
    except OSError as exc:
        raise SigningError(f"cannot read payload {payload_file}: {exc}") from exc
    envelope = load_signature(signature_path)
    if payload_type is not None and payload_type != envelope.payload_type:
        raise SignatureFormatError("requested payload type does not match the signature envelope")
    payload = parse_payload_bytes(raw, source=str(payload_file), payload_type=envelope.payload_type)
    if envelope.publisher_did != payload.publisher_did:
        return VerificationResult(
            False,
            "signature publisher DID does not match the signed payload",
            envelope.digest,
            envelope.key_id,
            envelope.payload_type,
            envelope.publisher_did,
        )
    if trust_policy.expired():
        return VerificationResult(
            False,
            "trust policy has expired",
            envelope.digest,
            envelope.key_id,
            envelope.payload_type,
            envelope.publisher_did,
        )
    if not trust_policy.allows(payload.publisher_did):
        return VerificationResult(
            False,
            "publisher DID is not allowed by the trust policy",
            envelope.digest,
            envelope.key_id,
            envelope.payload_type,
            envelope.publisher_did,
        )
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
            envelope.publisher_did,
        )
    public_key = load_public_key(public_key_path)
    return verify_envelope(raw, envelope, public_key)


def verify_signature_file(
    data: bytes,
    signature_path: str | Path,
    public_key: PublicKey,
    *,
    trust_policy: TrustPolicy,
) -> VerificationResult:
    envelope = load_signature(signature_path)
    if trust_policy.expired():
        return VerificationResult(
            False,
            "trust policy has expired",
            envelope.digest,
            envelope.key_id,
            envelope.payload_type,
            envelope.publisher_did,
        )
    if not trust_policy.allows(envelope.publisher_did):
        return VerificationResult(
            False,
            "publisher DID is not allowed by the trust policy",
            envelope.digest,
            envelope.key_id,
            envelope.payload_type,
            envelope.publisher_did,
        )
    return verify_envelope(data, envelope, public_key)


def signature_digest_for_file(path: str | Path) -> str:
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise SigningError(f"cannot read signature {path}: {exc}") from exc
    return sha256_digest(raw)


def verify_sigstore(*args: object, **kwargs: object) -> NoReturn:
    """Explicit stub: use cosign/Sigstore for production verification."""

    raise SigstoreUnavailableError(
        "Sigstore verification is not implemented in this reference tool. "
        "Use cosign verify-blob / sigstore-python and integrate Rekor externally."
    )


__all__ = [
    "PAYLOAD_TYPES",
    "SigningError",
    "SigningResult",
    "SigstoreUnavailableError",
    "default_signature_path",
    "sign_payload",
    "signature_digest_for_file",
    "verify_payload",
    "verify_signature_file",
    "verify_sigstore",
    "write_signature",
]

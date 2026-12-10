from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from agent_supply.envelope import (
    SignatureFormatError,
    create_envelope,
    load_signature,
    verify_envelope,
)
from agent_supply.keys import load_private_key, load_public_key, write_keypair
from agent_supply.receipt import (
    TRANSPARENCY_LOG_HINT,
    Receipt,
    ReceiptError,
    build_receipt,
    default_receipt_path,
    load_receipt,
    verify_receipt_file,
    verify_receipt_local,
    write_receipt,
)
from agent_supply.signing import (
    SigningError,
    SigstoreUnavailableError,
    default_signature_path,
    sign_payload,
    signature_digest_for_file,
    verify_payload,
    verify_signature_file,
    verify_sigstore,
    write_signature,
)
from agent_supply.trust import TrustPolicy, load_trust_policy


def test_sign_verify_and_receipt(
    tmp_path: Path, payload_writer, manifest_dict, keypair, trust_policy_path
) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path)
    assert result.signature_path == default_signature_path(path)
    assert result.receipt_path == default_receipt_path(path)
    assert result.signature_path.exists() and result.receipt_path.exists()
    assert result.envelope.publisher_did == manifest_dict["publisher_did"]
    policy = load_trust_policy(trust_policy_path)
    verification = verify_payload(
        path, result.signature_path, keypair.public_key_path, trust_policy=policy
    )
    assert verification.valid is True
    receipt_result = verify_receipt_file(result.receipt_path, path, keypair.public_key_path, policy)
    assert receipt_result.valid is True
    assert receipt_result.to_dict()["publisher_did"] == manifest_dict["publisher_did"]


def test_sign_mcp_payload(
    tmp_path: Path, payload_writer, mcp_server_dict, keypair, trust_policy_path
) -> None:
    path = payload_writer(mcp_server_dict, "server.json")
    result = sign_payload(path, keypair.private_key_path)
    policy = load_trust_policy(trust_policy_path)
    assert result.envelope.payload_type == "mcp"
    assert verify_payload(
        path, result.signature_path, keypair.public_key_path, trust_policy=policy
    ).valid


def test_sign_force_and_existing_paths(
    tmp_path: Path, payload_writer, manifest_dict, keypair
) -> None:
    path = payload_writer(manifest_dict)
    first = sign_payload(path, keypair.private_key_path)
    with pytest.raises(SigningError, match="existing signature"):
        sign_payload(path, keypair.private_key_path)
    second = sign_payload(path, keypair.private_key_path, force=True)
    assert second.envelope == first.envelope
    assert second.receipt.created_at


def test_sign_refuses_existing_receipt(
    tmp_path: Path, payload_writer, manifest_dict, keypair
) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path)
    result.signature_path.unlink()
    with pytest.raises(SigningError, match="existing receipt"):
        sign_payload(path, keypair.private_key_path)


def test_sign_stale_digest_and_did(tmp_path: Path, payload_writer, manifest_dict, keypair) -> None:
    manifest_dict["digest"] = "0" * 64
    path = payload_writer(manifest_dict)
    with pytest.raises(SigningError, match="declared digest"):
        sign_payload(path, keypair.private_key_path, force=True)


def test_sign_write_failures_roll_back(
    tmp_path: Path, payload_writer, manifest_dict, keypair
) -> None:
    path = payload_writer(manifest_dict)
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    signature = blocker / "out.sig"
    with pytest.raises(SigningError, match="cannot write signature"):
        sign_payload(
            path,
            keypair.private_key_path,
            signature_path=signature,
            receipt_path=tmp_path / "receipt.json",
        )
    receipt = blocker / "out.receipt.json"
    signature = tmp_path / "sig"
    with pytest.raises(ReceiptError, match="cannot write receipt"):
        sign_payload(
            path,
            keypair.private_key_path,
            signature_path=signature,
            receipt_path=receipt,
        )
    assert not signature.exists()


def test_verify_tampered_wrong_key_and_policy(
    tmp_path: Path, payload_writer, manifest_dict, keypair, trust_policy_path
) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path)
    policy = load_trust_policy(trust_policy_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["description"] = "changed"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert not verify_payload(
        path, result.signature_path, keypair.public_key_path, trust_policy=policy
    ).valid
    other = write_keypair(tmp_path / "other.key")
    assert not verify_payload(
        path, result.signature_path, other.public_key_path, trust_policy=policy
    ).valid
    denying = TrustPolicy(("did:web:other.example",))
    result2 = verify_payload(
        path, result.signature_path, keypair.public_key_path, trust_policy=denying
    )
    assert not result2.valid
    assert "trust policy" in result2.reason


def test_verify_payload_type_mismatch(
    tmp_path: Path, payload_writer, manifest_dict, keypair, trust_policy_path
) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path)
    with pytest.raises(SignatureFormatError, match="payload type"):
        verify_payload(
            path,
            result.signature_path,
            keypair.public_key_path,
            trust_policy=load_trust_policy(trust_policy_path),
            payload_type="mcp",
        )


def test_receipt_payload_mismatch_and_policy(
    tmp_path: Path, payload_writer, manifest_dict, keypair, trust_policy_path
) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path)
    public = load_public_key(keypair.public_key_path)
    policy = load_trust_policy(trust_policy_path)
    changed = path.read_bytes() + b"\n"
    mismatch = verify_receipt_local(result.receipt, changed, public, policy)
    assert not mismatch.valid
    assert "digest" in mismatch.reason
    denied = verify_receipt_local(
        result.receipt, path.read_bytes(), public, TrustPolicy(("did:web:other.example",))
    )
    assert not denied.valid
    assert "trust policy" in denied.reason


def test_receipt_serialization_and_validation(
    tmp_path: Path, payload_writer, manifest_dict, keypair
) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path)
    assert load_receipt(result.receipt_path) == result.receipt
    assert (
        result.receipt.to_dict()["transparency"]["transparency_log_hint"] == TRANSPARENCY_LOG_HINT
    )
    assert Receipt.from_dict(result.receipt.to_dict()) == result.receipt
    with pytest.raises(ReceiptError, match="unknown"):
        Receipt.from_dict({**result.receipt.to_dict(), "extra": 1})
    with pytest.raises(ReceiptError, match="version"):
        Receipt.from_dict({**result.receipt.to_dict(), "version": 2})
    with pytest.raises(ReceiptError, match="kind"):
        Receipt.from_dict({**result.receipt.to_dict(), "kind": "other"})
    with pytest.raises(ReceiptError, match="transparency"):
        Receipt.from_dict(
            {
                **result.receipt.to_dict(),
                "transparency": {"provider": "other", "integrated": False, "note": ""},
            }
        )
    with pytest.raises(ReceiptError, match="payload"):
        Receipt.from_dict(
            {
                **result.receipt.to_dict(),
                "payload": {
                    "type": "manifest",
                    "digest": "sha256:" + "0" * 64,
                    "publisher_did": result.receipt.publisher_did,
                },
            }
        )


def test_receipt_load_errors_and_write_failure(
    tmp_path: Path, keypair, manifest_dict, payload_writer
) -> None:
    with pytest.raises(ReceiptError, match="cannot read"):
        load_receipt(tmp_path / "missing.json")
    path = tmp_path / "bad.receipt.json"
    path.write_bytes(b"\xff")
    with pytest.raises(ReceiptError, match="UTF-8"):
        load_receipt(path)
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(ReceiptError, match="invalid JSON"):
        load_receipt(path)
    path.write_text('{"version":1,"version":2}', encoding="utf-8")
    with pytest.raises(ReceiptError, match="duplicate key"):
        load_receipt(path)
    payload = payload_writer(manifest_dict)
    result = sign_payload(payload, keypair.private_key_path)
    directory = tmp_path / "dir"
    directory.mkdir()
    with pytest.raises(ReceiptError, match="cannot write receipt"):
        write_receipt(directory, result.receipt)
    with pytest.raises(ReceiptError, match="ISO timestamp"):
        build_receipt(payload.read_bytes(), result.envelope, created_at="not-a-time")


def test_receipt_json_tamper(tmp_path: Path, payload_writer, manifest_dict, keypair) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path)
    payload = json.loads(result.receipt_path.read_text(encoding="utf-8"))
    payload["payload"]["digest"] = "sha256:" + "0" * 64
    result.receipt_path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ReceiptError, match="does not match"):
        load_receipt(result.receipt_path)


def test_envelope_and_sigstore_stub(tmp_path: Path, payload_writer, manifest_dict, keypair) -> None:
    path = payload_writer(manifest_dict)
    raw = path.read_bytes()
    envelope = create_envelope(
        raw,
        load_private_key(keypair.private_key_path),
        "manifest",
        manifest_dict["publisher_did"],
    )
    public = load_public_key(keypair.public_key_path)
    assert verify_envelope(raw, envelope, public).valid
    assert verify_envelope(raw + b"\n", envelope, public).valid is False
    assert verify_signature_file(
        raw,
        write_signature(tmp_path / "x.sig", envelope),
        public,
        trust_policy=TrustPolicy((manifest_dict["publisher_did"],)),
    ).valid
    with pytest.raises(SigstoreUnavailableError):
        verify_sigstore()
    with pytest.raises(SignatureFormatError, match="public key"):
        replace(envelope, public_key=b"short")
    with pytest.raises(SignatureFormatError, match="publisher_did"):
        replace(envelope, publisher_did="bad")
    with pytest.raises(SignatureFormatError, match="key_id"):
        replace(envelope, key_id="sha256:" + "0" * 64)
    assert signature_digest_for_file(tmp_path / "x.sig").startswith("sha256:")


def test_signature_load_errors(tmp_path: Path) -> None:
    with pytest.raises(SignatureFormatError, match="cannot read"):
        load_signature(tmp_path / "missing.sig")
    path = tmp_path / "bad.sig"
    path.write_bytes(b"\xff")
    with pytest.raises(SignatureFormatError, match="UTF-8"):
        load_signature(path)
    path.write_text('{"a":1,"a":2}', encoding="utf-8")
    with pytest.raises(SignatureFormatError, match="duplicate key"):
        load_signature(path)


def test_verify_missing_payload_and_signature_digest_error(
    tmp_path: Path, payload_writer, manifest_dict, keypair, trust_policy_path
) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path)
    with pytest.raises(SigningError, match="cannot read payload"):
        verify_payload(
            tmp_path / "missing.json",
            result.signature_path,
            keypair.public_key_path,
            trust_policy=load_trust_policy(trust_policy_path),
        )
    with pytest.raises(SigningError, match="cannot read signature"):
        signature_digest_for_file(tmp_path / "missing.sig")


def test_verify_rejects_envelope_did_mismatch(
    tmp_path: Path, payload_writer, manifest_dict, keypair, trust_policy_path
) -> None:
    path = payload_writer(manifest_dict)
    raw = path.read_bytes()
    envelope = create_envelope(
        raw,
        load_private_key(keypair.private_key_path),
        "manifest",
        "did:web:other.example",
    )
    signature = write_signature(tmp_path / "wrong-did.sig", envelope)
    result = verify_payload(
        path,
        signature,
        keypair.public_key_path,
        trust_policy=load_trust_policy(trust_policy_path),
    )
    assert result.valid is False
    assert "publisher DID" in result.reason


def test_verify_rejects_stale_declared_digest(
    tmp_path: Path, payload_writer, manifest_dict, keypair, trust_policy_path
) -> None:
    manifest_dict["digest"] = "0" * 64
    path = payload_writer(manifest_dict)
    envelope = create_envelope(
        path.read_bytes(),
        load_private_key(keypair.private_key_path),
        "manifest",
        manifest_dict["publisher_did"],
    )
    signature = write_signature(tmp_path / "stale.sig", envelope)
    result = verify_payload(
        path,
        signature,
        keypair.public_key_path,
        trust_policy=load_trust_policy(trust_policy_path),
    )
    assert result.valid is False
    assert "declared manifest digest" in result.reason


def test_verify_signature_file_denied(
    tmp_path: Path, payload_writer, manifest_dict, keypair
) -> None:
    path = payload_writer(manifest_dict)
    envelope = create_envelope(
        path.read_bytes(),
        load_private_key(keypair.private_key_path),
        "manifest",
        manifest_dict["publisher_did"],
    )
    signature = write_signature(tmp_path / "sig", envelope)
    result = verify_signature_file(
        path.read_bytes(),
        signature,
        load_public_key(keypair.public_key_path),
        trust_policy=TrustPolicy(("did:web:other.example",)),
    )
    assert result.valid is False
    assert "trust policy" in result.reason


def test_force_restores_previous_files_on_receipt_failure(
    tmp_path: Path, payload_writer, manifest_dict, keypair, monkeypatch
) -> None:
    import agent_supply.signing as signing_module

    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path)
    signature_bytes = result.signature_path.read_bytes()
    receipt_bytes = result.receipt_path.read_bytes()

    def fail(*args, **kwargs):
        raise ReceiptError("receipt exploded")

    monkeypatch.setattr(signing_module, "write_receipt", fail)
    with pytest.raises(ReceiptError, match="receipt exploded"):
        sign_payload(path, keypair.private_key_path, force=True)
    assert result.signature_path.read_bytes() == signature_bytes
    assert result.receipt_path.read_bytes() == receipt_bytes

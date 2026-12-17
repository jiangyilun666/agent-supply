from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_supply.attestation import (
    ATTESTATION_SIGNATURE_ALG,
    ATTESTATION_SIGNING_PREFIX,
    AttestationError,
    AttestationVerificationResult,
    attestation_digest,
    attestation_signing_message,
    build_supply_attestation,
    load_attestation,
    sign_supply_attestation,
    verify_supply_attestation,
)
from agent_supply.keys import KeyFileError, write_keypair
from agent_supply.util import b64url_decode, b64url_encode

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
FIXED_ISSUED_AT = "2026-12-17T00:00:00.000Z"

# Vector B (contract round 2 §1): fixed TEST-ONLY seed; the same values are
# pinned in the omni-receipt (Node WebCrypto) test suite.
VECTOR_B_SEED_B64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
VECTOR_B_PUBLIC_B64 = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"
VECTOR_B_MESSAGE = (
    "agent-supply-v1:attestation:e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95"
)
VECTOR_B_SIGNATURE_B64 = (
    "BJjebqZOjKWUAKCIFIhgtS9ze3z_9IJSA-ronjwe1OwenLLGIlpmeyZkAmfLHtRfoBzBfx_PBdsNeWQv26PKBg"
)
VECTOR_B_KEY_ID = "sha256:" + hashlib.sha256(b64url_decode(VECTOR_B_PUBLIC_B64)).hexdigest()

VECTOR_A_BODY: dict[str, Any] = {
    "attestationVersion": 1,
    "kind": "agent-supply.skill-audit",
    "issuedAt": "2026-12-17T00:00:00.000Z",
    "skill": {"files": [], "name": "demo-skill", "version": "0.1.0"},
    "verdict": "pass",
    "summary": {"errors": 0, "info": 0, "warnings": 0},
    "findings": [],
}
VECTOR_A_DIGEST = "e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95"


def write_key_files(
    directory: Path,
    *,
    seed_b64: str = VECTOR_B_SEED_B64,
    public_b64: str = VECTOR_B_PUBLIC_B64,
    stem: str = "vector-b",
) -> tuple[Path, Path]:
    public_bytes = b64url_decode(public_b64)
    key_id = "sha256:" + hashlib.sha256(public_bytes).hexdigest()
    directory.mkdir(parents=True, exist_ok=True)
    private_path = directory / f"{stem}.key"
    public_path = directory / f"{stem}.pub"
    private_path.write_text(
        json.dumps(
            {
                "type": "agent-supply-private-key",
                "version": 1,
                "algorithm": "ed25519",
                "key_id": key_id,
                "public_key": public_b64,
                "private_key": seed_b64,
            }
        ),
        encoding="utf-8",
    )
    public_path.write_text(
        json.dumps(
            {
                "type": "agent-supply-public-key",
                "version": 1,
                "algorithm": "ed25519",
                "key_id": key_id,
                "public_key": public_b64,
            }
        ),
        encoding="utf-8",
    )
    return private_path, public_path


def fresh_keypair(tmp_path: Path, name: str = "fresh") -> tuple[Path, Path, str]:
    result = write_keypair(tmp_path / f"{name}.key")
    return result.private_key_path, result.public_key_path, result.private_key.key_id


# ---------------------------------------------------------------------------
# Vector B
# ---------------------------------------------------------------------------


def test_vector_b_signing_matches_pinned_signature(tmp_path: Path) -> None:
    private_path, public_path = write_key_files(tmp_path)
    assert attestation_digest(VECTOR_A_BODY) == VECTOR_A_DIGEST
    assert attestation_signing_message(VECTOR_A_BODY) == VECTOR_B_MESSAGE.encode("utf-8")
    assert ATTESTATION_SIGNING_PREFIX == "agent-supply-v1:attestation:"
    assert ATTESTATION_SIGNATURE_ALG == "Ed25519"

    original = copy.deepcopy(VECTOR_A_BODY)
    signed = sign_supply_attestation(VECTOR_A_BODY, private_path)

    # The input mapping is not mutated.
    assert original == VECTOR_A_BODY
    assert "signature" not in VECTOR_A_BODY
    assert "attestationDigest" not in VECTOR_A_BODY

    assert signed["signature"] == {
        "alg": "Ed25519",
        "keyId": VECTOR_B_KEY_ID,
        "value": VECTOR_B_SIGNATURE_B64,
    }
    assert signed["attestationDigest"] == VECTOR_A_DIGEST
    assert attestation_digest(signed) == VECTOR_A_DIGEST
    assert signed["attestationDigest"] != VECTOR_B_SIGNATURE_B64

    result = verify_supply_attestation(signed, public_path)
    assert isinstance(result, AttestationVerificationResult)
    assert result.valid is True
    assert result.signed is True
    assert result.key_id == VECTOR_B_KEY_ID
    assert result.digest == VECTOR_A_DIGEST
    assert "verified" in result.reason
    assert result.to_dict() == {
        "valid": True,
        "signed": True,
        "reason": result.reason,
        "digest": VECTOR_A_DIGEST,
        "key_id": VECTOR_B_KEY_ID,
    }


def test_vector_b_signing_is_deterministic(tmp_path: Path) -> None:
    private_path, _public_path = write_key_files(tmp_path)
    first = sign_supply_attestation(VECTOR_A_BODY, private_path)
    second = sign_supply_attestation(VECTOR_A_BODY, private_path)
    assert first == second
    assert first["signature"]["value"] == VECTOR_B_SIGNATURE_B64


def test_sign_preserves_existing_digest_field_and_signature_excluded(tmp_path: Path) -> None:
    private_path, public_path = write_key_files(tmp_path)
    with_digest = {**VECTOR_A_BODY, "attestationDigest": VECTOR_A_DIGEST}
    signed = sign_supply_attestation(with_digest, private_path)
    assert signed["signature"]["value"] == VECTOR_B_SIGNATURE_B64
    # Changing only the signature member never changes the digest.
    changed_signature = {**signed, "signature": {"alg": "Ed25519", "keyId": "x", "value": "y"}}
    assert attestation_digest(changed_signature) == VECTOR_A_DIGEST
    changed_both = {
        **signed,
        "attestationDigest": "0" * 64,
        "signature": {"alg": "Ed25519", "keyId": "x", "value": "y"},
    }
    assert attestation_digest(changed_both) == VECTOR_A_DIGEST
    assert verify_supply_attestation(signed, public_path).valid is True


# ---------------------------------------------------------------------------
# Signing library
# ---------------------------------------------------------------------------


def test_signing_real_attestation_keeps_digest_and_evidence_identity(tmp_path: Path) -> None:
    private_path, public_path, key_id = fresh_keypair(tmp_path)
    unsigned = build_supply_attestation(EXAMPLES / "safe-skill", issued_at=FIXED_ISSUED_AT)
    digest_before = unsigned["attestationDigest"]
    snapshot = copy.deepcopy(unsigned)

    signed = sign_supply_attestation(unsigned, private_path)
    assert unsigned == snapshot  # no mutation
    assert signed is not unsigned
    assert signed["attestationDigest"] == digest_before
    assert attestation_digest(signed) == digest_before
    assert attestation_digest(unsigned) == digest_before
    assert signed["signature"]["alg"] == "Ed25519"
    assert signed["signature"]["keyId"] == key_id
    assert len(b64url_decode(signed["signature"]["value"])) == 64
    # Every other member is unchanged.
    for key, value in unsigned.items():
        assert signed[key] == value
    result = verify_supply_attestation(signed, public_path)
    assert result.valid is True
    assert result.key_id == key_id
    assert result.digest == digest_before

    # A second key signs the same digest differently; the digest is unchanged.
    other_private, other_public, other_key_id = fresh_keypair(tmp_path, "other")
    resigned = sign_supply_attestation(unsigned, other_private)
    assert resigned["attestationDigest"] == digest_before
    assert resigned["signature"]["keyId"] == other_key_id != key_id
    assert resigned["signature"]["value"] != signed["signature"]["value"]
    assert verify_supply_attestation(resigned, other_public).valid is True


def test_sign_refreshes_missing_digest_and_rejects_mismatched_digest(tmp_path: Path) -> None:
    private_path, _public_path = write_key_files(tmp_path)
    body_without_digest = dict(VECTOR_A_BODY)
    signed = sign_supply_attestation(body_without_digest, private_path)
    assert signed["attestationDigest"] == VECTOR_A_DIGEST
    assert "attestationDigest" not in body_without_digest

    tampered = {**VECTOR_A_BODY, "attestationDigest": "f" * 64}
    with pytest.raises(AttestationError, match="attestationDigest does not match"):
        sign_supply_attestation(tampered, private_path)

    with pytest.raises(AttestationError, match="must be a JSON object"):
        sign_supply_attestation(["not", "a", "dict"], private_path)  # type: ignore[arg-type]


def test_sign_key_file_errors(tmp_path: Path) -> None:
    _private_path, public_path = write_key_files(tmp_path)
    with pytest.raises(KeyFileError, match="cannot read private key"):
        sign_supply_attestation(VECTOR_A_BODY, tmp_path / "missing.key")
    # A public key file is not a private key file.
    with pytest.raises(KeyFileError, match=r"missing private key field\(s\): private_key"):
        sign_supply_attestation(VECTOR_A_BODY, public_path)

    broken = tmp_path / "broken.key"
    broken.write_text(
        json.dumps(
            {
                "type": "agent-supply-private-key",
                "version": 1,
                "algorithm": "ed25519",
                "key_id": VECTOR_B_KEY_ID,
                "public_key": VECTOR_B_PUBLIC_B64,
                "private_key": b64url_encode(b"\x00" * 32),
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(KeyFileError, match="private key does not match public key"):
        sign_supply_attestation(VECTOR_A_BODY, broken)


# ---------------------------------------------------------------------------
# Verification library
# ---------------------------------------------------------------------------


def signed_example(tmp_path: Path) -> tuple[dict[str, Any], Path, Path, str]:
    private_path, public_path, key_id = fresh_keypair(tmp_path)
    attestation = build_supply_attestation(EXAMPLES / "safe-skill", issued_at=FIXED_ISSUED_AT)
    signed = sign_supply_attestation(attestation, private_path)
    return signed, private_path, public_path, key_id


def test_unsigned_attestation_is_reported_as_unsigned(tmp_path: Path) -> None:
    _private_path, public_path, _key_id = fresh_keypair(tmp_path)
    unsigned = build_supply_attestation(EXAMPLES / "safe-skill", issued_at=FIXED_ISSUED_AT)
    result = verify_supply_attestation(unsigned, public_path)
    assert result.valid is False
    assert result.signed is False
    assert result.key_id is None
    assert "unsigned" in result.reason
    assert "digest" in result.reason
    assert result.digest == unsigned["attestationDigest"]

    # An unsigned attestation with a tampered body still reports unsigned + mismatch.
    tampered = {**unsigned, "verdict": "fail"}
    result = verify_supply_attestation(tampered, public_path)
    assert result.valid is False
    assert result.signed is False
    assert "unsigned" in result.reason
    assert "attestationDigest does not match" in result.reason


def test_tampered_digest_and_body_are_rejected(tmp_path: Path) -> None:
    signed, _private_path, public_path, key_id = signed_example(tmp_path)
    result = verify_supply_attestation(signed, public_path)
    assert result.valid is True and result.key_id == key_id

    # Edit a body field but keep the old digest and signature.
    tampered_body = copy.deepcopy(signed)
    tampered_body["verdict"] = "fail"
    result = verify_supply_attestation(tampered_body, public_path)
    assert result.valid is False
    assert result.signed is True
    assert result.key_id == key_id
    assert "attestationDigest does not match" in result.reason

    # Edit the stored digest.
    tampered_digest = copy.deepcopy(signed)
    tampered_digest["attestationDigest"] = "0" * 64
    result = verify_supply_attestation(tampered_digest, public_path)
    assert result.valid is False
    assert "attestationDigest does not match" in result.reason

    # Remove the digest: the signature can no longer be tied to the body.
    no_digest = copy.deepcopy(signed)
    del no_digest["attestationDigest"]
    result = verify_supply_attestation(no_digest, public_path)
    assert result.valid is False
    assert result.signed is True
    assert "attestationDigest" in result.reason

    # Edit a skill file entry.
    tampered_files = copy.deepcopy(signed)
    tampered_files["skill"]["files"][0]["sha256"] = "1" * 64
    result = verify_supply_attestation(tampered_files, public_path)
    assert result.valid is False
    assert result.signed is True


def test_tampered_signature_value_and_structure(tmp_path: Path) -> None:
    signed, _private_path, public_path, key_id = signed_example(tmp_path)

    # Flip one character of the base64url value (still 64 decoded bytes).
    value = signed["signature"]["value"]
    flipped_char = "A" if value[0] != "A" else "B"
    forged = copy.deepcopy(signed)
    forged["signature"]["value"] = flipped_char + value[1:]
    result = verify_supply_attestation(forged, public_path)
    assert result.valid is False
    assert result.signed is True
    assert "Ed25519 signature verification failed" in result.reason

    # Replace the signature with the other key's signature for the same digest.
    other_private, other_public, other_key_id = fresh_keypair(tmp_path, "other")
    other_signed = sign_supply_attestation(signed, other_private)
    verified = verify_supply_attestation(other_signed, other_public)
    assert verified.valid is True and verified.key_id == other_key_id
    result = verify_supply_attestation(other_signed, public_path)
    assert result.valid is False
    assert result.signed is True
    assert "does not match the supplied public key" in result.reason

    # Right keyId, signature made by the other key.
    forged_key_id = copy.deepcopy(other_signed)
    forged_key_id["signature"]["keyId"] = key_id
    result = verify_supply_attestation(forged_key_id, public_path)
    assert result.valid is False
    assert result.signed is True
    assert "Ed25519 signature verification failed" in result.reason

    # Structural problems.
    bad_alg = copy.deepcopy(signed)
    bad_alg["signature"]["alg"] = "ES256"
    result = verify_supply_attestation(bad_alg, public_path)
    assert result.valid is False and result.signed is False
    assert "unsupported signature algorithm" in result.reason

    extra_field = copy.deepcopy(signed)
    extra_field["signature"]["note"] = "extra"
    result = verify_supply_attestation(extra_field, public_path)
    assert result.valid is False and result.signed is False
    assert "exactly alg, keyId and value" in result.reason

    bad_value = copy.deepcopy(signed)
    bad_value["signature"]["value"] = "not base64url!!!"
    result = verify_supply_attestation(bad_value, public_path)
    assert result.valid is False and result.signed is False
    assert "base64url" in result.reason

    short_value = copy.deepcopy(signed)
    short_value["signature"]["value"] = b64url_encode(b"short")
    result = verify_supply_attestation(short_value, public_path)
    assert result.valid is False and result.signed is False
    assert "64 bytes" in result.reason

    missing_value = copy.deepcopy(signed)
    del missing_value["signature"]["value"]
    result = verify_supply_attestation(missing_value, public_path)
    assert result.valid is False and result.signed is False
    assert "base64url" in result.reason

    bad_key_id = copy.deepcopy(signed)
    bad_key_id["signature"]["keyId"] = ""
    result = verify_supply_attestation(bad_key_id, public_path)
    assert result.valid is False and result.signed is False
    assert "keyId must be a non-empty string" in result.reason

    not_object = copy.deepcopy(signed)
    not_object["signature"] = "not-an-object"
    result = verify_supply_attestation(not_object, public_path)
    assert result.valid is False and result.signed is False
    assert "expected an object" in result.reason

    # Structural problem combined with a tampered body reports both.
    bad_alg_body = copy.deepcopy(signed)
    bad_alg_body["signature"]["alg"] = "ES256"
    bad_alg_body["verdict"] = "fail"
    result = verify_supply_attestation(bad_alg_body, public_path)
    assert result.valid is False and result.signed is False
    assert "unsupported signature algorithm" in result.reason
    assert "attestationDigest does not match the attestation body" in result.reason


def test_verify_wrong_key_and_key_file_errors(tmp_path: Path) -> None:
    signed, _private_path, public_path, _key_id = signed_example(tmp_path)
    _other_private, other_public, _other_key_id = fresh_keypair(tmp_path, "other")
    result = verify_supply_attestation(signed, other_public)
    assert result.valid is False
    assert result.signed is True
    assert "does not match the supplied public key" in result.reason

    with pytest.raises(KeyFileError, match="cannot read public key"):
        verify_supply_attestation(signed, tmp_path / "missing.pub")
    with pytest.raises(KeyFileError, match="unknown public key field"):
        verify_supply_attestation(signed, public_path.with_suffix(".key"))
    with pytest.raises(AttestationError, match="must be a JSON object"):
        verify_supply_attestation("not a dict", public_path)  # type: ignore[arg-type]


def test_verify_after_json_serialization_roundtrip(tmp_path: Path) -> None:
    signed, _private_path, public_path, _key_id = signed_example(tmp_path)
    for ensure_ascii in (True, False):
        serialized = json.dumps(signed, ensure_ascii=ensure_ascii, sort_keys=True)
        loaded = json.loads(serialized)
        assert loaded == signed
        result = verify_supply_attestation(loaded, public_path)
        assert result.valid is True
        assert attestation_digest(loaded) == signed["attestationDigest"]


def test_load_attestation_and_errors(tmp_path: Path) -> None:
    signed, _private_path, public_path, _key_id = signed_example(tmp_path)
    path = tmp_path / "attestation.json"
    path.write_text(json.dumps(signed, ensure_ascii=False), encoding="utf-8")
    loaded = load_attestation(path)
    assert loaded == signed
    assert verify_supply_attestation(loaded, public_path).valid is True

    with pytest.raises(AttestationError, match="cannot read attestation"):
        load_attestation(tmp_path / "missing.json")

    invalid = tmp_path / "invalid.json"
    invalid.write_text("{not json", encoding="utf-8")
    with pytest.raises(AttestationError, match="invalid JSON"):
        load_attestation(invalid)

    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"a": 1, "a": 2}', encoding="utf-8")
    with pytest.raises(AttestationError, match="duplicate key"):
        load_attestation(duplicate)

    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(AttestationError, match="not valid UTF-8"):
        load_attestation(binary)

    list_root = tmp_path / "list.json"
    list_root.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(AttestationError, match="root must be a JSON object"):
        load_attestation(list_root)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_attest_signing_key_and_verify_roundtrip(tmp_path: Path, capsys) -> None:
    from agent_supply.cli import EXIT_FINDINGS, EXIT_OK, main

    private_path, public_path, key_id = fresh_keypair(tmp_path)
    safe = str(EXAMPLES / "safe-skill")

    # Unsigned build for digest comparison.
    unsigned = build_supply_attestation(EXAMPLES / "safe-skill", issued_at=FIXED_ISSUED_AT)

    assert (
        main(
            [
                "attest",
                safe,
                "--issued-at",
                FIXED_ISSUED_AT,
                "--signing-key",
                str(private_path),
                "--json",
            ]
        )
        == EXIT_OK
    )
    signed_payload = json.loads(capsys.readouterr().out)
    assert signed_payload["signature"]["alg"] == "Ed25519"
    assert signed_payload["signature"]["keyId"] == key_id
    assert len(b64url_decode(signed_payload["signature"]["value"])) == 64
    assert signed_payload["attestationDigest"] == unsigned["attestationDigest"]
    assert attestation_digest(signed_payload) == unsigned["attestationDigest"]
    assert verify_supply_attestation(signed_payload, public_path).valid is True

    # Deterministic signed output for a fixed --issued-at.
    assert (
        main(
            [
                "attest",
                safe,
                "--issued-at",
                FIXED_ISSUED_AT,
                "--signing-key",
                str(private_path),
                "--json",
            ]
        )
        == EXIT_OK
    )
    assert json.loads(capsys.readouterr().out) == signed_payload

    # Human output mentions the signature.
    assert (
        main(
            [
                "attest",
                safe,
                "--issued-at",
                FIXED_ISSUED_AT,
                "--signing-key",
                str(private_path),
            ]
        )
        == EXIT_OK
    )
    human = capsys.readouterr().out
    assert f"Signature: Ed25519 {key_id}" in human
    assert "reference-grade" in human

    # --out with signing key writes the signed attestation.
    signed_file = tmp_path / "signed.json"
    assert (
        main(
            [
                "attest",
                safe,
                "--issued-at",
                FIXED_ISSUED_AT,
                "--signing-key",
                str(private_path),
                "--out",
                str(signed_file),
            ]
        )
        == EXIT_OK
    )
    capsys.readouterr()
    assert json.loads(signed_file.read_text(encoding="utf-8")) == signed_payload

    # verify-attestation: text and JSON.
    assert (
        main(["verify-attestation", str(signed_file), "--public-key", str(public_path)]) == EXIT_OK
    )
    text = capsys.readouterr().out
    assert "OK:" in text
    assert "Ed25519 signature verified" in text
    assert key_id in text

    assert (
        main(
            [
                "verify-attestation",
                str(signed_file),
                "--public-key",
                str(public_path),
                "--json",
            ]
        )
        == EXIT_OK
    )
    verify_payload = json.loads(capsys.readouterr().out)
    assert verify_payload["command"] == "verify-attestation"
    assert verify_payload["ok"] is True
    assert verify_payload["valid"] is True
    assert verify_payload["signed"] is True
    assert verify_payload["key_id"] == key_id
    assert verify_payload["digest"] == unsigned["attestationDigest"]
    assert verify_payload["exit_code"] == 0

    # Unsigned attestation: exit 1 and a clear "unsigned" report.
    unsigned_file = tmp_path / "unsigned.json"
    assert (
        main(["attest", safe, "--issued-at", FIXED_ISSUED_AT, "--out", str(unsigned_file)])
        == EXIT_OK
    )
    capsys.readouterr()
    assert (
        main(["verify-attestation", str(unsigned_file), "--public-key", str(public_path)])
        == EXIT_FINDINGS
    )
    unsigned_text = capsys.readouterr().out
    assert "FAILED:" in unsigned_text
    assert "unsigned" in unsigned_text
    assert (
        main(
            [
                "verify-attestation",
                str(unsigned_file),
                "--public-key",
                str(public_path),
                "--json",
            ]
        )
        == EXIT_FINDINGS
    )
    unsigned_payload = json.loads(capsys.readouterr().out)
    assert unsigned_payload["ok"] is False
    assert unsigned_payload["valid"] is False
    assert unsigned_payload["signed"] is False
    assert "unsigned" in unsigned_payload["reason"]
    assert unsigned_payload["exit_code"] == 1


def test_cli_verify_attestation_tamper_wrong_key_and_errors(tmp_path: Path, capsys) -> None:
    from agent_supply.cli import EXIT_ERROR, EXIT_FINDINGS, main

    private_path, public_path, _key_id = fresh_keypair(tmp_path)
    _other_private, other_public, _other_key_id = fresh_keypair(tmp_path, "other")
    signed_file = tmp_path / "signed.json"
    assert (
        main(
            [
                "attest",
                str(EXAMPLES / "safe-skill"),
                "--issued-at",
                FIXED_ISSUED_AT,
                "--signing-key",
                str(private_path),
                "--out",
                str(signed_file),
            ]
        )
        == 0
    )
    capsys.readouterr()
    signed = json.loads(signed_file.read_text(encoding="utf-8"))

    # Tampered body (verdict changed), signature kept.
    tampered_body = copy.deepcopy(signed)
    tampered_body["verdict"] = "fail"
    body_file = tmp_path / "tampered-body.json"
    body_file.write_text(json.dumps(tampered_body), encoding="utf-8")
    assert (
        main(["verify-attestation", str(body_file), "--public-key", str(public_path)])
        == EXIT_FINDINGS
    )
    assert "attestationDigest does not match" in capsys.readouterr().out

    # Tampered signature value.
    tampered_sig = copy.deepcopy(signed)
    value = tampered_sig["signature"]["value"]
    tampered_sig["signature"]["value"] = ("A" if value[0] != "A" else "B") + value[1:]
    sig_file = tmp_path / "tampered-signature.json"
    sig_file.write_text(json.dumps(tampered_sig), encoding="utf-8")
    assert (
        main(["verify-attestation", str(sig_file), "--public-key", str(public_path)])
        == EXIT_FINDINGS
    )
    assert "Ed25519 signature verification failed" in capsys.readouterr().out

    # Wrong public key.
    assert (
        main(["verify-attestation", str(signed_file), "--public-key", str(other_public)])
        == EXIT_FINDINGS
    )
    assert "does not match the supplied public key" in capsys.readouterr().out

    # Malformed attestation / missing files / bad key are input errors (exit 2).
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    assert (
        main(["verify-attestation", str(bad_json), "--public-key", str(public_path)]) == EXIT_ERROR
    )
    assert "invalid JSON" in capsys.readouterr().err
    assert (
        main(
            ["verify-attestation", str(tmp_path / "missing.json"), "--public-key", str(public_path)]
        )
        == EXIT_ERROR
    )
    assert "cannot read attestation" in capsys.readouterr().err
    assert (
        main(["verify-attestation", str(signed_file), "--public-key", str(tmp_path / "no.pub")])
        == EXIT_ERROR
    )
    assert "cannot read public key" in capsys.readouterr().err
    assert (
        main(
            [
                "verify-attestation",
                str(tmp_path / "missing.json"),
                "--public-key",
                str(tmp_path / "no.pub"),
                "--json",
            ]
        )
        == EXIT_ERROR
    )
    error_payload = json.loads(capsys.readouterr().out)
    assert error_payload["error"]["type"] == "AttestationError"
    assert error_payload["exit_code"] == EXIT_ERROR

    # Signing with a bad key is an input error and writes nothing.
    out_path = tmp_path / "should-not-exist.json"
    assert (
        main(
            [
                "attest",
                str(EXAMPLES / "safe-skill"),
                "--issued-at",
                FIXED_ISSUED_AT,
                "--signing-key",
                str(public_path),
                "--out",
                str(out_path),
                "--json",
            ]
        )
        == EXIT_ERROR
    )
    error_payload = json.loads(capsys.readouterr().out)
    assert error_payload["error"]["type"] == "KeyFileError"
    assert out_path.exists() is False


def test_cli_signed_attestation_non_ascii_stdout_is_ascii_safe(tmp_path: Path) -> None:
    private_path, public_path, key_id = fresh_keypair(tmp_path)
    root = tmp_path / "技能-é"
    root.mkdir()
    (root / "café.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (root / "manifest.json").write_text(
        json.dumps(
            {
                "name": "signed-unicode-skill",
                "version": "0.1.0",
                "author": "Test Author",
                "publisher_did": "did:web:example.com:signed-unicode-skill",
                "description": "Signed attestation unicode test.",
                "permissions": {
                    "file_read": [],
                    "file_write": [],
                    "network_access": False,
                    "shell_execution": False,
                },
                "dependencies": [],
            }
        ),
        encoding="utf-8",
    )
    repo_root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root / "src") + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONIOENCODING"] = "gbk"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "agent_supply",
            "attest",
            str(root),
            "--issued-at",
            FIXED_ISSUED_AT,
            "--signing-key",
            str(private_path),
            "--json",
        ],
        cwd=repo_root,
        env=env,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr.decode("ascii", errors="replace")
    stdout_text = completed.stdout.decode("ascii")
    assert "\\u00e9" in stdout_text
    parsed = json.loads(stdout_text)
    assert parsed["signature"]["keyId"] == key_id
    assert "café.py" in [entry["path"] for entry in parsed["skill"]["files"]]
    assert verify_supply_attestation(parsed, public_path).valid is True
    assert completed.stderr == b""

    attestation_file = tmp_path / "signed-unicode.json"
    attestation_file.write_text(json.dumps(parsed, ensure_ascii=False), encoding="utf-8")
    verify_completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "agent_supply",
            "verify-attestation",
            str(attestation_file),
            "--public-key",
            str(public_path),
            "--json",
        ],
        cwd=repo_root,
        env=env,
        capture_output=True,
        check=False,
    )
    assert verify_completed.returncode == 0
    verify_payload = json.loads(verify_completed.stdout.decode("ascii"))
    assert verify_payload["valid"] is True
    assert verify_completed.stderr == b""

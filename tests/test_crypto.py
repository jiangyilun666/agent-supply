from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import replace
from pathlib import Path

import pytest

from agent_supply.crypto import (
    SIGNATURE_ALGORITHM,
    SIGNATURE_VERSION,
    Signature,
    SignatureFormatError,
    SigningError,
    create_signature,
    default_signature_path,
    load_signature,
    sign_manifest,
    verify_manifest,
    verify_signature,
    write_signature,
)
from agent_supply.parse import ManifestError, parse_manifest_bytes


def raw_manifest(**overrides) -> bytes:
    data = {
        "name": "crypto-demo",
        "version": "1.0.0",
        "author": "Alice",
        "description": "Signing demo.",
        "permissions": {
            "file_read": ["config/*.json"],
            "file_write": [],
            "network_access": False,
            "shell_execution": False,
        },
        "dependencies": ["requests==2.32.3"],
        "digest": None,
    }
    data.update(overrides)
    return json.dumps(data).encode("utf-8")


def raw_manifest_with_valid_digest() -> bytes:
    data = json.loads(raw_manifest())
    manifest = parse_manifest_bytes(raw_manifest())
    from agent_supply.models import compute_manifest_digest

    data["digest"] = compute_manifest_digest(manifest)
    return json.dumps(data).encode("utf-8")


def test_create_signature_matches_manual_hmac() -> None:
    data = b"hello manifest"
    key = "shared key"
    signature = create_signature(data, key)
    assert signature.digest == hashlib.sha256(data).hexdigest()
    assert signature.signature == hmac.new(key.encode(), data, hashlib.sha256).hexdigest()
    assert signature.version == SIGNATURE_VERSION
    assert signature.algorithm == SIGNATURE_ALGORITHM


@pytest.mark.parametrize("bad_data", [bytearray(b"x"), "text", None])
def test_create_signature_requires_bytes(bad_data) -> None:
    with pytest.raises(SigningError, match="must be bytes"):
        create_signature(bad_data, "key")  # type: ignore[arg-type]


@pytest.mark.parametrize("bad_key", ["", None, 123])
def test_create_signature_requires_nonempty_string_key(bad_key) -> None:
    with pytest.raises(SigningError, match="key"):
        create_signature(b"data", bad_key)  # type: ignore[arg-type]


def test_verify_signature_detects_tampering_and_wrong_keys() -> None:
    data = b"original"
    signature = create_signature(data, "key")
    assert verify_signature(data, signature, "key") is True
    assert verify_signature(b"tampered", signature, "key") is False
    assert verify_signature(data, signature, "other-key") is False


def test_signature_to_dict_and_from_dict_normalizes_hex() -> None:
    signature = Signature("A" * 64, "B" * 64)
    payload = signature.to_dict()
    assert payload == {
        "version": 1,
        "algorithm": "hmac-sha256",
        "digest": "A" * 64,
        "signature": "B" * 64,
    }
    loaded = Signature.from_dict(payload, source="sig.json")
    assert loaded.digest == "a" * 64
    assert loaded.signature == "b" * 64


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ([], "root must be an object"),
        ({1: "x"}, "keys must be strings"),
        (
            {
                "version": 1,
                "algorithm": "hmac-sha256",
                "digest": "a" * 64,
                "signature": "b" * 64,
                "extra": True,
            },
            "unknown signature field",
        ),
        ({"version": 1}, "missing signature field"),
        (
            {
                "version": 2,
                "algorithm": "hmac-sha256",
                "digest": "a" * 64,
                "signature": "b" * 64,
            },
            "unsupported signature version",
        ),
        (
            {
                "version": True,
                "algorithm": "hmac-sha256",
                "digest": "a" * 64,
                "signature": "b" * 64,
            },
            "unsupported signature version",
        ),
        (
            {
                "version": 1,
                "algorithm": "ed25519",
                "digest": "a" * 64,
                "signature": "b" * 64,
            },
            "unsupported signature algorithm",
        ),
        (
            {
                "version": 1,
                "algorithm": "hmac-sha256",
                "digest": "short",
                "signature": "b" * 64,
            },
            r"digest must be a 64-character",
        ),
        (
            {
                "version": 1,
                "algorithm": "hmac-sha256",
                "digest": "a" * 64,
                "signature": "zz",
            },
            r"signature must be a 64-character",
        ),
    ],
)
def test_signature_from_dict_rejects_malformed_payloads(payload, message: str) -> None:
    with pytest.raises(SignatureFormatError, match=message):
        Signature.from_dict(payload)


def test_write_and_load_signature_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "manifest.json.skill.sig"
    signature = create_signature(b"payload", "key")
    assert write_signature(path, signature) == path
    assert path.read_text(encoding="utf-8").endswith("\n")
    assert load_signature(path) == signature


def test_load_signature_accepts_bom(tmp_path: Path) -> None:
    path = tmp_path / "sig"
    signature = create_signature(b"payload", "key")
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps(signature.to_dict()).encode())
    assert load_signature(path) == signature


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"\xff\xfe", "not valid UTF-8"),
        (b"{not json", "invalid JSON"),
        (b'{"version": 1, "version": 2}', "duplicate key"),
        (b"[]", "root must be an object"),
    ],
)
def test_load_signature_rejects_invalid_files(tmp_path: Path, data: bytes, message: str) -> None:
    path = tmp_path / "sig"
    path.write_bytes(data)
    with pytest.raises(SignatureFormatError, match=message):
        load_signature(path)


def test_load_signature_missing_file_and_directory(tmp_path: Path) -> None:
    with pytest.raises(SignatureFormatError, match="cannot read signature"):
        load_signature(tmp_path / "missing.sig")
    with pytest.raises(SignatureFormatError, match="cannot read signature"):
        load_signature(tmp_path)


def test_write_signature_failure(tmp_path: Path) -> None:
    with pytest.raises(SigningError, match="cannot write signature"):
        write_signature(tmp_path, create_signature(b"payload", "key"))


def test_default_signature_path() -> None:
    assert default_signature_path("dir/manifest.json") == Path("dir/manifest.json.skill.sig")


def test_sign_manifest_default_path_and_verify(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(raw_manifest())
    result = sign_manifest(manifest_path, "key")
    assert result.signature_path == manifest_path.with_name("manifest.json.skill.sig")
    assert result.signature_path.exists()
    assert result.to_dict()["manifest"] == str(manifest_path)
    verification = verify_manifest(
        result.signature_path.parent / "manifest.json", result.signature_path, "key"
    )
    assert verification.valid is True
    assert verification.reason == "signature matches"
    assert verification.to_dict()["match"] is True


def test_sign_manifest_custom_path_and_valid_declared_digest(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(raw_manifest_with_valid_digest())
    signature_path = tmp_path / "custom.sig"
    result = sign_manifest(manifest_path, "key", signature_path)
    assert result.signature_path == signature_path
    assert verify_manifest(manifest_path, signature_path, "key").valid is True


def test_sign_manifest_refuses_stale_declared_digest(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(raw_manifest(digest="0" * 64))
    with pytest.raises(SigningError, match="declared digest"):
        sign_manifest(manifest_path, "key")


def test_sign_manifest_rejects_bad_manifest_and_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ManifestError, match="cannot read manifest"):
        sign_manifest(tmp_path / "missing.json", "key")
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(ManifestError, match="invalid JSON"):
        sign_manifest(bad, "key")


def test_sign_manifest_rejects_empty_key(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(raw_manifest())
    with pytest.raises(SigningError, match="key must not be empty"):
        sign_manifest(manifest_path, "")


def test_sign_manifest_reports_write_failure(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(raw_manifest())
    with pytest.raises(SigningError, match="cannot write signature"):
        sign_manifest(manifest_path, "key", tmp_path)


def test_verify_manifest_detects_wrong_key_and_bytes(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(raw_manifest())
    signature_path = tmp_path / "sig"
    sign_manifest(manifest_path, "key", signature_path)

    wrong_key = verify_manifest(manifest_path, signature_path, "other-key")
    assert wrong_key.valid is False
    assert "HMAC" in wrong_key.reason or "digest" in wrong_key.reason

    manifest_path.write_bytes(raw_manifest(description="changed after signing"))
    tampered = verify_manifest(manifest_path, signature_path, "key")
    assert tampered.valid is False
    assert "bytes" in tampered.reason


def test_verify_manifest_rejects_malformed_manifest_and_signature(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text("{", encoding="utf-8")
    with pytest.raises(ManifestError, match="invalid JSON"):
        verify_manifest(manifest_path, tmp_path / "sig", "key")

    manifest_path.write_bytes(raw_manifest())
    with pytest.raises(SignatureFormatError, match="cannot read signature"):
        verify_manifest(manifest_path, tmp_path / "missing.sig", "key")


def test_verify_manifest_can_report_digest_field_mismatch(tmp_path: Path) -> None:
    raw = raw_manifest(digest="0" * 64)
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(raw)
    signature_path = tmp_path / "sig"
    write_signature(signature_path, create_signature(raw, "key"))

    result = verify_manifest(manifest_path, signature_path, "key")
    assert result.valid is False
    assert result.reason == "declared manifest digest does not match canonical content"


def test_verify_manifest_can_report_digest_mismatch_with_valid_mac(tmp_path: Path) -> None:
    raw = raw_manifest()
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(raw)
    signature_path = tmp_path / "sig"
    signature = create_signature(raw, "key")
    write_signature(signature_path, replace(signature, digest="0" * 64))

    result = verify_manifest(manifest_path, signature_path, "key")
    assert result.valid is False
    assert result.reason == "manifest bytes do not match the signature digest"


def test_verify_manifest_can_report_mac_mismatch(tmp_path: Path) -> None:
    raw = raw_manifest()
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(raw)
    signature_path = tmp_path / "sig"
    write_signature(signature_path, replace(create_signature(raw, "key"), signature="0" * 64))

    result = verify_manifest(manifest_path, signature_path, "key")
    assert result.valid is False
    assert result.reason == "HMAC signature does not match the manifest and key"


def test_verify_manifest_rejects_empty_key(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(raw_manifest())
    signature_path = tmp_path / "sig"
    sign_manifest(manifest_path, "key", signature_path)
    with pytest.raises(SigningError, match="key must not be empty"):
        verify_manifest(manifest_path, signature_path, "")


def test_verification_result_serialization() -> None:
    from agent_supply.crypto import VerificationResult

    result = VerificationResult(False, "bad", "a" * 64, "b" * 64)
    payload = result.to_dict()
    assert payload["valid"] is False
    assert payload["match"] is False
    assert payload["reason"] == "bad"
    assert payload["digest"] == "a" * 64
    assert payload["declared_digest"] == "b" * 64

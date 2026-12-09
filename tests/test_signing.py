from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from agent_supply.keys import load_private_key, load_public_key
from agent_supply.models import PayloadError
from agent_supply.signing import (
    SignatureEnvelope,
    SignatureFormatError,
    SigningError,
    create_envelope,
    default_signature_path,
    load_signature,
    serialize_envelope,
    sign_payload,
    signature_digest_for_file,
    verify_envelope,
    verify_payload,
    verify_signature_file,
    write_signature,
)
from agent_supply.transparency import TransparencyError
from agent_supply.util import b64url_encode, sha256_digest, sha256_hex


def _manifest_bytes(payload_writer, manifest_dict) -> bytes:
    path = payload_writer(manifest_dict)
    return path.read_bytes()


def test_sign_and_verify_manifest(keypair, payload_writer, manifest_dict, log_path: Path) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path, log_path=log_path)
    assert result.signature_path == default_signature_path(path)
    assert result.signature_path.exists()
    assert result.log.entry.seq == 0
    assert result.envelope.payload_type == "manifest"
    verification = verify_payload(path, result.signature_path, keypair.public_key_path)
    assert verification.valid is True
    assert verification.reason == "signature matches"
    assert verification.payload_type == "manifest"


def test_sign_mcp_payload_and_custom_path(
    keypair, payload_writer, mcp_server_dict, log_path: Path, tmp_path: Path
) -> None:
    path = payload_writer(mcp_server_dict, "server.json")
    signature = tmp_path / "server.sig"
    result = sign_payload(
        path,
        keypair.private_key_path,
        signature_path=signature,
        log_path=log_path,
    )
    assert result.envelope.payload_type == "mcp"
    assert signature.exists()
    assert verify_payload(path, signature, keypair.public_key_path).valid


def test_sign_refuses_stale_declared_digest(
    keypair, payload_writer, manifest_dict, log_path: Path, tmp_path: Path
) -> None:
    manifest_dict["digest"] = "0" * 64
    path = payload_writer(manifest_dict)
    with pytest.raises(SigningError, match="declared digest"):
        sign_payload(
            path,
            keypair.private_key_path,
            signature_path=tmp_path / "sig",
            log_path=log_path,
        )


def test_sign_refuses_overwrite_without_force(
    keypair, payload_writer, manifest_dict, log_path: Path
) -> None:
    path = payload_writer(manifest_dict)
    first = sign_payload(path, keypair.private_key_path, log_path=log_path)
    with pytest.raises(SigningError, match="overwrite"):
        sign_payload(path, keypair.private_key_path, log_path=log_path)
    second = sign_payload(path, keypair.private_key_path, log_path=log_path, force=True)
    assert second.envelope == first.envelope
    assert second.log.entry.seq == first.log.entry.seq + 1


def test_sign_removes_new_signature_when_log_append_fails(
    keypair, payload_writer, manifest_dict, log_path: Path
) -> None:
    path = payload_writer(manifest_dict)
    log_path.write_text("not a log", encoding="utf-8")
    target = path.with_name("custom.sig")
    with pytest.raises(TransparencyError):
        sign_payload(
            path,
            keypair.private_key_path,
            signature_path=target,
            log_path=log_path,
        )
    assert not target.exists()


def test_sign_restores_forced_signature_when_log_append_fails(
    keypair, payload_writer, manifest_dict, log_path: Path
) -> None:
    path = payload_writer(manifest_dict)
    target = path.with_name("custom.sig")
    target.write_bytes(b"old signature")
    log_path.write_text("not a log", encoding="utf-8")
    with pytest.raises(TransparencyError):
        sign_payload(
            path,
            keypair.private_key_path,
            signature_path=target,
            log_path=log_path,
            force=True,
        )
    assert target.read_bytes() == b"old signature"


def test_sign_invalid_payload_and_private_key(
    keypair, payload_writer, manifest_dict, log_path: Path, tmp_path: Path
) -> None:
    path = payload_writer(manifest_dict)
    with pytest.raises(SigningError, match="cannot read payload"):
        sign_payload(tmp_path / "missing.json", keypair.private_key_path, log_path=log_path)
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(PayloadError, match="invalid JSON"):
        sign_payload(
            bad,
            keypair.private_key_path,
            signature_path=tmp_path / "sig",
            log_path=log_path,
        )
    from agent_supply.keys import KeyFileError

    with pytest.raises(KeyFileError, match="cannot read"):
        sign_payload(
            path,
            tmp_path / "missing.key",
            signature_path=tmp_path / "sig",
            log_path=log_path,
        )


def test_sign_payload_type_override(
    keypair, payload_writer, manifest_dict, mcp_server_dict, log_path: Path, tmp_path: Path
) -> None:
    path = payload_writer(manifest_dict)
    with pytest.raises(PayloadError):
        sign_payload(
            path,
            keypair.private_key_path,
            signature_path=tmp_path / "sig",
            log_path=log_path,
            payload_type="mcp",
        )
    mcp_path = payload_writer(mcp_server_dict, "server.json")
    result = sign_payload(
        mcp_path,
        keypair.private_key_path,
        signature_path=tmp_path / "mcp.sig",
        log_path=log_path,
        payload_type="mcp",
    )
    assert result.envelope.payload_type == "mcp"


def test_verify_tampered_payload(keypair, payload_writer, manifest_dict, log_path: Path) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path, log_path=log_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["description"] = "changed"
    path.write_text(json.dumps(data), encoding="utf-8")
    verification = verify_payload(path, result.signature_path, keypair.public_key_path)
    assert verification.valid is False
    assert "digest" in verification.reason


def test_verify_wrong_public_key(
    keypair, tmp_path, payload_writer, manifest_dict, log_path: Path
) -> None:
    from agent_supply.keys import write_keypair

    other = write_keypair(tmp_path / "other.key")
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path, log_path=log_path)
    verification = verify_payload(path, result.signature_path, other.public_key_path)
    assert verification.valid is False
    assert "key_id" in verification.reason


def test_verify_rejects_stale_declared_digest(
    keypair, payload_writer, manifest_dict, tmp_path: Path
) -> None:
    manifest_dict["digest"] = "0" * 64
    path = payload_writer(manifest_dict)
    private = load_private_key(keypair.private_key_path)
    envelope = create_envelope(path.read_bytes(), private, "manifest")
    signature = write_signature(tmp_path / "stale.sig", envelope)
    result = verify_payload(path, signature, keypair.public_key_path)
    assert result.valid is False
    assert "declared manifest digest" in result.reason


def test_verify_type_mismatch(keypair, payload_writer, manifest_dict, log_path: Path) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path, log_path=log_path)
    with pytest.raises(SignatureFormatError, match="payload type"):
        verify_payload(
            path,
            result.signature_path,
            keypair.public_key_path,
            payload_type="mcp",
        )


def test_verify_bad_signature_and_manifest(
    keypair, payload_writer, manifest_dict, log_path: Path, tmp_path: Path
) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path, log_path=log_path)
    bad = tmp_path / "bad.sig"
    bad.write_text("not json", encoding="utf-8")
    with pytest.raises(SignatureFormatError, match="invalid JSON"):
        verify_payload(path, bad, keypair.public_key_path)
    path.write_text("{", encoding="utf-8")
    with pytest.raises(PayloadError, match="invalid JSON"):
        verify_payload(path, result.signature_path, keypair.public_key_path)


def test_envelope_round_trip_and_validation(
    keypair, manifest_dict, payload_writer, log_path: Path
) -> None:
    path = payload_writer(manifest_dict)
    raw = path.read_bytes()
    private = load_private_key(keypair.private_key_path)
    envelope = create_envelope(raw, private, "manifest")
    assert load_signature(_write_envelope(path, envelope)).to_dict() == envelope.to_dict()
    assert verify_envelope(raw, envelope, load_public_key(keypair.public_key_path)).valid
    with pytest.raises(SignatureFormatError, match="payload_type"):
        SignatureEnvelope(
            key_id=envelope.key_id,
            public_key=envelope.public_key,
            digest=envelope.digest,
            signature=envelope.signature,
            payload_type="other",
        )
    with pytest.raises(SignatureFormatError, match="version"):
        replace(envelope, version=2)
    with pytest.raises(SignatureFormatError, match="algorithm"):
        replace(envelope, algorithm="rsa")
    with pytest.raises(SignatureFormatError, match="public key"):
        replace(envelope, public_key=b"short")
    with pytest.raises(SignatureFormatError, match="signature"):
        replace(envelope, signature=b"short")
    with pytest.raises(SignatureFormatError, match="key_id"):
        replace(envelope, key_id="sha256:" + "0" * 64)


def _write_envelope(path: Path, envelope: SignatureEnvelope) -> Path:
    target = path.with_name("envelope.sig")
    target.write_bytes(serialize_envelope(envelope))
    return target


def test_envelope_from_dict_rejects_malformed(
    keypair, manifest_dict, payload_writer, log_path: Path
) -> None:
    path = payload_writer(manifest_dict)
    raw = path.read_bytes()
    envelope = create_envelope(raw, load_private_key(keypair.private_key_path), "manifest")
    payload = envelope.to_dict()
    for field in (
        "version",
        "algorithm",
        "key_id",
        "public_key",
        "digest",
        "signature",
        "payload_type",
    ):
        broken = dict(payload)
        del broken[field]
        with pytest.raises(SignatureFormatError, match="missing or unknown"):
            SignatureEnvelope.from_dict(broken)
    with pytest.raises(SignatureFormatError, match="unknown"):
        SignatureEnvelope.from_dict({**payload, "extra": 1})
    with pytest.raises(SignatureFormatError, match="version"):
        SignatureEnvelope.from_dict({**payload, "version": 2})
    with pytest.raises(SignatureFormatError, match="version"):
        SignatureEnvelope.from_dict({**payload, "version": True})
    with pytest.raises(SignatureFormatError, match="algorithm"):
        SignatureEnvelope.from_dict({**payload, "algorithm": "rsa"})
    with pytest.raises(SignatureFormatError, match="public_key"):
        SignatureEnvelope.from_dict({**payload, "public_key": "bad!"})
    with pytest.raises(SignatureFormatError, match="signature"):
        SignatureEnvelope.from_dict({**payload, "signature": "bad!"})
    with pytest.raises(SignatureFormatError, match="digest"):
        SignatureEnvelope.from_dict({**payload, "digest": "bad"})
    with pytest.raises(SignatureFormatError, match="payload_type"):
        SignatureEnvelope.from_dict({**payload, "payload_type": []})
    with pytest.raises(SignatureFormatError, match="keys must be strings"):
        SignatureEnvelope.from_dict({1: "x"})
    with pytest.raises(SignatureFormatError, match="public key must be 32"):
        SignatureEnvelope.from_dict({**payload, "public_key": b64url_encode(b"x")})
    with pytest.raises(SignatureFormatError, match="signature must be 64"):
        SignatureEnvelope.from_dict({**payload, "signature": b64url_encode(b"x")})
    with pytest.raises(SignatureFormatError, match="64 hex"):
        SignatureEnvelope.from_dict({**payload, "digest": "sha256:short"})
    with pytest.raises(SignatureFormatError, match="64 hex"):
        SignatureEnvelope.from_dict({**payload, "digest": "sha256:" + "z" * 64})
    with pytest.raises(SignatureFormatError, match="object"):
        SignatureEnvelope.from_dict([])
    with pytest.raises(SignatureFormatError, match="keys must be strings"):
        SignatureEnvelope.from_dict({1: "x"})
    with pytest.raises(SignatureFormatError, match="public key must be 32"):
        SignatureEnvelope.from_dict({**payload, "public_key": b64url_encode(b"x")})
    with pytest.raises(SignatureFormatError, match="signature must be 64"):
        SignatureEnvelope.from_dict({**payload, "signature": b64url_encode(b"x")})
    with pytest.raises(SignatureFormatError, match="64 hex"):
        SignatureEnvelope.from_dict({**payload, "digest": "sha256:short"})
    with pytest.raises(SignatureFormatError, match="64 hex"):
        SignatureEnvelope.from_dict({**payload, "digest": "sha256:" + "z" * 64})


def test_verify_envelope_mismatches(keypair, payload_writer, manifest_dict, log_path: Path) -> None:
    path = payload_writer(manifest_dict)
    raw = path.read_bytes()
    envelope = create_envelope(raw, load_private_key(keypair.private_key_path), "manifest")
    public = load_public_key(keypair.public_key_path)
    wrong_digest = replace(envelope, digest="sha256:" + "0" * 64)
    assert verify_envelope(raw, wrong_digest, public).valid is False
    zero_public = b"\x00" * 32
    wrong_public = replace(
        envelope,
        public_key=zero_public,
        key_id="sha256:" + sha256_hex(zero_public),
    )
    assert verify_envelope(raw, wrong_public, public).valid is False
    assert verify_envelope(raw, envelope, public).valid
    assert verify_envelope(b"tampered", envelope, public).valid is False


def test_signature_file_helpers(keypair, payload_writer, manifest_dict, log_path: Path) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path, log_path=log_path)
    assert verify_signature_file(
        path.read_bytes(), result.signature_path, keypair.public_key_path
    ).valid
    assert signature_digest_for_file(result.signature_path) == sha256_digest(
        result.signature_path.read_bytes()
    )
    with pytest.raises(SigningError, match="cannot read"):
        signature_digest_for_file(path.with_name("missing.sig"))


def test_default_signature_path_and_result_serialization(
    keypair, payload_writer, manifest_dict, log_path: Path
) -> None:
    path = payload_writer(manifest_dict)
    result = sign_payload(path, keypair.private_key_path, log_path=log_path)
    assert default_signature_path("a/manifest.json") == Path("a/manifest.json.sig")
    payload = result.to_dict()
    assert payload["signature"]["payload_type"] == "manifest"
    assert payload["log"]["entry"]["seq"] == 0


def test_write_signature_standalone(
    keypair, payload_writer, manifest_dict, log_path: Path, tmp_path: Path
) -> None:
    path = payload_writer(manifest_dict)
    envelope = create_envelope(
        path.read_bytes(), load_private_key(keypair.private_key_path), "manifest"
    )
    target = write_signature(tmp_path / "standalone.sig", envelope)
    assert load_signature(target) == envelope
    directory = tmp_path / "directory"
    directory.mkdir()
    with pytest.raises(SigningError, match="cannot write signature"):
        write_signature(directory, envelope)


def test_sign_write_failure_and_verify_missing_payload(
    keypair, payload_writer, manifest_dict, log_path: Path, tmp_path: Path
) -> None:
    path = payload_writer(manifest_dict)
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(SigningError, match="cannot write signature"):
        sign_payload(
            path,
            keypair.private_key_path,
            signature_path=blocker / "sig",
            log_path=log_path,
        )
    with pytest.raises(SigningError, match="cannot read payload"):
        verify_payload(tmp_path / "missing.json", tmp_path / "sig", keypair.public_key_path)


def test_signature_file_load_errors(tmp_path: Path) -> None:
    with pytest.raises(SignatureFormatError, match="cannot read"):
        load_signature(tmp_path / "missing.sig")
    path = tmp_path / "bad.sig"
    path.write_bytes(b"\xff")
    with pytest.raises(SignatureFormatError, match="UTF-8"):
        load_signature(path)
    path.write_text('{"a":1,"a":2}', encoding="utf-8")
    with pytest.raises(SignatureFormatError, match="duplicate key"):
        load_signature(path)

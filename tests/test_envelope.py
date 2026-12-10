from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from agent_supply.envelope import (
    SignatureEnvelope,
    SignatureFormatError,
    create_envelope,
    load_signature,
    verify_envelope,
)
from agent_supply.keys import load_private_key, load_public_key
from agent_supply.util import b64url_encode


def make_envelope(keypair, payload_writer, manifest_dict):
    path = payload_writer(manifest_dict)
    raw = path.read_bytes()
    return (
        raw,
        create_envelope(
            raw,
            load_private_key(keypair.private_key_path),
            "manifest",
            manifest_dict["publisher_did"],
        ),
    )


def test_constructor_validation(keypair, payload_writer, manifest_dict) -> None:
    _, envelope = make_envelope(keypair, payload_writer, manifest_dict)
    with pytest.raises(SignatureFormatError, match="version"):
        replace(envelope, version=2)
    with pytest.raises(SignatureFormatError, match="algorithm"):
        replace(envelope, algorithm="rsa")
    with pytest.raises(SignatureFormatError, match="payload_type"):
        replace(envelope, payload_type="other")
    with pytest.raises(SignatureFormatError, match="publisher_did"):
        replace(envelope, publisher_did="bad")
    with pytest.raises(SignatureFormatError, match="public key"):
        replace(envelope, public_key=b"short")
    with pytest.raises(SignatureFormatError, match="signature"):
        replace(envelope, signature=b"short")
    with pytest.raises(SignatureFormatError, match="key_id"):
        replace(envelope, key_id="sha256:" + "0" * 64)


def test_from_dict_validation(keypair, payload_writer, manifest_dict) -> None:
    raw, envelope = make_envelope(keypair, payload_writer, manifest_dict)
    payload = envelope.to_dict()
    for field in (
        "version",
        "algorithm",
        "key_id",
        "public_key",
        "digest",
        "signature",
        "payload_type",
        "publisher_did",
    ):
        broken = dict(payload)
        del broken[field]
        with pytest.raises(SignatureFormatError, match="missing or unknown"):
            SignatureEnvelope.from_dict(broken)
    with pytest.raises(SignatureFormatError, match="missing or unknown"):
        SignatureEnvelope.from_dict({**payload, "extra": 1})
    with pytest.raises(SignatureFormatError, match="root"):
        SignatureEnvelope.from_dict([])
    with pytest.raises(SignatureFormatError, match="keys"):
        SignatureEnvelope.from_dict({1: "x"})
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
    with pytest.raises(SignatureFormatError, match="public key"):
        SignatureEnvelope.from_dict({**payload, "public_key": b64url_encode(b"x")})
    with pytest.raises(SignatureFormatError, match="signature"):
        SignatureEnvelope.from_dict({**payload, "signature": b64url_encode(b"x")})
    with pytest.raises(SignatureFormatError, match="payload_type"):
        SignatureEnvelope.from_dict({**payload, "payload_type": []})
    with pytest.raises(SignatureFormatError, match="key_id"):
        SignatureEnvelope.from_dict({**payload, "key_id": "bad"})
    with pytest.raises(SignatureFormatError, match="key_id"):
        SignatureEnvelope.from_dict({**payload, "key_id": "sha256:short"})
    with pytest.raises(SignatureFormatError, match="key_id"):
        SignatureEnvelope.from_dict({**payload, "key_id": "sha256:" + "z" * 64})
    assert SignatureEnvelope.from_dict(payload) == envelope
    assert verify_envelope(raw, envelope, load_public_key(keypair.public_key_path)).valid


def test_load_signature_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "bad.sig"
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(SignatureFormatError, match="invalid JSON"):
        load_signature(path)

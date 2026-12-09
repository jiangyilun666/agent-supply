from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_supply.keys import (
    PRIVATE_KEY_TYPE,
    PUBLIC_KEY_TYPE,
    KeyFileError,
    create_keypair,
    default_public_key_path,
    key_id_for,
    load_private_key,
    load_public_key,
    write_keypair,
)
from agent_supply.util import b64url_encode


def test_keypair_generation_and_round_trip(keypair) -> None:
    private = load_private_key(keypair.private_key_path)
    public = load_public_key(keypair.public_key_path)
    assert private.seed == keypair.private_key.seed
    assert private.public_key == public.public_key
    assert private.key_id == public.key_id == key_id_for(public.public_key)
    assert private.public_identity() == public


def test_key_files_do_not_store_seed_in_public_file(keypair) -> None:
    public_payload = json.loads(keypair.public_key_path.read_text(encoding="utf-8"))
    assert "private_key" not in public_payload
    private_payload = json.loads(keypair.private_key_path.read_text(encoding="utf-8"))
    assert len(private_payload["private_key"]) > 20
    assert private_payload["type"] == PRIVATE_KEY_TYPE
    assert public_payload["type"] == PUBLIC_KEY_TYPE


def test_default_public_path() -> None:
    assert default_public_key_path("dir/demo.key") == Path("dir/demo.pub")
    assert default_public_key_path("dir/demo") == Path("dir/demo.pub")


def test_create_keypair_is_random() -> None:
    first, _ = create_keypair()
    second, _ = create_keypair()
    assert first.seed != second.seed


def test_write_keypair_refuses_overwrite(tmp_path: Path) -> None:
    write_keypair(tmp_path / "demo.key")
    with pytest.raises(KeyFileError, match="overwrite"):
        write_keypair(tmp_path / "demo.key")
    with pytest.raises(KeyFileError, match="overwrite"):
        write_keypair(tmp_path / "other.key", tmp_path / "demo.pub")


def test_write_keypair_force_and_same_path(tmp_path: Path) -> None:
    first = write_keypair(tmp_path / "demo.key")
    second = write_keypair(tmp_path / "demo.key", force=True)
    assert first.private_key.seed != second.private_key.seed
    with pytest.raises(KeyFileError, match="different"):
        write_keypair(tmp_path / "same", tmp_path / "same")


def test_write_json_failure_is_wrapped(tmp_path: Path, monkeypatch) -> None:
    import agent_supply.keys as keys_module

    def fail(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(keys_module, "atomic_write_text", fail)
    with pytest.raises(KeyFileError, match="cannot write key file"):
        write_keypair(tmp_path / "new.key")


def test_write_keypair_public_failure_removes_new_private(tmp_path: Path, monkeypatch) -> None:
    import agent_supply.keys as keys_module

    calls = {"count": 0}
    original = keys_module._write_json

    def fail_second(path, payload, *, mode):
        calls["count"] += 1
        if calls["count"] == 2:
            raise KeyFileError("public write failed")
        return original(path, payload, mode=mode)

    monkeypatch.setattr(keys_module, "_write_json", fail_second)
    target = tmp_path / "new.key"
    with pytest.raises(KeyFileError, match="public write failed"):
        write_keypair(target)
    assert not target.exists()


def _private_payload(keypair) -> dict:
    return json.loads(keypair.private_key_path.read_text(encoding="utf-8"))


def _public_payload(keypair) -> dict:
    return json.loads(keypair.public_key_path.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "field", ["type", "version", "algorithm", "key_id", "public_key", "private_key"]
)
def test_load_private_rejects_missing_field(keypair, tmp_path: Path, field: str) -> None:
    payload = _private_payload(keypair)
    del payload[field]
    path = tmp_path / "broken.key"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(KeyFileError, match="missing"):
        load_private_key(path)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("type", "wrong", "not an agent-supply-private-key"),
        ("version", 2, "unsupported key version"),
        ("version", True, "unsupported key version"),
        ("algorithm", "rsa", "unsupported key algorithm"),
        ("key_id", "sha256:" + "0" * 64, "key_id"),
        ("public_key", "not base64!", "invalid public_key"),
        ("public_key", b64url_encode(b"x"), "32 bytes"),
        ("private_key", "not base64!", "invalid private_key"),
        ("private_key", b64url_encode(b"x"), "32 bytes"),
    ],
)
def test_load_private_rejects_bad_fields(
    keypair, tmp_path: Path, field: str, value, message: str
) -> None:
    payload = _private_payload(keypair)
    payload[field] = value
    path = tmp_path / "broken.key"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(KeyFileError, match=message):
        load_private_key(path)


def test_load_private_rejects_public_mismatch(keypair, tmp_path: Path) -> None:
    payload = _private_payload(keypair)
    payload["private_key"] = b64url_encode(b"x" * 32)
    path = tmp_path / "broken.key"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(KeyFileError, match="does not match"):
        load_private_key(path)


def test_load_private_rejects_unknown_field(keypair, tmp_path: Path) -> None:
    payload = _private_payload(keypair)
    payload["extra"] = True
    path = tmp_path / "broken.key"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(KeyFileError, match="unknown"):
        load_private_key(path)


def test_load_public_rejects_bad_fields(keypair, tmp_path: Path) -> None:
    payload = _public_payload(keypair)
    payload["type"] = "wrong"
    path = tmp_path / "broken.pub"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(KeyFileError, match="not an agent-supply-public-key"):
        load_public_key(path)


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"\xff", "not valid UTF-8"),
        (b"{", "invalid JSON"),
        (b'{"type":"x","type":"y"}', "duplicate key"),
        (b"[]", "root must be an object"),
    ],
)
def test_load_key_invalid_json(tmp_path: Path, raw: bytes, message: str) -> None:
    path = tmp_path / "broken.key"
    path.write_bytes(raw)
    with pytest.raises(KeyFileError, match=message):
        load_public_key(path)


def test_load_key_missing_file(tmp_path: Path) -> None:
    with pytest.raises(KeyFileError, match="cannot read"):
        load_public_key(tmp_path / "missing.pub")
    with pytest.raises(KeyFileError, match="cannot read"):
        load_private_key(tmp_path / "missing.key")

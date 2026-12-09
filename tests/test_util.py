from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_supply.util import (
    DuplicateKeyError,
    EncodingError,
    atomic_write_bytes,
    atomic_write_text,
    b64url_decode,
    b64url_encode,
    canonical_json,
    loads_strict,
    sha256_digest,
    sha256_hex,
)


def test_base64url_round_trip() -> None:
    for data in (b"", b"\x00\xff", b"hello world", bytes(range(64))):
        assert b64url_decode(b64url_encode(data)) == data
    assert "=" not in b64url_encode(b"\xff")


@pytest.mark.parametrize("value", ["!!!!", "a", None, 123])
def test_base64url_rejects_invalid_values(value) -> None:
    with pytest.raises(EncodingError):
        b64url_decode(value)  # type: ignore[arg-type]


def test_hashing_helpers() -> None:
    assert sha256_hex(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert sha256_digest(b"x") == "sha256:" + sha256_hex(b"x")


def test_canonical_json_is_deterministic() -> None:
    assert canonical_json({"b": 2, "a": 1}) == '{"a":1,"b":2}'
    assert canonical_json({"unicode": "héllo"}) == '{"unicode":"héllo"}'


def test_loads_strict_rejects_duplicate_keys() -> None:
    assert loads_strict('{"a": 1}') == {"a": 1}
    with pytest.raises(DuplicateKeyError, match="duplicate key"):
        loads_strict('{"a": 1, "a": 2}')


def test_atomic_write_text_and_bytes(tmp_path: Path) -> None:
    text_path = atomic_write_text(tmp_path / "nested" / "file.txt", "hello")
    assert text_path.read_text(encoding="utf-8") == "hello"
    byte_path = atomic_write_bytes(tmp_path / "blob.bin", b"\x00\x01")
    assert byte_path.read_bytes() == b"\x00\x01"


def test_atomic_write_failure_cleans_temp_file(tmp_path: Path) -> None:
    directory = tmp_path / "directory"
    directory.mkdir()
    with pytest.raises(OSError):
        atomic_write_text(directory, "content")
    assert not any(path.name.endswith(".tmp") for path in tmp_path.iterdir())


def test_json_round_trip_with_unicode(tmp_path: Path) -> None:
    path = tmp_path / "data.json"
    atomic_write_text(path, json.dumps({"héllo": "世界"}, ensure_ascii=False))
    assert json.loads(path.read_text(encoding="utf-8")) == {"héllo": "世界"}

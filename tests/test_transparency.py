from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_supply.merkle import EMPTY_ROOT
from agent_supply.transparency import (
    ZERO_HASH,
    Checkpoint,
    LogEntry,
    LogFormatError,
    LogIntegrityError,
    TransparencyLog,
)
from agent_supply.util import canonical_json, sha256_digest

FIXED_TIME = "2026-01-02T03:04:05Z"


def make_digest(value: str) -> str:
    return sha256_digest(value.encode())


def append_entries(log: TransparencyLog, count: int) -> None:
    for index in range(count):
        log.append(
            manifest_digest=make_digest(f"manifest-{index}"),
            signature_digest=make_digest(f"signature-{index}"),
            key_id=make_digest("key"),
        )


def test_empty_log_and_checkpoint(log_path: Path) -> None:
    log = TransparencyLog(log_path, clock=lambda: FIXED_TIME)
    entries, tree, checkpoint = log.load()
    assert entries == []
    assert tree.root == EMPTY_ROOT
    assert checkpoint.tree_size == 0
    assert checkpoint.root_hash == EMPTY_ROOT
    assert not log_path.exists()


def test_append_entry_and_sidecar_checkpoint(log_path: Path) -> None:
    log = TransparencyLog(log_path, clock=lambda: FIXED_TIME)
    result = log.append(
        manifest_digest=make_digest("manifest"),
        signature_digest=make_digest("signature"),
        key_id=make_digest("key"),
    )
    assert result.entry.seq == 0
    assert result.entry.previous_leaf_hash == ZERO_HASH
    assert result.tree_size == 1
    assert result.proof.verify()
    assert log_path.exists()
    assert Path(str(log_path) + ".head.json").exists()
    entries, tree, checkpoint = log.load()
    assert entries == [result.entry]
    assert tree.root == checkpoint.root_hash == result.root_hash


def test_one_hundred_appends_and_all_inclusion_proofs(log_path: Path) -> None:
    log = TransparencyLog(log_path, clock=lambda: FIXED_TIME)
    append_entries(log, 100)
    entries, tree, checkpoint = log.load()
    assert len(entries) == 100
    assert tree.size == 100
    assert checkpoint.tree_size == 100
    for index in range(100):
        result = log.verify_inclusion(index)
        assert result.valid is True
        assert result.entry is not None
        assert result.entry.seq == index
        assert result.proof is not None
        assert result.proof.verify()
    assert log.verify_inclusion(100).valid is False


def test_find_latest_and_specific_index(log_path: Path) -> None:
    log = TransparencyLog(log_path, clock=lambda: FIXED_TIME)
    append_entries(log, 3)
    manifest = make_digest("manifest-1")
    signature = make_digest("signature-1")
    found = log.find(manifest_digest=manifest, signature_digest=signature)
    assert found is not None and found.seq == 1
    assert log.find(manifest_digest=manifest, signature_digest=signature, index=1) == found
    assert log.find(manifest_digest=manifest, signature_digest=signature, index=0) is None
    assert (
        log.find(
            manifest_digest=make_digest("missing"),
            signature_digest=signature,
        )
        is None
    )
    assert log.find(manifest_digest=manifest, signature_digest=signature, index=99) is None


def test_trusted_root_anchoring(log_path: Path) -> None:
    log = TransparencyLog(log_path, clock=lambda: FIXED_TIME)
    append_entries(log, 4)
    _, _, checkpoint = log.load()
    valid = log.verify_inclusion(2, trusted_root=checkpoint.root_hash)
    assert valid.valid is True
    prefixed = log.verify_inclusion(2, trusted_root="sha256:" + checkpoint.root_hash)
    assert prefixed.valid is True
    wrong = log.verify_inclusion(2, trusted_root="0" * 64)
    assert wrong.valid is False
    assert "trusted root" in wrong.reason
    malformed = log.verify_inclusion(2, trusted_root="not-a-root")
    assert malformed.valid is False
    assert "trusted root" in malformed.reason


def test_log_entry_serialization_and_validation() -> None:
    entry = LogEntry.create(
        seq=0,
        timestamp=FIXED_TIME,
        manifest_digest=make_digest("m"),
        signature_digest=make_digest("s"),
        key_id=make_digest("k"),
        previous_leaf_hash=ZERO_HASH,
    )
    payload = entry.to_dict()
    assert LogEntry.from_dict(payload) == entry
    assert entry.expected_leaf_hash() == entry.leaf_hash
    assert canonical_json(entry.payload())
    with pytest.raises(LogIntegrityError, match="leaf hash"):
        LogEntry.from_dict({**payload, "timestamp": "2026-02-02T00:00:00Z"})


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("version", 2, "version/type"),
        ("version", True, "version/type"),
        ("type", "wrong", "version/type"),
        ("seq", "0", "seq"),
        ("timestamp", "not-a-date", "ISO 8601"),
        ("manifest_digest", "md5:abc", "sha256"),
        ("signature_digest", "sha256:short", "64-character"),
        ("key_id", "sha256:" + "z" * 64, "hexadecimal"),
        ("previous_leaf_hash", "short", "64-character"),
        ("leaf_hash", "short", "64-character"),
    ],
)
def test_log_entry_from_dict_rejects_bad_fields(field: str, value, message: str) -> None:
    entry = LogEntry.create(
        seq=0,
        timestamp=FIXED_TIME,
        manifest_digest=make_digest("m"),
        signature_digest=make_digest("s"),
        key_id=make_digest("k"),
        previous_leaf_hash=ZERO_HASH,
    )
    payload = entry.to_dict()
    payload[field] = value
    with pytest.raises((LogFormatError, LogIntegrityError), match=message):
        LogEntry.from_dict(payload)


def test_log_entry_from_dict_rejects_unknown_or_missing() -> None:
    entry = LogEntry.create(
        seq=0,
        timestamp=FIXED_TIME,
        manifest_digest=make_digest("m"),
        signature_digest=make_digest("s"),
        key_id=make_digest("k"),
        previous_leaf_hash=ZERO_HASH,
    )
    payload = entry.to_dict()
    with pytest.raises(LogFormatError, match="missing or unknown"):
        LogEntry.from_dict({**payload, "extra": True})
    del payload["leaf_hash"]
    with pytest.raises(LogFormatError, match="missing or unknown"):
        LogEntry.from_dict(payload)


def test_checkpoint_serialization_and_validation() -> None:
    checkpoint = Checkpoint(tree_size=2, root_hash="a" * 64)
    assert Checkpoint.from_dict(checkpoint.to_dict()) == checkpoint
    with pytest.raises(LogFormatError, match="unknown"):
        Checkpoint.from_dict({**checkpoint.to_dict(), "extra": 1})
    with pytest.raises(LogFormatError, match="version"):
        Checkpoint.from_dict({**checkpoint.to_dict(), "version": 2})
    with pytest.raises(LogFormatError, match="non-negative"):
        Checkpoint(tree_size=-1, root_hash="a" * 64)


def test_missing_checkpoint_with_entries_is_integrity_error(log_path: Path) -> None:
    log = TransparencyLog(log_path, clock=lambda: FIXED_TIME)
    append_entries(log, 1)
    Path(str(log_path) + ".head.json").unlink()
    with pytest.raises(LogIntegrityError, match="no checkpoint"):
        log.load()


def test_checkpoint_tree_size_and_root_mismatch(log_path: Path) -> None:
    log = TransparencyLog(log_path, clock=lambda: FIXED_TIME)
    append_entries(log, 2)
    checkpoint_path = Path(str(log_path) + ".head.json")
    checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    checkpoint["tree_size"] = 1
    checkpoint_path.write_text(json.dumps(checkpoint), encoding="utf-8")
    with pytest.raises(LogIntegrityError, match="tree_size"):
        log.load()
    checkpoint["tree_size"] = 2
    checkpoint["root_hash"] = "0" * 64
    checkpoint_path.write_text(json.dumps(checkpoint), encoding="utf-8")
    with pytest.raises(LogIntegrityError, match="root"):
        log.load()


def test_malformed_log_and_checkpoint_files(log_path: Path) -> None:
    log = TransparencyLog(log_path)
    log_path.write_bytes(b"\xff")
    with pytest.raises(LogFormatError, match="UTF-8"):
        log.load()
    log_path.write_text("not json\n", encoding="utf-8")
    with pytest.raises(LogFormatError, match="invalid JSON"):
        log.load()
    log_path.write_text('{"a":1,"a":2}\n', encoding="utf-8")
    with pytest.raises(LogFormatError, match="duplicate key"):
        log.load()
    log_path.write_text("[]\n", encoding="utf-8")
    with pytest.raises(LogFormatError, match="object"):
        log.load()


def test_malformed_checkpoint(log_path: Path) -> None:
    log = TransparencyLog(log_path)
    append_entries(log, 1)
    checkpoint_path = Path(str(log_path) + ".head.json")
    checkpoint_path.write_bytes(b"\xff")
    with pytest.raises(LogFormatError, match="UTF-8"):
        log.load()
    checkpoint_path.write_text("not json", encoding="utf-8")
    with pytest.raises(LogFormatError, match="invalid JSON"):
        log.load()
    checkpoint_path.write_text('{"version":1,"tree_size":1,"root_hash":"bad"}', encoding="utf-8")
    with pytest.raises(LogFormatError, match="64-character"):
        log.load()


def test_tampered_log_entry_is_detected(log_path: Path) -> None:
    log = TransparencyLog(log_path, clock=lambda: FIXED_TIME)
    append_entries(log, 3)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    payload = json.loads(lines[0])
    payload["timestamp"] = "2030-01-01T00:00:00Z"
    lines[0] = canonical_json(payload)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(LogIntegrityError, match="leaf hash"):
        log.load()


def test_consistent_rewrite_still_fails_checkpoint(log_path: Path) -> None:
    log = TransparencyLog(log_path, clock=lambda: FIXED_TIME)
    append_entries(log, 3)
    entries, _, _ = log.load()
    rewritten: list[LogEntry] = []
    previous = ZERO_HASH
    for entry in entries:
        changed = LogEntry.create(
            seq=entry.seq,
            timestamp="2030-01-01T00:00:00Z",
            manifest_digest=entry.manifest_digest,
            signature_digest=entry.signature_digest,
            key_id=entry.key_id,
            previous_leaf_hash=previous,
        )
        rewritten.append(changed)
        previous = changed.leaf_hash
    log_path.write_text(
        "\n".join(canonical_json(entry.to_dict()) for entry in rewritten) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(LogIntegrityError, match="root"):
        log.load()


def test_broken_hash_chain_and_sequence(log_path: Path) -> None:
    log = TransparencyLog(log_path, clock=lambda: FIXED_TIME)
    append_entries(log, 2)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    second = json.loads(lines[1])
    second["previous_leaf_hash"] = "0" * 64
    # Recompute the leaf so the only detectable defect is the chain.
    from agent_supply.merkle import leaf_hash

    payload = {key: value for key, value in second.items() if key != "leaf_hash"}
    second["leaf_hash"] = leaf_hash(canonical_json(payload).encode())
    lines[1] = canonical_json(second)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(LogIntegrityError, match="chain"):
        log.load()
    lines[1] = canonical_json(json.loads(lines[0]))
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(LogIntegrityError):
        log.load()


def test_append_is_rolled_back_when_checkpoint_write_fails(log_path: Path, monkeypatch) -> None:
    import agent_supply.transparency as transparency_module

    log = TransparencyLog(log_path, clock=lambda: FIXED_TIME)
    append_entries(log, 1)
    previous = log_path.read_bytes()

    def fail(*args, **kwargs):
        raise OSError("checkpoint write failed")

    monkeypatch.setattr(transparency_module, "atomic_write_text", fail)
    with pytest.raises(OSError, match="checkpoint write failed"):
        append_entries(log, 1)
    assert log_path.read_bytes() == previous
    entries, _, _ = log.load()
    assert len(entries) == 1


def test_append_rejects_invalid_digests(log_path: Path) -> None:
    log = TransparencyLog(log_path)
    with pytest.raises(LogFormatError, match="manifest_digest"):
        log.append(
            manifest_digest="bad",
            signature_digest=make_digest("s"),
            key_id=make_digest("k"),
        )


def test_log_entry_create_validation() -> None:
    with pytest.raises(LogFormatError, match="non-negative"):
        LogEntry.create(
            seq=-1,
            timestamp=FIXED_TIME,
            manifest_digest=make_digest("m"),
            signature_digest=make_digest("s"),
            key_id=make_digest("k"),
            previous_leaf_hash=ZERO_HASH,
        )
    with pytest.raises(LogFormatError, match="timestamp"):
        LogEntry.create(
            seq=0,
            timestamp="",
            manifest_digest=make_digest("m"),
            signature_digest=make_digest("s"),
            key_id=make_digest("k"),
            previous_leaf_hash=ZERO_HASH,
        )


def test_inclusion_result_and_append_result_serialization(log_path: Path) -> None:
    log = TransparencyLog(log_path, clock=lambda: FIXED_TIME)
    result = log.append(
        manifest_digest=make_digest("m"),
        signature_digest=make_digest("s"),
        key_id=make_digest("k"),
    )
    assert result.to_dict()["entry"]["seq"] == 0
    inclusion = log.verify_inclusion(0)
    payload = inclusion.to_dict()
    assert payload["valid"] is True
    assert payload["entry"]["seq"] == 0
    assert payload["proof"]["tree_size"] == 1

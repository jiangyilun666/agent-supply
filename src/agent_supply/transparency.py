"""Append-only transparency log with RFC 6962 Merkle inclusion proofs.

The local log is a JSONL file.  Each entry is hash-chained to its predecessor,
and every entry is a Merkle leaf.  A checkpoint records the current tree size
and root.  ``verify-log --root`` lets a client supply a previously published
root as an external anchor; without an external anchor, a local attacker who
can rewrite both the log and its checkpoint is out of scope.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .merkle import EMPTY_ROOT, MerkleError, MerkleProof, MerkleTree, leaf_hash
from .util import (
    DuplicateKeyError,
    atomic_write_text,
    canonical_json,
    loads_strict,
)

LOG_VERSION = 1
ENTRY_TYPE = "agent-supply-signature"
CHECKPOINT_VERSION = 1
ZERO_HASH = "0" * 64
_ENTRY_FIELDS = frozenset(
    {
        "version",
        "type",
        "seq",
        "timestamp",
        "manifest_digest",
        "signature_digest",
        "key_id",
        "previous_leaf_hash",
        "leaf_hash",
    }
)
_CHECKPOINT_FIELDS = frozenset({"version", "tree_size", "root_hash"})


class TransparencyError(ValueError):
    """Base class for transparency-log errors."""


class LogFormatError(TransparencyError):
    """The log or checkpoint is malformed."""


class LogIntegrityError(TransparencyError):
    """Hashes, chain links, or checkpoint roots do not agree."""


def _require_hex(value: Any, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise LogFormatError(f"{label} must be a 64-character hexadecimal value")
    try:
        int(value, 16)
    except ValueError as exc:
        raise LogFormatError(f"{label} must be hexadecimal") from exc
    return value.lower()


def _require_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        raise LogFormatError(f"{label} must use the sha256:<hex> format")
    return "sha256:" + _require_hex(value[7:], label)


def _validate_timestamp(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise LogFormatError("timestamp must be a non-empty string")
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise LogFormatError("timestamp must be ISO 8601") from exc
    return value


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class LogEntry:
    seq: int
    timestamp: str
    manifest_digest: str
    signature_digest: str
    key_id: str
    previous_leaf_hash: str
    leaf_hash: str

    def __post_init__(self) -> None:
        if type(self.seq) is not int or self.seq < 0:
            raise LogFormatError("seq must be a non-negative integer")
        _validate_timestamp(self.timestamp)
        _require_digest(self.manifest_digest, "manifest_digest")
        _require_digest(self.signature_digest, "signature_digest")
        _require_digest(self.key_id, "key_id")
        _require_hex(self.previous_leaf_hash, "previous_leaf_hash")
        _require_hex(self.leaf_hash, "leaf_hash")

    def payload(self) -> dict[str, Any]:
        return {
            "version": LOG_VERSION,
            "type": ENTRY_TYPE,
            "seq": self.seq,
            "timestamp": self.timestamp,
            "manifest_digest": self.manifest_digest,
            "signature_digest": self.signature_digest,
            "key_id": self.key_id,
            "previous_leaf_hash": self.previous_leaf_hash,
        }

    def canonical_bytes(self) -> bytes:
        return canonical_json(self.payload()).encode("utf-8")

    def expected_leaf_hash(self) -> str:
        return leaf_hash(self.canonical_bytes())

    def to_dict(self) -> dict[str, Any]:
        return {**self.payload(), "leaf_hash": self.leaf_hash}

    @classmethod
    def create(
        cls,
        *,
        seq: int,
        timestamp: str,
        manifest_digest: str,
        signature_digest: str,
        key_id: str,
        previous_leaf_hash: str,
    ) -> LogEntry:
        payload = cls(
            seq=seq,
            timestamp=timestamp,
            manifest_digest=manifest_digest,
            signature_digest=signature_digest,
            key_id=key_id,
            previous_leaf_hash=previous_leaf_hash,
            leaf_hash=ZERO_HASH,
        )
        return cls(
            seq=seq,
            timestamp=timestamp,
            manifest_digest=manifest_digest,
            signature_digest=signature_digest,
            key_id=key_id,
            previous_leaf_hash=previous_leaf_hash,
            leaf_hash=payload.expected_leaf_hash(),
        )

    @classmethod
    def from_dict(cls, data: Any) -> LogEntry:
        if not isinstance(data, dict):
            raise LogFormatError("log entry must be an object")
        unknown = sorted(set(data) - _ENTRY_FIELDS)
        missing = sorted(_ENTRY_FIELDS - set(data))
        if unknown or missing:
            raise LogFormatError("log entry has missing or unknown fields")
        if (
            type(data["version"]) is not int
            or data["version"] != LOG_VERSION
            or data["type"] != ENTRY_TYPE
        ):
            raise LogFormatError("unsupported log entry version/type")
        if type(data["seq"]) is not int:
            raise LogFormatError("log entry seq must be an integer")
        entry = cls(
            seq=data["seq"],
            timestamp=_validate_timestamp(data["timestamp"]),
            manifest_digest=_require_digest(data["manifest_digest"], "manifest_digest"),
            signature_digest=_require_digest(data["signature_digest"], "signature_digest"),
            key_id=_require_digest(data["key_id"], "key_id"),
            previous_leaf_hash=_require_hex(data["previous_leaf_hash"], "previous_leaf_hash"),
            leaf_hash=_require_hex(data["leaf_hash"], "leaf_hash"),
        )
        if entry.leaf_hash != entry.expected_leaf_hash():
            raise LogIntegrityError(f"log entry {entry.seq} leaf hash mismatch")
        return entry


@dataclass(frozen=True)
class Checkpoint:
    tree_size: int
    root_hash: str

    def __post_init__(self) -> None:
        if type(self.tree_size) is not int or self.tree_size < 0:
            raise LogFormatError("checkpoint tree_size must be a non-negative integer")
        _require_hex(self.root_hash, "checkpoint root")

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": CHECKPOINT_VERSION,
            "tree_size": self.tree_size,
            "root_hash": self.root_hash,
        }

    @classmethod
    def from_dict(cls, data: Any) -> Checkpoint:
        if not isinstance(data, dict):
            raise LogFormatError("checkpoint must be an object")
        if set(data) != _CHECKPOINT_FIELDS:
            raise LogFormatError("checkpoint has missing or unknown fields")
        if type(data["version"]) is not int or data["version"] != CHECKPOINT_VERSION:
            raise LogFormatError("unsupported checkpoint version")
        if type(data["tree_size"]) is not int:
            raise LogFormatError("checkpoint tree_size must be an integer")
        return cls(
            tree_size=data["tree_size"],
            root_hash=_require_hex(data["root_hash"], "checkpoint root"),
        )


@dataclass(frozen=True)
class AppendResult:
    entry: LogEntry
    tree_size: int
    root_hash: str
    proof: MerkleProof

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry": self.entry.to_dict(),
            "tree_size": self.tree_size,
            "root_hash": self.root_hash,
            "proof": self.proof.to_dict(),
        }


@dataclass(frozen=True)
class InclusionResult:
    valid: bool
    reason: str
    entry: LogEntry | None
    tree_size: int
    root_hash: str
    proof: MerkleProof | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "reason": self.reason,
            "entry": self.entry.to_dict() if self.entry else None,
            "tree_size": self.tree_size,
            "root_hash": self.root_hash,
            "proof": self.proof.to_dict() if self.proof else None,
        }


class TransparencyLog:
    def __init__(
        self,
        path: str | Path,
        checkpoint_path: str | Path | None = None,
        *,
        clock: Callable[[], str] = _utc_timestamp,
    ) -> None:
        self.path = Path(path)
        self.checkpoint_path = (
            Path(checkpoint_path)
            if checkpoint_path is not None
            else Path(str(self.path) + ".head.json")
        )
        self._clock = clock

    def _read_entries(self) -> list[LogEntry]:
        if not self.path.exists():
            return []
        try:
            raw = self.path.read_bytes()
        except OSError as exc:
            raise LogFormatError(f"cannot read transparency log {self.path}: {exc}") from exc
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise LogFormatError("transparency log is not valid UTF-8") from exc
        entries: list[LogEntry] = []
        for number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                data = loads_strict(line)
            except DuplicateKeyError as exc:
                raise LogFormatError(f"log line {number}: {exc}") from exc
            except json.JSONDecodeError as exc:
                raise LogFormatError(f"log line {number}: invalid JSON: {exc.msg}") from exc
            try:
                entry = LogEntry.from_dict(data)
            except TransparencyError as exc:
                raise type(exc)(f"log line {number}: {exc}") from exc
            if entry.seq != len(entries):
                raise LogIntegrityError(f"log line {number}: non-contiguous sequence")
            expected_prev = entries[-1].leaf_hash if entries else ZERO_HASH
            if entry.previous_leaf_hash != expected_prev:
                raise LogIntegrityError(f"log line {number}: broken hash chain")
            entries.append(entry)
        return entries

    def _read_checkpoint(self) -> Checkpoint | None:
        if not self.checkpoint_path.exists():
            return None
        try:
            raw = self.checkpoint_path.read_bytes()
        except OSError as exc:
            raise LogFormatError(f"cannot read checkpoint: {exc}") from exc
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise LogFormatError("checkpoint is not valid UTF-8") from exc
        try:
            data = loads_strict(text)
        except DuplicateKeyError as exc:
            raise LogFormatError(f"checkpoint: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise LogFormatError(f"checkpoint: invalid JSON: {exc.msg}") from exc
        try:
            return Checkpoint.from_dict(data)
        except TransparencyError as exc:
            raise type(exc)(f"checkpoint: {exc}") from exc

    def load(self) -> tuple[list[LogEntry], MerkleTree, Checkpoint]:
        entries = self._read_entries()
        tree = MerkleTree(entry.leaf_hash for entry in entries)
        checkpoint = self._read_checkpoint()
        if checkpoint is None:
            if entries:
                raise LogIntegrityError("transparency log has entries but no checkpoint")
            checkpoint = Checkpoint(tree_size=0, root_hash=EMPTY_ROOT)
        if checkpoint.tree_size != len(entries):
            raise LogIntegrityError("checkpoint tree_size does not match the log")
        if checkpoint.root_hash != tree.root:
            raise LogIntegrityError("checkpoint root does not match the log")
        return entries, tree, checkpoint

    def append(
        self,
        *,
        manifest_digest: str,
        signature_digest: str,
        key_id: str,
    ) -> AppendResult:
        entries, _tree, _ = self.load()
        manifest_digest = _require_digest(manifest_digest, "manifest_digest")
        signature_digest = _require_digest(signature_digest, "signature_digest")
        key_id = _require_digest(key_id, "key_id")
        previous = entries[-1].leaf_hash if entries else ZERO_HASH
        entry = LogEntry.create(
            seq=len(entries),
            timestamp=self._clock(),
            manifest_digest=manifest_digest,
            signature_digest=signature_digest,
            key_id=key_id,
            previous_leaf_hash=previous,
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        existed = self.path.exists()
        size_before = self.path.stat().st_size if existed else 0
        line = canonical_json(entry.to_dict()) + "\n"
        try:
            with self.path.open("ab") as handle:
                handle.write(line.encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            new_tree = MerkleTree([*[item.leaf_hash for item in entries], entry.leaf_hash])
            checkpoint = Checkpoint(tree_size=new_tree.size, root_hash=new_tree.root)
            atomic_write_text(
                self.checkpoint_path,
                canonical_json(checkpoint.to_dict()) + "\n",
            )
        except BaseException:
            try:
                with self.path.open("r+b") as handle:
                    handle.truncate(size_before)
                    handle.flush()
                    os.fsync(handle.fileno())
                if not existed:
                    self.path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        proof = new_tree.proof(entry.seq)
        return AppendResult(
            entry=entry,
            tree_size=new_tree.size,
            root_hash=new_tree.root,
            proof=proof,
        )

    def find(
        self,
        *,
        manifest_digest: str,
        signature_digest: str,
        index: int | None = None,
    ) -> LogEntry | None:
        entries, _, _ = self.load()
        manifest_digest = _require_digest(manifest_digest, "manifest_digest")
        signature_digest = _require_digest(signature_digest, "signature_digest")
        if index is not None:
            if not 0 <= index < len(entries):
                return None
            candidate = entries[index]
            if (
                candidate.manifest_digest == manifest_digest
                and candidate.signature_digest == signature_digest
            ):
                return candidate
            return None
        for entry in reversed(entries):
            if (
                entry.manifest_digest == manifest_digest
                and entry.signature_digest == signature_digest
            ):
                return entry
        return None

    def verify_inclusion(
        self,
        index: int,
        *,
        trusted_root: str | None = None,
    ) -> InclusionResult:
        entries, tree, checkpoint = self.load()
        if not 0 <= index < len(entries):
            return InclusionResult(
                valid=False,
                reason="log index is outside the tree",
                entry=None,
                tree_size=len(entries),
                root_hash=checkpoint.root_hash,
                proof=None,
            )
        root = checkpoint.root_hash
        if trusted_root is not None:
            try:
                normalized = trusted_root.removeprefix("sha256:").lower()
                if len(normalized) != 64 or any(
                    character not in "0123456789abcdef" for character in normalized
                ):
                    raise LogFormatError("trusted root must be 64 hex characters")
            except (AttributeError, LogFormatError) as exc:
                return InclusionResult(
                    valid=False,
                    reason=str(exc),
                    entry=None,
                    tree_size=len(entries),
                    root_hash=root,
                    proof=None,
                )
            if normalized != root:
                return InclusionResult(
                    valid=False,
                    reason="trusted root does not match the local checkpoint",
                    entry=entries[index],
                    tree_size=len(entries),
                    root_hash=root,
                    proof=None,
                )
        proof = tree.proof(index)
        valid = proof.verify() and proof.root_hash == root
        return InclusionResult(
            valid=valid,
            reason="inclusion proof valid" if valid else "inclusion proof invalid",
            entry=entries[index],
            tree_size=len(entries),
            root_hash=root,
            proof=proof,
        )


__all__ = [
    "ZERO_HASH",
    "AppendResult",
    "Checkpoint",
    "InclusionResult",
    "LogEntry",
    "LogFormatError",
    "LogIntegrityError",
    "TransparencyError",
    "TransparencyLog",
]

# Keep MerkleError imported for callers that catch a single error family.
_ = MerkleError

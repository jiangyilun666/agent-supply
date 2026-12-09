"""RFC 6962-style Merkle tree with inclusion proofs.

Leaf:  SHA256(0x00 || data)
Node:  SHA256(0x01 || left || right)
Empty: SHA256("")

The tree splits at the largest power of two smaller than the leaf count.  This
keeps the root stable as leaves are appended and matches the structure used by
Certificate Transparency.  Each proof step records whether the sibling is on
the left or right, which is necessary for the final promoted leaf at odd sizes.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

EMPTY_ROOT = hashlib.sha256(b"").hexdigest()
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


class MerkleError(ValueError):
    """Raised for malformed tree/proof data."""


def _require_hash(value: str, label: str = "hash") -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise MerkleError(f"{label} must be a 64-character hexadecimal value")
    try:
        int(value, 16)
    except ValueError as exc:
        raise MerkleError(f"{label} must be hexadecimal") from exc
    return value.lower()


def leaf_hash(data: bytes) -> str:
    return hashlib.sha256(LEAF_PREFIX + data).hexdigest()


def node_hash(left: str, right: str) -> str:
    return hashlib.sha256(
        NODE_PREFIX + bytes.fromhex(_require_hash(left)) + bytes.fromhex(_require_hash(right))
    ).hexdigest()


def _largest_power_of_two_below(value: int) -> int:
    return 1 << ((value - 1).bit_length() - 1)


def _root(hashes: tuple[str, ...]) -> str:
    if not hashes:
        return EMPTY_ROOT
    if len(hashes) == 1:
        return hashes[0]
    split = _largest_power_of_two_below(len(hashes))
    return node_hash(_root(hashes[:split]), _root(hashes[split:]))


@dataclass(frozen=True)
class ProofStep:
    hash: str
    side: str

    def __post_init__(self) -> None:
        _require_hash(self.hash, "proof hash")
        if self.side not in {"left", "right"}:
            raise MerkleError("proof side must be 'left' or 'right'")

    def to_dict(self) -> dict[str, str]:
        return {"hash": self.hash, "side": self.side}

    @classmethod
    def from_dict(cls, data: Any) -> ProofStep:
        if not isinstance(data, dict) or set(data) != {"hash", "side"}:
            raise MerkleError("proof step must contain exactly hash and side")
        return cls(hash=_require_hash(data["hash"]), side=data["side"])


@dataclass(frozen=True)
class MerkleProof:
    index: int
    tree_size: int
    leaf_hash: str
    root_hash: str
    path: tuple[ProofStep, ...]

    def __post_init__(self) -> None:
        if self.tree_size < 1:
            raise MerkleError("proof tree_size must be positive")
        if not 0 <= self.index < self.tree_size:
            raise MerkleError("proof index is outside the tree")
        _require_hash(self.leaf_hash, "leaf hash")
        _require_hash(self.root_hash, "root hash")

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "tree_size": self.tree_size,
            "leaf_hash": self.leaf_hash,
            "root_hash": self.root_hash,
            "path": [step.to_dict() for step in self.path],
        }

    @classmethod
    def from_dict(cls, data: Any) -> MerkleProof:
        if not isinstance(data, dict):
            raise MerkleError("proof must be an object")
        expected = {"index", "tree_size", "leaf_hash", "root_hash", "path"}
        if set(data) != expected:
            raise MerkleError("proof has missing or unknown fields")
        raw_path = data["path"]
        if not isinstance(raw_path, list):
            raise MerkleError("proof path must be a list")
        if type(data["index"]) is not int or type(data["tree_size"]) is not int:
            raise MerkleError("proof index/tree_size must be integers")
        return cls(
            index=data["index"],
            tree_size=data["tree_size"],
            leaf_hash=_require_hash(data["leaf_hash"], "leaf hash"),
            root_hash=_require_hash(data["root_hash"], "root hash"),
            path=tuple(ProofStep.from_dict(step) for step in raw_path),
        )

    def verify(self) -> bool:
        return verify_inclusion(
            leaf=self.leaf_hash,
            index=self.index,
            tree_size=self.tree_size,
            path=self.path,
            root=self.root_hash,
        )


def verify_inclusion(
    *,
    leaf: str,
    index: int,
    tree_size: int,
    path: Iterable[ProofStep],
    root: str,
) -> bool:
    """Recompute the root from a leaf and proof, then compare."""

    try:
        _require_hash(leaf, "leaf hash")
        _require_hash(root, "root hash")
    except MerkleError:
        return False
    if tree_size < 1 or not 0 <= index < tree_size:
        return False
    current = leaf.lower()
    for step in path:
        if step.side == "right":
            current = node_hash(current, step.hash)
        else:
            current = node_hash(step.hash, current)
    return current == root.lower()


class MerkleTree:
    def __init__(self, leaves: Iterable[str]) -> None:
        self.leaves: tuple[str, ...] = tuple(_require_hash(leaf, "leaf hash") for leaf in leaves)

    @classmethod
    def from_data(cls, values: Iterable[bytes]) -> MerkleTree:
        return cls(leaf_hash(value) for value in values)

    @property
    def root(self) -> str:
        return _root(self.leaves)

    @property
    def size(self) -> int:
        return len(self.leaves)

    def proof(self, index: int) -> MerkleProof:
        if not 0 <= index < len(self.leaves):
            raise MerkleError("proof index is outside the tree")
        return MerkleProof(
            index=index,
            tree_size=len(self.leaves),
            leaf_hash=self.leaves[index],
            root_hash=self.root,
            path=self._path(index),
        )

    def _path(self, index: int) -> tuple[ProofStep, ...]:
        def walk(hashes: tuple[str, ...], local_index: int) -> list[ProofStep]:
            if len(hashes) == 1:
                return []
            split = _largest_power_of_two_below(len(hashes))
            if local_index < split:
                path = walk(hashes[:split], local_index)
                path.append(ProofStep(_root(hashes[split:]), "right"))
                return path
            path = walk(hashes[split:], local_index - split)
            path.append(ProofStep(_root(hashes[:split]), "left"))
            return path

        return tuple(walk(self.leaves, index))

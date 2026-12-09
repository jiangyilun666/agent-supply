from __future__ import annotations

import hashlib

import pytest

from agent_supply.merkle import (
    EMPTY_ROOT,
    MerkleError,
    MerkleProof,
    MerkleTree,
    ProofStep,
    leaf_hash,
    node_hash,
    verify_inclusion,
)


def test_empty_tree_root() -> None:
    tree = MerkleTree([])
    assert tree.size == 0
    assert tree.root == EMPTY_ROOT == hashlib.sha256(b"").hexdigest()
    with pytest.raises(MerkleError, match="outside"):
        tree.proof(0)


def test_single_leaf_root_and_proof() -> None:
    tree = MerkleTree.from_data([b"only"])
    assert tree.root == leaf_hash(b"only")
    proof = tree.proof(0)
    assert proof.path == ()
    assert proof.verify() is True
    assert proof.to_dict()["tree_size"] == 1


def test_known_two_leaf_root() -> None:
    tree = MerkleTree.from_data([b"a", b"b"])
    expected = node_hash(leaf_hash(b"a"), leaf_hash(b"b"))
    assert tree.root == expected
    assert tree.proof(0).verify()
    assert tree.proof(1).verify()


@pytest.mark.parametrize("size", [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17])
def test_every_proof_verifies_for_odd_and_even_sizes(size: int) -> None:
    tree = MerkleTree.from_data([f"leaf-{index}".encode() for index in range(size)])
    for index in range(size):
        proof = tree.proof(index)
        assert proof.index == index
        assert proof.tree_size == size
        assert proof.leaf_hash == tree.leaves[index]
        assert proof.root_hash == tree.root
        assert proof.verify() is True


def test_one_hundred_leaf_tree_and_every_proof() -> None:
    tree = MerkleTree.from_data([f"entry-{index}".encode() for index in range(100)])
    roots = {tree.root}
    assert tree.size == 100
    for index in range(100):
        proof = tree.proof(index)
        assert proof.verify() is True
        assert verify_inclusion(
            leaf=proof.leaf_hash,
            index=index,
            tree_size=100,
            path=proof.path,
            root=proof.root_hash,
        )
    assert len(roots) == 1


def test_proof_fails_for_tampered_leaf_or_sibling() -> None:
    tree = MerkleTree.from_data([b"a", b"b", b"c"])
    proof = tree.proof(0)
    assert (
        verify_inclusion(
            leaf=leaf_hash(b"tampered"),
            index=proof.index,
            tree_size=proof.tree_size,
            path=proof.path,
            root=proof.root_hash,
        )
        is False
    )
    tampered_path = (ProofStep("0" * 64, proof.path[0].side), *proof.path[1:])
    assert (
        verify_inclusion(
            leaf=proof.leaf_hash,
            index=proof.index,
            tree_size=proof.tree_size,
            path=tampered_path,
            root=proof.root_hash,
        )
        is False
    )


def test_verify_rejects_bad_root_index_and_size() -> None:
    tree = MerkleTree.from_data([b"a", b"b"])
    proof = tree.proof(0)
    assert not verify_inclusion(
        leaf=proof.leaf_hash,
        index=0,
        tree_size=2,
        path=proof.path,
        root="0" * 64,
    )
    assert not verify_inclusion(
        leaf=proof.leaf_hash,
        index=-1,
        tree_size=2,
        path=proof.path,
        root=proof.root_hash,
    )
    assert not verify_inclusion(
        leaf=proof.leaf_hash,
        index=2,
        tree_size=2,
        path=proof.path,
        root=proof.root_hash,
    )
    assert not verify_inclusion(
        leaf="bad",
        index=0,
        tree_size=2,
        path=proof.path,
        root=proof.root_hash,
    )
    assert not verify_inclusion(
        leaf=proof.leaf_hash,
        index=0,
        tree_size=2,
        path=proof.path,
        root="bad",
    )


def test_proof_serialization_round_trip() -> None:
    tree = MerkleTree.from_data([b"a", b"b", b"c", b"d", b"e"])
    proof = tree.proof(4)
    rebuilt = MerkleProof.from_dict(proof.to_dict())
    assert rebuilt == proof
    assert rebuilt.verify() is True


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ([], "object"),
        ({"index": 0}, "missing"),
        (
            {
                "index": 0,
                "tree_size": 1,
                "leaf_hash": "0" * 64,
                "root_hash": "0" * 64,
                "path": [],
                "extra": True,
            },
            "missing",
        ),
        (
            {
                "index": True,
                "tree_size": 1,
                "leaf_hash": "0" * 64,
                "root_hash": "0" * 64,
                "path": [],
            },
            "integers",
        ),
        (
            {
                "index": 0,
                "tree_size": 1,
                "leaf_hash": "0" * 64,
                "root_hash": "0" * 64,
                "path": "bad",
            },
            "list",
        ),
    ],
)
def test_proof_from_dict_rejects_malformed(payload, message: str) -> None:
    with pytest.raises(MerkleError, match=message):
        MerkleProof.from_dict(payload)


def test_proof_step_validation_and_round_trip() -> None:
    step = ProofStep("a" * 64, "left")
    assert step.to_dict() == {"hash": "a" * 64, "side": "left"}
    assert ProofStep.from_dict(step.to_dict()) == step
    with pytest.raises(MerkleError, match="side"):
        ProofStep("a" * 64, "up")
    with pytest.raises(MerkleError, match="proof step"):
        ProofStep.from_dict({"hash": "a" * 64})
    with pytest.raises(MerkleError, match="proof step"):
        ProofStep.from_dict({"hash": "a" * 64, "side": "left", "extra": True})


def test_hash_validation() -> None:
    with pytest.raises(MerkleError, match="leaf hash"):
        MerkleTree(["bad"])
    with pytest.raises(MerkleError, match="hexadecimal"):
        node_hash("z" * 64, "a" * 64)
    with pytest.raises(MerkleError, match="outside"):
        MerkleTree.from_data([b"a"]).proof(2)


def test_merkle_proof_dataclass_validation() -> None:
    with pytest.raises(MerkleError, match="positive"):
        MerkleProof(0, 0, "0" * 64, "0" * 64, ())
    with pytest.raises(MerkleError, match="outside"):
        MerkleProof(2, 2, "0" * 64, "0" * 64, ())
    with pytest.raises(MerkleError, match="leaf hash"):
        MerkleProof(0, 1, "bad", "0" * 64, ())

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from agent_supply.identity import (
    PublisherIdentityError,
    validate_publisher_did,
)
from agent_supply.trust import (
    TrustPolicy,
    TrustPolicyError,
    load_trust_policy,
    parse_trust_policy,
)

SAFE_DID = "did:web:example.com:safe-config-reader"


@pytest.mark.parametrize(
    "did",
    [
        "did:web:example.com",
        "did:web:example.com:user:alice",
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "did:github:jiangyilun666",
        "did:web:example.com:path/to/resource",
    ],
)
def test_valid_dids(did: str) -> None:
    assert validate_publisher_did(did) == did


@pytest.mark.parametrize(
    "value",
    [
        None,
        123,
        "",
        " not-a-did",
        "did:",
        "did:web:",
        "http://example.com",
        "did:web:example.com bad",
        "did:web:example.com\n",
    ],
)
def test_invalid_dids(value) -> None:
    with pytest.raises(PublisherIdentityError, match="publisher_did"):
        validate_publisher_did(value)


def test_trust_policy_allows_did() -> None:
    policy = TrustPolicy((SAFE_DID,))
    assert policy.allows(SAFE_DID)
    assert not policy.allows("did:web:evil.example")


def test_empty_trust_policy_is_rejected() -> None:
    with pytest.raises(TrustPolicyError, match="at least one"):
        TrustPolicy(())


def test_trust_policy_expiry() -> None:
    policy = TrustPolicy((SAFE_DID,), "2030-01-01T00:00:00Z")
    assert policy.expired(datetime(2029, 1, 1, tzinfo=timezone.utc)) is False
    assert policy.expired(datetime(2031, 1, 1, tzinfo=timezone.utc)) is True
    assert TrustPolicy((SAFE_DID,)).expired() is False
    assert TrustPolicy((SAFE_DID,), "2020-01-01T00:00:00Z").expired() is True
    with pytest.raises(TrustPolicyError, match="timezone"):
        TrustPolicy((SAFE_DID,), "2030-01-01T00:00:00")
    with pytest.raises(TrustPolicyError, match="ISO"):
        TrustPolicy((SAFE_DID,), "not-a-date")


def test_parse_trust_policy_expiry() -> None:
    policy = parse_trust_policy(
        {
            "version": 1,
            "allowed_dids": [SAFE_DID],
            "expires_at": "2030-01-01T00:00:00Z",
        }
    )
    assert policy.expires_at == "2030-01-01T00:00:00Z"
    with pytest.raises(TrustPolicyError, match="expires_at"):
        parse_trust_policy({"version": 1, "allowed_dids": [SAFE_DID], "expires_at": "bad"})


def test_parse_trust_policy_deduplicates() -> None:
    policy = parse_trust_policy(
        {"version": 1, "allowed_dids": [SAFE_DID, SAFE_DID, "did:web:example.com:other"]}
    )
    assert policy.allowed_dids == (
        SAFE_DID,
        "did:web:example.com:other",
    )


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ([], "root"),
        ({1: "x"}, "keys"),
        ({"version": 1}, "missing or unknown"),
        ({"version": 1, "allowed_dids": [], "extra": 1}, "missing or unknown"),
        ({"version": 2, "allowed_dids": [SAFE_DID]}, "version"),
        ({"version": True, "allowed_dids": [SAFE_DID]}, "version"),
        ({"version": 1, "allowed_dids": "bad"}, "list"),
        ({"version": 1, "allowed_dids": ["bad"]}, "allowed_dids"),
        ({"version": 1, "allowed_dids": []}, "must not be empty"),
    ],
)
def test_parse_trust_policy_errors(payload, message: str) -> None:
    with pytest.raises(TrustPolicyError, match=message):
        parse_trust_policy(payload)


def test_load_trust_policy(tmp_path: Path) -> None:
    path = tmp_path / "trust.json"
    path.write_text(json.dumps({"version": 1, "allowed_dids": [SAFE_DID]}), encoding="utf-8")
    assert load_trust_policy(path).allows(SAFE_DID)


def test_load_trust_policy_errors(tmp_path: Path) -> None:
    with pytest.raises(TrustPolicyError, match="cannot read"):
        load_trust_policy(tmp_path / "missing.json")
    path = tmp_path / "bad.json"
    path.write_bytes(b"\xff")
    with pytest.raises(TrustPolicyError, match="UTF-8"):
        load_trust_policy(path)
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(TrustPolicyError, match="invalid JSON"):
        load_trust_policy(path)
    path.write_text('{"version":1,"version":2}', encoding="utf-8")
    with pytest.raises(TrustPolicyError, match="duplicate key"):
        load_trust_policy(path)

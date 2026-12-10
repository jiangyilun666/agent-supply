"""Publisher DID trust policy loading and enforcement."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .identity import PublisherIdentityError, validate_publisher_did
from .util import DuplicateKeyError, loads_strict

TRUST_POLICY_VERSION = 1
_POLICY_FIELDS = frozenset({"version", "allowed_dids"})


class TrustPolicyError(ValueError):
    """Raised when a trust policy is malformed or cannot be read."""


@dataclass(frozen=True)
class TrustPolicy:
    allowed_dids: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.allowed_dids:
            raise TrustPolicyError("trust policy must allow at least one DID")
        for did in self.allowed_dids:
            validate_publisher_did(did)

    def allows(self, publisher_did: str) -> bool:
        return publisher_did in self.allowed_dids


def parse_trust_policy(data: Any, *, source: str = "<memory>") -> TrustPolicy:
    if not isinstance(data, dict):
        raise TrustPolicyError(f"{source}: trust policy root must be an object")
    for key in data:
        if not isinstance(key, str):
            raise TrustPolicyError(f"{source}: trust policy keys must be strings")
    unknown = sorted(set(data) - _POLICY_FIELDS)
    missing = sorted(_POLICY_FIELDS - set(data))
    if unknown or missing:
        raise TrustPolicyError(f"{source}: trust policy has missing or unknown fields")
    if type(data["version"]) is not int or data["version"] != TRUST_POLICY_VERSION:
        raise TrustPolicyError(f"{source}: unsupported trust policy version")
    allowed = data["allowed_dids"]
    if not isinstance(allowed, list):
        raise TrustPolicyError(f"{source}: allowed_dids must be a list")
    dids: list[str] = []
    for index, value in enumerate(allowed):
        try:
            did = validate_publisher_did(value)
        except PublisherIdentityError as exc:
            raise TrustPolicyError(f"{source}: allowed_dids[{index}]: {exc}") from exc
        if did not in dids:
            dids.append(did)
    if not dids:
        raise TrustPolicyError(f"{source}: allowed_dids must not be empty")
    return TrustPolicy(allowed_dids=tuple(dids))


def load_trust_policy(path: str | Path) -> TrustPolicy:
    policy_path = Path(path)
    try:
        raw = policy_path.read_bytes()
    except OSError as exc:
        raise TrustPolicyError(f"cannot read trust policy {policy_path}: {exc}") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise TrustPolicyError(f"{policy_path}: trust policy is not valid UTF-8") from exc
    try:
        data = loads_strict(text)
    except DuplicateKeyError as exc:
        raise TrustPolicyError(f"{policy_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise TrustPolicyError(
            f"{policy_path}: invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    return parse_trust_policy(data, source=str(policy_path))

"""Immutable data models shared by the agent-supply toolchain.

The models deliberately contain no I/O.  ``parse`` turns untrusted JSON into
these objects, and every later stage (audit, signing, CLI rendering) operates
on the validated objects instead of raw dictionaries.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

SEVERITIES: tuple[str, ...] = ("error", "warning", "info")


class PayloadError(ValueError):
    """Base class for malformed or ambiguous signed payloads."""


@dataclass(frozen=True)
class SkillPermissions:
    """Permissions a skill asks the host agent/runtime to grant it."""

    file_read: list[str]
    file_write: list[str]
    network_access: bool
    shell_execution: bool
    # Added in 1.0.1. Optional on the wire (default false) so existing manifests
    # keep their canonical digest; serialized only when declared true.
    env_read: bool = False

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "file_read": list(self.file_read),
            "file_write": list(self.file_write),
            "network_access": self.network_access,
            "shell_execution": self.shell_execution,
        }
        if self.env_read:
            data["env_read"] = True
        return data


@dataclass(frozen=True)
class SkillManifest:
    """A validated skill manifest.

    ``digest`` is an optional, self-declared SHA-256 of the manifest's
    canonical form (excluding the digest field itself).  It is advisory until
    checked by :func:`agent_supply.models.compute_manifest_digest`; the Ed25519
    signature protects the exact bytes on disk.
    """

    name: str
    version: str
    author: str
    publisher_did: str
    description: str
    permissions: SkillPermissions
    dependencies: list[str]
    digest: str | None = None

    def to_dict(self, *, include_digest: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "version": self.version,
            "author": self.author,
            "publisher_did": self.publisher_did,
            "description": self.description,
            "permissions": self.permissions.to_dict(),
            "dependencies": list(self.dependencies),
        }
        if include_digest:
            payload["digest"] = self.digest
        return payload


def canonical_manifest_json(manifest: SkillManifest, *, include_digest: bool = False) -> str:
    """Return a deterministic JSON representation used for digesting."""

    payload = manifest.to_dict(include_digest=include_digest)
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def compute_manifest_digest(manifest: SkillManifest) -> str:
    """SHA-256 over the canonical manifest, excluding the digest field."""

    canonical = canonical_manifest_json(manifest, include_digest=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditFinding:
    severity: str
    code: str
    message: str
    field: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"invalid audit severity: {self.severity!r}")
        if not self.code:
            raise ValueError("audit finding code must not be empty")
        if not self.message:
            raise ValueError("audit finding message must not be empty")

    def to_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
            "field": self.field,
        }


@dataclass(frozen=True)
class SandboxPolicyHint:
    """Suggested least-privilege policy for an ``agent-sandbox`` runtime."""

    read_only_paths: tuple[str, ...]
    write_paths: tuple[str, ...]
    network_enabled: bool
    shell_enabled: bool
    denied_capabilities: tuple[str, ...]
    source: str = "manifest+ast"

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "source": self.source,
            "filesystem": {
                "read_only": list(self.read_only_paths),
                "write": list(self.write_paths),
            },
            "network": {"enabled": self.network_enabled},
            "shell": {"enabled": self.shell_enabled},
            "denied_capabilities": list(self.denied_capabilities),
        }


@dataclass(frozen=True)
class AuditReport:
    subject_type: str
    name: str
    version: str
    findings: tuple[AuditFinding, ...]
    sandbox_policy_hint: SandboxPolicyHint | None = None

    def __post_init__(self) -> None:
        if self.subject_type not in {"manifest", "mcp", "requirements"}:
            raise ValueError(f"invalid audit subject type: {self.subject_type!r}")

    @property
    def errors(self) -> tuple[AuditFinding, ...]:
        return tuple(f for f in self.findings if f.severity == "error")

    @property
    def warnings(self) -> tuple[AuditFinding, ...]:
        return tuple(f for f in self.findings if f.severity == "warning")

    @property
    def infos(self) -> tuple[AuditFinding, ...]:
        return tuple(f for f in self.findings if f.severity == "info")

    @property
    def ok(self) -> bool:
        return not self.errors

    @property
    def exit_code(self) -> int:
        return 0 if self.ok else 1

    def summary(self) -> dict[str, int]:
        return {
            "errors": len(self.errors),
            "warnings": len(self.warnings),
            "info": len(self.infos),
        }

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": self.ok,
            "subject": {
                "type": self.subject_type,
                "name": self.name,
                "version": self.version,
            },
            "summary": self.summary(),
            "findings": [finding.to_dict() for finding in self.findings],
        }
        if self.sandbox_policy_hint is not None:
            payload["sandbox_policy_hint"] = self.sandbox_policy_hint.to_dict()
        return payload

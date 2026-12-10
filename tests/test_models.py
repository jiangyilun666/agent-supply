from __future__ import annotations

import hashlib
import json
from dataclasses import FrozenInstanceError

import pytest

from agent_supply.models import (
    AuditFinding,
    AuditReport,
    PayloadError,
    SkillManifest,
    SkillPermissions,
    canonical_manifest_json,
    compute_manifest_digest,
)


def make_manifest(**overrides) -> SkillManifest:
    values = {
        "name": "demo-skill",
        "version": "1.2.3",
        "author": "Alice",
        "publisher_did": "did:web:example.com:demo",
        "description": "A demo.",
        "permissions": SkillPermissions(
            file_read=["config/*.json"],
            file_write=[],
            network_access=False,
            shell_execution=False,
        ),
        "dependencies": ["requests==2.32.3"],
        "digest": None,
    }
    values.update(overrides)
    return SkillManifest(**values)


def test_permissions_to_dict_copies_lists() -> None:
    permissions = SkillPermissions(["a"], ["b"], True, False)
    payload = permissions.to_dict()
    assert payload == {
        "file_read": ["a"],
        "file_write": ["b"],
        "network_access": True,
        "shell_execution": False,
    }
    payload["file_read"].append("mutated")
    assert permissions.file_read == ["a"]


def test_manifest_to_dict_include_and_exclude_digest() -> None:
    manifest = make_manifest(digest="a" * 64)
    with_digest = manifest.to_dict()
    assert with_digest["digest"] == "a" * 64
    assert with_digest["permissions"]["file_read"] == ["config/*.json"]
    assert "digest" not in manifest.to_dict(include_digest=False)
    assert make_manifest().to_dict()["digest"] is None


def test_canonical_json_is_sorted_and_compact() -> None:
    manifest = make_manifest(description="héllo", digest="b" * 64)
    canonical = canonical_manifest_json(manifest)
    assert canonical.startswith('{"author":')
    assert ", " not in canonical
    assert "héllo" in canonical
    assert "digest" not in canonical
    assert '"digest":"' + "b" * 64 + '"' in canonical_manifest_json(manifest, include_digest=True)


def test_compute_manifest_digest_matches_independent_calculation() -> None:
    manifest = make_manifest()
    payload = {
        "name": manifest.name,
        "version": manifest.version,
        "author": manifest.author,
        "publisher_did": manifest.publisher_did,
        "description": manifest.description,
        "permissions": {
            "file_read": manifest.permissions.file_read,
            "file_write": manifest.permissions.file_write,
            "network_access": manifest.permissions.network_access,
            "shell_execution": manifest.permissions.shell_execution,
        },
        "dependencies": manifest.dependencies,
    }
    expected = hashlib.sha256(
        json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()
    assert compute_manifest_digest(manifest) == expected


def test_manifest_is_frozen() -> None:
    manifest = make_manifest()
    with pytest.raises(FrozenInstanceError):
        manifest.name = "changed"  # type: ignore[misc]


def test_audit_finding_validation_and_serialization() -> None:
    finding = AuditFinding("error", "code", "message", "field")
    assert finding.to_dict() == {
        "severity": "error",
        "code": "code",
        "message": "message",
        "field": "field",
    }
    with pytest.raises(ValueError, match="severity"):
        AuditFinding("fatal", "code", "message")
    with pytest.raises(ValueError, match="code"):
        AuditFinding("error", "", "message")
    with pytest.raises(ValueError, match="message"):
        AuditFinding("error", "code", "")


def test_audit_report_properties() -> None:
    findings = (
        AuditFinding("error", "one", "bad"),
        AuditFinding("warning", "two", "meh"),
        AuditFinding("info", "three", "fyi"),
    )
    report = AuditReport("manifest", "demo-skill", "1.2.3", findings)
    assert report.errors == (findings[0],)
    assert report.warnings == (findings[1],)
    assert report.infos == (findings[2],)
    assert report.ok is False
    assert report.exit_code == 1
    assert report.summary() == {"errors": 1, "warnings": 1, "info": 1}
    payload = report.to_dict()
    assert payload["subject"] == {
        "type": "manifest",
        "name": "demo-skill",
        "version": "1.2.3",
    }
    assert payload["findings"][0]["code"] == "one"


def test_audit_report_ok_without_errors() -> None:
    report = AuditReport("mcp", "acme/server", "1.0.0", (AuditFinding("info", "ok", "fine"),))
    assert report.ok is True
    assert report.exit_code == 0


def test_audit_report_rejects_unknown_subject_type() -> None:
    with pytest.raises(ValueError, match="subject type"):
        AuditReport("unknown", "x", "1", ())


def test_payload_error_hierarchy() -> None:
    assert issubclass(PayloadError, ValueError)

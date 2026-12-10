from __future__ import annotations

from dataclasses import replace

from agent_supply.audit import (
    audit_manifest,
    audit_network_permissions,
    audit_permission_paths,
)
from agent_supply.models import SkillManifest, SkillPermissions, compute_manifest_digest


def make_manifest(
    *,
    file_read: list[str] | None = None,
    file_write: list[str] | None = None,
    network_access: bool = False,
    shell_execution: bool = False,
    dependencies: list[str] | None = None,
    digest: str | None = None,
) -> SkillManifest:
    return SkillManifest(
        name="audit-demo",
        version="1.0.0",
        author="Alice",
        publisher_did="did:web:example.com:audit-demo",
        description="Audit demo.",
        permissions=SkillPermissions(
            file_read=[] if file_read is None else file_read,
            file_write=[] if file_write is None else file_write,
            network_access=network_access,
            shell_execution=shell_execution,
        ),
        dependencies=[] if dependencies is None else dependencies,
        digest=digest,
    )


def with_digest(manifest: SkillManifest) -> SkillManifest:
    return replace(manifest, digest=compute_manifest_digest(manifest))


def codes(manifest: SkillManifest) -> list[str]:
    return [finding.code for finding in audit_manifest(manifest).findings]


def test_safe_manifest_has_minimal_info_and_exits_zero() -> None:
    report = audit_manifest(with_digest(make_manifest(file_read=["config/*.json"])))
    assert [finding.code for finding in report.findings] == ["minimal-permissions"]
    assert report.findings[0].severity == "info"
    assert report.ok
    assert report.exit_code == 0
    assert report.subject_type == "manifest"


def test_missing_digest_is_info() -> None:
    report = audit_manifest(make_manifest())
    assert "digest-absent" in [finding.code for finding in report.findings]
    assert report.ok


def test_digest_mismatch_is_warning() -> None:
    report = audit_manifest(make_manifest(digest="0" * 64))
    assert "digest-mismatch" in codes(make_manifest(digest="0" * 64))
    assert report.exit_code == 0


def test_shell_execution_is_error() -> None:
    report = audit_manifest(make_manifest(shell_execution=True))
    finding = next(f for f in report.findings if f.code == "shell-execution")
    assert finding.severity == "error"
    assert finding.field == "permissions.shell_execution"
    assert report.exit_code == 1


def test_dangerous_system_writes_are_errors() -> None:
    manifest = make_manifest(
        file_write=[
            "/etc/passwd",
            "/usr/local/bin/tool",
            "/boot/vmlinuz",
            "/var/lib/agent/state",
            "C:\\Windows\\System32\\evil.dll",
            "C:\\Program Files\\evil\\tool.exe",
            "C:\\ProgramData\\evil\\state.json",
        ]
    )
    findings = [f for f in audit_manifest(manifest).findings if f.code == "dangerous-write"]
    assert len(findings) == 7
    assert all(f.severity == "error" for f in findings)


def test_credential_writes_are_errors() -> None:
    manifest = make_manifest(
        file_write=[
            "/etc/shadow",
            "~/.ssh/id_rsa",
            "C:\\Windows\\System32\\config\\SAM",
        ]
    )
    findings = [f for f in audit_manifest(manifest).findings if f.code == "credential-write"]
    assert len(findings) == 3
    assert all(f.severity == "error" for f in findings)


def test_broad_writes_are_errors() -> None:
    manifest = make_manifest(file_write=["/", "*", "**", "C:\\", "data/*"])
    findings = [f for f in audit_manifest(manifest).findings if f.code == "broad-write"]
    assert len(findings) == 5
    assert all(f.severity == "error" for f in findings)


def test_write_path_traversal_is_warning() -> None:
    manifest = make_manifest(file_write=["../outside.txt"])
    finding = next(f for f in audit_manifest(manifest).findings if f.code == "path-traversal")
    assert finding.severity == "warning"
    assert finding.field == "permissions.file_write[0]"


def test_duplicate_write_permission_is_warning() -> None:
    manifest = make_manifest(file_write=["out.txt", "out.txt"])
    finding = next(f for f in audit_manifest(manifest).findings if f.code == "duplicate-permission")
    assert "out.txt" in finding.message
    assert finding.field == "permissions.file_write"


def test_credential_reads_are_errors() -> None:
    manifest = make_manifest(
        file_read=[
            "/etc/shadow",
            "/etc/sudoers",
            "/home/alice/.ssh/id_ed25519",
            "/home/alice/.aws/credentials",
            "/home/alice/.config/gcloud/application_default_credentials.json",
            "/home/alice/.docker/config.json",
            "C:\\Windows\\System32\\config\\SECURITY",
        ]
    )
    findings = [f for f in audit_manifest(manifest).findings if f.code == "credential-read"]
    assert len(findings) == 7
    assert all(f.severity == "error" for f in findings)


def test_broad_reads_are_warnings() -> None:
    manifest = make_manifest(file_read=["/", "*", "**", "C:/", "~", "logs/*"])
    findings = [f for f in audit_manifest(manifest).findings if f.code == "broad-read"]
    assert len(findings) == 6
    assert all(f.severity == "warning" for f in findings)


def test_system_reads_are_warnings() -> None:
    manifest = make_manifest(
        file_read=["/etc/passwd", "/proc/self/environ", "/root/.bashrc", "C:\\Windows\\win.ini"]
    )
    findings = [f for f in audit_manifest(manifest).findings if f.code == "system-read"]
    assert len(findings) == 4
    assert all(f.severity == "warning" for f in findings)


def test_read_path_traversal_and_duplicates_are_warnings() -> None:
    manifest = make_manifest(file_read=["../secret", "../secret"])
    by_code = {f.code: f for f in audit_manifest(manifest).findings}
    assert by_code["path-traversal"].severity == "warning"
    assert by_code["duplicate-permission"].severity == "warning"


def test_normalizes_windows_case_and_repeated_slashes() -> None:
    manifest = make_manifest(
        file_read=["//ETC//PASSWD"],
        file_write=["C:\\\\Windows\\\\System32\\\\evil.dll"],
    )
    codes_found = set(codes(manifest))
    assert "system-read" in codes_found
    assert "dangerous-write" in codes_found


def test_network_access_and_read_only_overreach() -> None:
    manifest = make_manifest(file_read=["config/*.json"], network_access=True)
    by_code = {f.code: f for f in audit_manifest(manifest).findings}
    assert by_code["network-access"].severity == "warning"
    assert by_code["network-overreach"].severity == "warning"
    assert audit_manifest(manifest).exit_code == 0


def test_network_access_with_writes_reports_exfiltration_risk() -> None:
    manifest = make_manifest(
        file_read=["config/*.json"],
        file_write=["out/report.json"],
        network_access=True,
    )
    by_code = {f.code: f for f in audit_manifest(manifest).findings}
    assert "data-exfiltration-risk" in by_code
    assert "network-overreach" not in by_code


def test_network_access_without_file_read_has_no_overreach() -> None:
    manifest = make_manifest(network_access=True)
    by_code = {f.code: f for f in audit_manifest(manifest).findings}
    assert "network-access" in by_code
    assert "network-overreach" not in by_code


def test_audit_network_permissions_direct() -> None:
    permissions = SkillPermissions(["cfg"], ["out"], True, True)
    findings = audit_network_permissions(permissions, field_prefix="custom")
    assert [finding.code for finding in findings] == [
        "network-access",
        "data-exfiltration-risk",
    ]
    assert findings[0].field == "custom.network_access"
    assert audit_network_permissions(SkillPermissions([], [], False, False)) == []


def test_audit_permission_paths_direct() -> None:
    permissions = SkillPermissions(["/etc/passwd"], ["/etc/hosts"], False, False)
    findings = audit_permission_paths(permissions, field_prefix="tool.permissions")
    assert {finding.code for finding in findings} == {"system-read", "dangerous-write"}
    assert all(finding.field.startswith("tool.permissions") for finding in findings)


def test_pinned_and_external_dependencies() -> None:
    manifest = make_manifest(
        dependencies=[
            "exact==1.2.3",
            "npm-style@1.2.3",
            "triple===1.2.3",
            "loose>=1.0",
            "https://example.test/pkg.whl",
            "git+https://example.test/pkg.git",
            "github:owner/repo",
            "file:./local.whl",
            "C:\\vendor\\pkg",
            "\\\\server\\share\\pkg",
            "~/local/pkg",
            "../local/pkg",
            "/opt/local/pkg",
        ]
    )
    findings = [f for f in audit_manifest(manifest).findings if "dependency" in f.code]
    by_code: dict[str, list[str]] = {}
    for finding in findings:
        by_code.setdefault(finding.code, []).append(finding.message)
    assert len(by_code["external-dependency"]) == 9
    assert len(by_code["unpinned-dependency"]) == 1
    assert all(f.severity == "warning" for f in findings)


def test_duplicate_dependency_is_warning() -> None:
    manifest = make_manifest(dependencies=["pkg==1.0", "pkg==1.0"])
    duplicates = [f for f in audit_manifest(manifest).findings if f.code == "duplicate-dependency"]
    assert len(duplicates) == 1
    assert duplicates[0].field == "dependencies"


def test_findings_are_sorted_by_severity_then_code() -> None:
    manifest = make_manifest(
        file_read=["/etc/passwd"],
        file_write=["/etc/hosts"],
        network_access=True,
        shell_execution=True,
        dependencies=["loose"],
    )
    report = audit_manifest(manifest)
    severity_rank = {"error": 0, "warning": 1, "info": 2}
    keys = [(severity_rank[f.severity], f.code, f.field) for f in report.findings]
    assert keys == sorted(keys)


def test_report_summary_contains_all_levels() -> None:
    manifest = make_manifest(
        file_read=["/etc/passwd"],
        file_write=["/etc/hosts"],
        network_access=True,
        shell_execution=True,
        dependencies=["loose"],
    )
    summary = audit_manifest(manifest).summary()
    assert summary["errors"] >= 2
    assert summary["warnings"] >= 2

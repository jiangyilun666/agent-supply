"""Static permission auditing.

The audit is intentionally conservative: it flags capabilities that are
dangerous on their own (shell execution, writes into operating-system
locations, credential reads) and combinations that create privilege or
exfiltration risk.  It never attempts to execute, sandbox, or intercept a
skill at runtime.
"""

from __future__ import annotations

import re
import secrets

from .models import (
    AuditFinding,
    AuditReport,
    SkillManifest,
    SkillPermissions,
    compute_manifest_digest,
)

_SEVERITY_ORDER = {"error": 0, "warning": 1, "info": 2}

# Roots where a skill should never be allowed to write without an explicit,
# human-reviewed installer.  Matching is case-insensitive and slash-normalized
# so Windows and POSIX spellings behave the same.
_SYSTEM_WRITE_ROOTS = (
    "/etc",
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib64",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/root",
    "/var/lib",
    "/var/spool",
    "/var/log",
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "c:/programdata",
    "c:/system volume information",
    "c:/recovery",
)

_SYSTEM_READ_ROOTS = (
    "/etc",
    "/proc",
    "/sys",
    "/root",
    "c:/windows",
)

# Markers (not just prefixes) because secrets often live below a user's home.
_CREDENTIAL_MARKERS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/.ssh/id_rsa",
    "/.ssh/id_ed25519",
    "/.ssh/id_ecdsa",
    "/.aws/credentials",
    "/.config/gcloud/",
    "/.docker/config.json",
    "c:/windows/system32/config/sam",
    "c:/windows/system32/config/security",
    "c:/windows/system32/config/system",
)

_BROAD_PATHS = frozenset(
    {
        "/",
        "*",
        "**",
        "/**",
        "**/*",
        "c:",
        "c:/*",
        "c:/**",
        "~",
        "~/",
    }
)

_EXACT_PIN_RE = re.compile(r"(?:===|==|@)\s*[A-Za-z0-9]")
_WINDOWS_ABS_RE = re.compile(r"[A-Za-z]:[\\/]")
_EXTERNAL_PREFIXES = (
    "git+",
    "git@",
    "github:",
    "gitlab:",
    "ssh:",
    "file:",
    "./",
    "../",
    "~/",
    "/",
    "\\\\",
)


def _normalize_path(path: str) -> str:
    normalized = path.strip().replace("\\", "/").lower()
    while "//" in normalized:
        normalized = normalized.replace("//", "/")
    if len(normalized) > 1:
        normalized = normalized.rstrip("/")
    return normalized


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root + "/")


def _is_credential_path(path: str) -> bool:
    return any(marker in path for marker in _CREDENTIAL_MARKERS)


def _is_broad_path(path: str) -> bool:
    return path in _BROAD_PATHS or path.endswith("/*") or path.endswith("/**")


def _has_traversal(path: str) -> bool:
    return ".." in path.split("/")


def _is_system_write(path: str) -> bool:
    return path == "/" or any(_under(path, root) for root in _SYSTEM_WRITE_ROOTS)


def _is_system_read(path: str) -> bool:
    return path == "/" or any(_under(path, root) for root in _SYSTEM_READ_ROOTS)


def _is_external_dependency(dependency: str) -> bool:
    lowered = dependency.lower()
    return (
        "://" in dependency
        or bool(_WINDOWS_ABS_RE.match(dependency))
        or lowered.startswith(_EXTERNAL_PREFIXES)
    )


def _is_exactly_pinned(dependency: str) -> bool:
    return bool(_EXACT_PIN_RE.search(dependency))


def _duplicate_entries(values: list[str]) -> list[str]:
    seen: set[str] = set()
    duplicates: set[str] = set()
    for value in values:
        if value in seen:
            duplicates.add(value)
        else:
            seen.add(value)
    return sorted(duplicates)


def audit_permission_paths(
    permissions: SkillPermissions, *, field_prefix: str = "permissions"
) -> list[AuditFinding]:
    findings: list[AuditFinding] = []

    for field_name, paths, writing in (
        ("file_write", permissions.file_write, True),
        ("file_read", permissions.file_read, False),
    ):
        seen: set[str] = set()
        for index, raw_path in enumerate(paths):
            path = _normalize_path(raw_path)
            field = f"{field_prefix}.{field_name}[{index}]"
            if path in seen:
                continue
            seen.add(path)
            if not writing:
                if _is_credential_path(path):
                    findings.append(
                        AuditFinding(
                            "error",
                            "credential-read",
                            f"reads a credential/secret path: {raw_path}",
                            field,
                        )
                    )
                    continue
                if _is_broad_path(path):
                    findings.append(
                        AuditFinding(
                            "warning",
                            "broad-read",
                            f"grants a very broad read scope: {raw_path}",
                            field,
                        )
                    )
                    continue
                if _is_system_read(path):
                    findings.append(
                        AuditFinding(
                            "warning",
                            "system-read",
                            f"reads an operating-system location: {raw_path}",
                            field,
                        )
                    )
                    continue
                if _has_traversal(path):
                    findings.append(
                        AuditFinding(
                            "warning",
                            "path-traversal",
                            f"read path contains '..': {raw_path}",
                            field,
                        )
                    )
                continue

            if _is_credential_path(path):
                findings.append(
                    AuditFinding(
                        "error",
                        "credential-write",
                        f"writes to a credential/secret path: {raw_path}",
                        field,
                    )
                )
            elif _is_broad_path(path):
                findings.append(
                    AuditFinding(
                        "error",
                        "broad-write",
                        f"declares an unrestricted write scope: {raw_path}",
                        field,
                    )
                )
            elif _is_system_write(path):
                findings.append(
                    AuditFinding(
                        "error",
                        "dangerous-write",
                        f"writes to an operating-system location: {raw_path}",
                        field,
                    )
                )
            elif _has_traversal(path):
                findings.append(
                    AuditFinding(
                        "warning",
                        "path-traversal",
                        f"write path contains '..': {raw_path}",
                        field,
                    )
                )
        duplicates = _duplicate_entries(paths)
        if duplicates:
            findings.append(
                AuditFinding(
                    "warning",
                    "duplicate-permission",
                    f"{field_name} repeats path(s): {', '.join(duplicates)}",
                    f"{field_prefix}.{field_name}",
                )
            )
    return findings


def _audit_dependencies(manifest: SkillManifest) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    seen: set[str] = set()
    for index, dependency in enumerate(manifest.dependencies):
        if dependency in seen:
            continue
        seen.add(dependency)
        field = f"dependencies[{index}]"
        if _is_external_dependency(dependency):
            findings.append(
                AuditFinding(
                    "warning",
                    "external-dependency",
                    f"dependency resolves to an external/local source: {dependency}",
                    field,
                )
            )
        elif not _is_exactly_pinned(dependency):
            findings.append(
                AuditFinding(
                    "warning",
                    "unpinned-dependency",
                    f"dependency is not exactly pinned: {dependency}",
                    field,
                )
            )
    duplicates = _duplicate_entries(manifest.dependencies)
    if duplicates:
        findings.append(
            AuditFinding(
                "warning",
                "duplicate-dependency",
                f"dependencies repeats entry: {', '.join(duplicates)}",
                "dependencies",
            )
        )
    return findings


def audit_network_permissions(
    permissions: SkillPermissions, *, field_prefix: str = "permissions"
) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    if not permissions.network_access:
        return findings
    findings.append(
        AuditFinding(
            "warning",
            "network-access",
            "requests network access; enable it only when the skill truly needs it",
            f"{field_prefix}.network_access",
        )
    )
    if permissions.file_write:
        findings.append(
            AuditFinding(
                "warning",
                "data-exfiltration-risk",
                "network access combined with file writes creates a data-exfiltration path",
                field_prefix,
            )
        )
    if permissions.file_read and not permissions.file_write and not permissions.shell_execution:
        findings.append(
            AuditFinding(
                "warning",
                "network-overreach",
                "the skill looks read-only but still requests network access",
                f"{field_prefix}.network_access",
            )
        )
    return findings


def audit_manifest(manifest: SkillManifest) -> AuditReport:
    """Audit a validated manifest and return a deterministic report."""

    findings: list[AuditFinding] = []
    permissions = manifest.permissions

    if permissions.shell_execution:
        findings.append(
            AuditFinding(
                "error",
                "shell-execution",
                "requests shell execution, which enables arbitrary command execution",
                "permissions.shell_execution",
            )
        )

    findings.extend(audit_permission_paths(permissions))
    findings.extend(audit_network_permissions(permissions))
    findings.extend(_audit_dependencies(manifest))

    actual_digest = compute_manifest_digest(manifest)
    if manifest.digest is None:
        findings.append(
            AuditFinding(
                "info",
                "digest-absent",
                "no self-declared digest; the signature still covers exact manifest bytes",
                "digest",
            )
        )
    elif not secrets.compare_digest(manifest.digest, actual_digest):
        findings.append(
            AuditFinding(
                "warning",
                "digest-mismatch",
                "declared digest does not match the canonical manifest content",
                "digest",
            )
        )

    if not findings:
        findings.append(
            AuditFinding(
                "info",
                "minimal-permissions",
                "no dangerous permissions or supply-chain risks detected",
            )
        )

    findings.sort(key=lambda item: (_SEVERITY_ORDER[item.severity], item.code, item.field))
    return AuditReport(
        subject_type="manifest",
        name=manifest.name,
        version=manifest.version,
        findings=tuple(findings),
    )

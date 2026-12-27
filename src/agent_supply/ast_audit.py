"""Code-level AST policy enforcement for skill directories."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .audit import audit_manifest
from .dataflow import (
    MAX_FILE_BYTES,
    MAX_FILES,
    SKIP_DIRS,
    DataflowError,
    analyze_dataflow,
)
from .models import AuditFinding, AuditReport, SandboxPolicyHint, SkillManifest
from .parse import load_manifest

_SHELL_IMPORT_ROOTS = frozenset({"subprocess", "pty"})
_SHELL_MODULES = frozenset({"subprocess", "pty"})
_NETWORK_IMPORT_ROOTS = frozenset(
    {
        "socket",
        "requests",
        "urllib",
        "urllib2",
        "urllib3",
        "http",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "poplib",
        "imaplib",
        "telnetlib",
        "websockets",
        "grpc",
        "paramiko",
        "fabric",
        "boto3",
        "botocore",
        "openai",
        "anthropic",
        "cohere",
        "mistralai",
    }
)
_SHELL_CALLS = frozenset(
    {
        "os.system",
        "os.popen",
        "os.execv",
        "os.execve",
        "os.execl",
        "os.execle",
        "os.execlp",
        "os.execlpe",
        "os.execvp",
        "os.execvpe",
        "os.spawnl",
        "os.spawnle",
        "os.spawnlp",
        "os.spawnlpe",
        "os.spawnv",
        "os.spawnve",
        "os.spawnvp",
        "os.spawnvpe",
        "os.startfile",
        "asyncio.create_subprocess_shell",
        "asyncio.create_subprocess_exec",
        "pty.spawn",
        "builtins.eval",
        "builtins.exec",
        "eval",
        "exec",
    }
)
_FILE_WRITE_CALLS = frozenset(
    {
        "os.remove",
        "os.unlink",
        "os.rename",
        "os.replace",
        "os.mkdir",
        "os.makedirs",
        "os.rmdir",
        "os.chmod",
        "os.chown",
        "os.utime",
        "os.truncate",
        "shutil.copy",
        "shutil.copy2",
        "shutil.copyfile",
        "shutil.copytree",
        "shutil.move",
        "shutil.rmtree",
        "tempfile.NamedTemporaryFile",
        "tempfile.TemporaryFile",
        "tempfile.mkstemp",
        "tempfile.mkdtemp",
    }
)
_FILE_READ_CALLS = frozenset(
    {
        "os.listdir",
        "os.scandir",
        "os.walk",
        "pathlib.Path.read_text",
        "pathlib.Path.read_bytes",
    }
)
_READ_METHODS = frozenset({"read_text", "read_bytes"})
_WRITE_METHODS = frozenset(
    {"write_text", "write_bytes", "touch", "unlink", "rename", "replace", "mkdir", "rmdir", "chmod"}
)


class SkillAuditError(ValueError):
    """Raised when a skill directory cannot be audited."""


class PermissionMismatchError(SkillAuditError):
    """Raised when source code claims capabilities not declared in JSON."""

    def __init__(
        self,
        mismatches: tuple[AuditFinding, ...],
        report: AuditReport,
        source_files: tuple[str, ...],
    ) -> None:
        self.mismatches = mismatches
        self.report = report
        self.source_files = source_files
        summary = ", ".join(f"{f.code}: {f.message}" for f in mismatches)
        super().__init__(
            f"manifest/code permission mismatch in {len(source_files)} source file(s): {summary}"
        )


@dataclass(frozen=True)
class _Capability:
    capability: str
    file: str
    line: int
    symbol: str


def _iter_source_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*.py")):
        if path.is_symlink():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_file():
            files.append(path)
    return files


def _resolve_name(node: ast.AST, aliases: dict[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _resolve_name(node.value, aliases)
        return f"{base}.{node.attr}" if base else None
    return None


def _constant_string(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _call_name(call: ast.Call, aliases: dict[str, str]) -> str | None:
    return _resolve_name(call.func, aliases)


def _keyword(call: ast.Call, name: str) -> ast.AST | None:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _open_mode(call: ast.Call, position: int) -> str:
    mode_node = _keyword(call, "mode")
    if mode_node is None and len(call.args) > position:
        mode_node = call.args[position]
    if mode_node is None:
        return "read"
    mode = _constant_string(mode_node)
    if mode is None:
        return "both"
    if "+" in mode:
        return "both"
    if any(character in mode for character in "wax"):
        return "write"
    return "read"


_ENV_READ_CALLS = frozenset(
    {
        "os.getenv",
        "os.getenvb",
        "os.environ.get",
        "os.environb.get",
        "os.environ.setdefault",
        "os.environb.setdefault",
    }
)


class _Analyzer(ast.NodeVisitor):
    def __init__(self, relative_file: str) -> None:
        self.relative_file = relative_file
        self.aliases: dict[str, str] = {}
        self.capabilities: dict[tuple[str, str], _Capability] = {}

    def add(self, capability: str, line: int, symbol: str) -> None:
        key = (capability, self.relative_file)
        if key not in self.capabilities:
            self.capabilities[key] = _Capability(
                capability=capability,
                file=self.relative_file,
                line=line,
                symbol=symbol,
            )

    def visit_Import(self, node: ast.Import) -> Any:
        for alias in node.names:
            if alias.asname:
                self.aliases[alias.asname] = alias.name
            else:
                root = alias.name.split(".")[0]
                self.aliases[root] = root
            self._check_import(alias.name, node.lineno)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> Any:
        module = node.module or ""
        for alias in node.names:
            local = alias.asname or alias.name
            full = f"{module}.{alias.name}" if module else alias.name
            self.aliases[local] = full
            self._check_import(full, node.lineno)
        self.generic_visit(node)

    def _check_import(self, name: str, line: int) -> None:
        root = name.split(".", 1)[0]
        if root in _SHELL_IMPORT_ROOTS:
            self.add("shell", line, f"import {name}")
        if root == "os" and name in _SHELL_CALLS:
            self.add("shell", line, f"import {name}")
        if root in _NETWORK_IMPORT_ROOTS:
            self.add("network", line, f"import {name}")

    def visit_Call(self, node: ast.Call) -> Any:
        name = _call_name(node, self.aliases)
        if name is not None:
            normalized = name
            if normalized in {"open", "io.open", "builtins.open"}:
                mode = _open_mode(node, 1)
                if mode in {"read", "both"}:
                    self.add("file_read", node.lineno, normalized)
                if mode in {"write", "both"}:
                    self.add("file_write", node.lineno, normalized)
            if normalized in _SHELL_CALLS:
                self.add("shell", node.lineno, normalized)
            if normalized in _FILE_WRITE_CALLS:
                self.add("file_write", node.lineno, normalized)
                if normalized.startswith("shutil.copy") or normalized == "shutil.move":
                    self.add("file_read", node.lineno, normalized)
            if normalized in _FILE_READ_CALLS:
                self.add("file_read", node.lineno, normalized)
            if normalized == "os.open":
                # Unknown flags: fail closed at the capability level.
                self.add("file_read", node.lineno, normalized)
                self.add("file_write", node.lineno, normalized)
        if isinstance(node.func, ast.Attribute):
            method = node.func.attr
            if method in _READ_METHODS:
                self.add("file_read", node.lineno, method)
            if method in _WRITE_METHODS:
                self.add("file_write", node.lineno, method)
            if method == "open":
                mode = _open_mode(node, 0)
                if mode in {"read", "both"}:
                    self.add("file_read", node.lineno, method)
                if mode in {"write", "both"}:
                    self.add("file_write", node.lineno, method)
            full = _resolve_name(node, self.aliases)
            if full in {"os.environ", "os.environb"}:
                self.add("env_read", node.lineno, full)
            if full in _ENV_READ_CALLS:
                self.add("env_read", node.lineno, full)
        if name in _ENV_READ_CALLS:
            self.add("env_read", node.lineno, name)
        self.generic_visit(node)


def _parse_source(path: Path, relative: str) -> ast.AST:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise SkillAuditError(f"cannot read source {relative}: {exc}") from exc
    if len(raw) > MAX_FILE_BYTES:
        raise SkillAuditError(f"source file is too large to audit: {relative}")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SkillAuditError(f"source is not valid UTF-8: {relative}") from exc
    try:
        return ast.parse(text, filename=relative)
    except SyntaxError as exc:
        raise SkillAuditError(f"cannot parse {relative}:{exc.lineno}: {exc.msg}") from exc


def _find_capabilities(root: Path, files: list[Path]) -> dict[str, _Capability]:
    capabilities: dict[str, _Capability] = {}
    for path in files:
        relative = path.relative_to(root).as_posix()
        tree = _parse_source(path, relative)
        analyzer = _Analyzer(relative)
        analyzer.visit(tree)
        for key, capability in analyzer.capabilities.items():
            capabilities.setdefault(key[0], capability)
    return capabilities


def _capability_allowed(manifest: SkillManifest, capability_name: str) -> bool:
    return {
        "shell": manifest.permissions.shell_execution,
        "network": manifest.permissions.network_access,
        "file_write": bool(manifest.permissions.file_write),
        "file_read": bool(manifest.permissions.file_read),
        "env_read": bool(getattr(manifest.permissions, "env_read", False)),
    }[capability_name]


def _sandbox_hint(
    manifest: SkillManifest, capabilities: dict[str, _Capability]
) -> SandboxPolicyHint:
    denied = tuple(
        sorted(
            capability
            for capability in capabilities
            if not _capability_allowed(manifest, capability)
        )
    )
    return SandboxPolicyHint(
        read_only_paths=tuple(manifest.permissions.file_read),
        write_paths=tuple(manifest.permissions.file_write),
        network_enabled=manifest.permissions.network_access,
        shell_enabled=manifest.permissions.shell_execution,
        denied_capabilities=denied,
    )


def _mismatch_findings(
    manifest: SkillManifest, capabilities: dict[str, _Capability]
) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    checks = {
        "shell": (
            manifest.permissions.shell_execution,
            "shell-execution",
            "source uses shell execution but manifest declares shell_execution=false",
        ),
        "network": (
            manifest.permissions.network_access,
            "network-access",
            "source uses networking but manifest declares network_access=false",
        ),
        "file_write": (
            bool(manifest.permissions.file_write),
            "file-write",
            "source writes files but manifest declares no file_write paths",
        ),
        "file_read": (
            bool(manifest.permissions.file_read),
            "file-read",
            "source reads files but manifest declares no file_read paths",
        ),
        "env_read": (
            bool(getattr(manifest.permissions, "env_read", False)),
            "env-read",
            "source reads environment variables but manifest declares env_read=false",
        ),
    }
    for capability_name, capability in capabilities.items():
        allowed, code, message = checks[capability_name]
        if not allowed:
            findings.append(
                AuditFinding(
                    "error",
                    f"ast-{code}",
                    f"{message}: {capability.symbol} in {capability.file}:{capability.line}",
                    f"{capability.file}:{capability.line}",
                )
            )
    return findings


def audit_skill_dir(path: str | Path) -> AuditReport:
    """Audit a skill directory using both manifest policy and Python ASTs.

    Raises :class:`PermissionMismatchError` when code uses a capability that
    the JSON manifest explicitly denies. The exception carries both the
    mismatch findings and the complete :class:`AuditReport`.
    """

    root = Path(path)
    if not root.is_dir():
        raise SkillAuditError(f"skill path is not a directory: {root}")
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        raise SkillAuditError(f"skill directory is missing manifest.json: {root}")
    manifest = load_manifest(manifest_path)
    source_files = _iter_source_files(root)
    if len(source_files) > MAX_FILES:
        raise SkillAuditError(f"too many Python source files (max {MAX_FILES})")
    capabilities = _find_capabilities(root, source_files)
    try:
        dataflow_result = analyze_dataflow(root)
    except DataflowError as exc:
        raise SkillAuditError(str(exc)) from exc
    base_report = audit_manifest(manifest)
    mismatch_findings = _mismatch_findings(manifest, capabilities)
    findings = (
        [finding for finding in base_report.findings if finding.code != "minimal-permissions"]
        + mismatch_findings
        + list(dataflow_result.findings)
    )
    if not findings:
        findings.append(
            AuditFinding(
                "info",
                "ast-audit-clean",
                f"AST policy matched declared permissions across "
                f"{len(source_files)} source file(s)",
            )
        )
    severity_rank = {"error": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda item: (severity_rank[item.severity], item.code, item.field))
    report = AuditReport(
        subject_type="manifest",
        name=manifest.name,
        version=manifest.version,
        findings=tuple(findings),
        sandbox_policy_hint=_sandbox_hint(manifest, capabilities),
    )
    if mismatch_findings:
        raise PermissionMismatchError(
            tuple(mismatch_findings),
            report,
            tuple(path.relative_to(root).as_posix() for path in source_files),
        )
    return report


__all__ = [
    "PermissionMismatchError",
    "SkillAuditError",
    "audit_skill_dir",
]

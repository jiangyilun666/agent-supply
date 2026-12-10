"""MCP server descriptors, tool schemas, and MCP-specific audit policy."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .audit import audit_network_permissions, audit_permission_paths
from .identity import PublisherIdentityError, validate_publisher_did
from .models import (
    AuditFinding,
    AuditReport,
    PayloadError,
    SkillPermissions,
)

MCP_ALLOWED_TOP_LEVEL = frozenset(
    {
        "$schema",
        "name",
        "version",
        "title",
        "publisher_did",
        "description",
        "websiteUrl",
        "repository",
        "packages",
        "remotes",
        "tools",
        "serverInfo",
        "capabilities",
        "x-mcp-annotations",
        "_meta",
        "icons",
    }
)
MCP_TOOL_FIELDS = frozenset(
    {
        "name",
        "title",
        "description",
        "inputSchema",
        "outputSchema",
        "annotations",
        "x-mcp-annotations",
        "permissions",
        "dangerous_functions",
        "_meta",
        "icons",
        "execution",
    }
)
MCP_PERMISSION_FIELDS = frozenset(
    {"file_read", "file_write", "network_access", "shell_execution", "env_read"}
)
_MCP_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z")
_VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}\Z")
_SHELL_COMMAND_PROPERTIES = ("command", "cmd", "script", "commandLine")
_SHELL_ARRAY_PROPERTIES = ("args", "arguments")
_ENV_FUNCTIONS = frozenset({"env_read", "read_env", "getenv", "environment", "os_getenv"})
_SECRET_FUNCTIONS = frozenset(
    {"secrets_read", "read_secrets", "credential_read", "read_credentials"}
)


class McpParseError(PayloadError):
    """Raised when an MCP server descriptor fails schema validation."""


@dataclass(frozen=True)
class McpPermissions:
    file_read: list[str]
    file_write: list[str]
    network_access: bool
    shell_execution: bool
    env_read: bool

    def to_skill_permissions(self) -> SkillPermissions:
        return SkillPermissions(
            file_read=self.file_read,
            file_write=self.file_write,
            network_access=self.network_access,
            shell_execution=self.shell_execution,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_read": list(self.file_read),
            "file_write": list(self.file_write),
            "network_access": self.network_access,
            "shell_execution": self.shell_execution,
            "env_read": self.env_read,
        }


@dataclass(frozen=True)
class McpTool:
    name: str
    description: str
    input_schema: dict[str, Any] | None
    output_schema: dict[str, Any] | None
    permissions: McpPermissions
    permissions_declared: bool
    annotations: dict[str, Any]
    dangerous_functions: tuple[str, ...]


@dataclass(frozen=True)
class McpServer:
    name: str
    version: str
    publisher_did: str
    description: str
    tools: tuple[McpTool, ...]
    package_count: int
    remote_count: int
    schema_uri: str | None = None


def _mapping(value: Any, field: str, source: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise McpParseError(f"{source}: {field} must be an object")
    for key in value:
        if not isinstance(key, str):
            raise McpParseError(f"{source}: {field} keys must be strings")
    return dict(value)


def _text(value: Any, field: str, source: str, *, required: bool = True) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or (required and not value.strip()):
        raise McpParseError(f"{source}: {field} must be a non-empty string")
    if value != value.strip():
        raise McpParseError(f"{source}: {field} must not have surrounding whitespace")
    if any(ord(character) < 0x20 for character in value):
        raise McpParseError(f"{source}: {field} contains control characters")
    return value


def _bool(value: Any, field: str, source: str) -> bool:
    if type(value) is not bool:
        raise McpParseError(f"{source}: {field} must be a boolean")
    return value


def _string_list(value: Any, field: str, source: str) -> list[str]:
    if not isinstance(value, list):
        raise McpParseError(f"{source}: {field} must be a list")
    result: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item:
            raise McpParseError(f"{source}: {field}[{index}] must be a non-empty string")
        result.append(item)
    return result


def _parse_permissions(value: Any, field: str, source: str) -> tuple[McpPermissions, bool]:
    if value is None:
        return (
            McpPermissions(
                file_read=[],
                file_write=[],
                network_access=False,
                shell_execution=False,
                env_read=False,
            ),
            False,
        )
    data = _mapping(value, field, source)
    unknown = sorted(set(data) - MCP_PERMISSION_FIELDS)
    if unknown:
        raise McpParseError(f"{source}: unknown MCP permission field(s): {', '.join(unknown)}")
    permissions = McpPermissions(
        file_read=_string_list(data.get("file_read", []), f"{field}.file_read", source),
        file_write=_string_list(data.get("file_write", []), f"{field}.file_write", source),
        network_access=_bool(data.get("network_access", False), f"{field}.network_access", source),
        shell_execution=_bool(
            data.get("shell_execution", False), f"{field}.shell_execution", source
        ),
        env_read=_bool(data.get("env_read", False), f"{field}.env_read", source),
    )
    return permissions, True


def _parse_tool(value: Any, index: int, source: str) -> McpTool:
    field = f"tools[{index}]"
    data = _mapping(value, field, source)
    unknown = sorted(set(data) - MCP_TOOL_FIELDS)
    if unknown:
        raise McpParseError(f"{source}: unknown MCP tool field(s): {', '.join(unknown)}")
    name = _text(data.get("name"), f"{field}.name", source)
    description = _text(data.get("description"), f"{field}.description", source, required=False)
    input_schema = data.get("inputSchema")
    if input_schema is not None:
        input_schema = _mapping(input_schema, f"{field}.inputSchema", source)
    output_schema = data.get("outputSchema")
    if output_schema is not None:
        output_schema = _mapping(output_schema, f"{field}.outputSchema", source)
    permissions, declared = _parse_permissions(
        data.get("permissions"), f"{field}.permissions", source
    )
    annotations = _mapping(data.get("x-mcp-annotations", {}), f"{field}.x-mcp-annotations", source)
    dangerous = tuple(
        _string_list(
            data.get("dangerous_functions", []),
            f"{field}.dangerous_functions",
            source,
        )
    )
    return McpTool(
        name=name,
        description=description,
        input_schema=input_schema,
        output_schema=output_schema,
        permissions=permissions,
        permissions_declared=declared,
        annotations=annotations,
        dangerous_functions=dangerous,
    )


def parse_mcp(data: Any, *, source: str = "<memory>") -> McpServer:
    """Validate an MCP ``server.json`` descriptor."""

    if not isinstance(data, Mapping):
        raise McpParseError(f"{source}: MCP server root must be an object")
    for key in data:
        if not isinstance(key, str):
            raise McpParseError(f"{source}: MCP server keys must be strings")
    unknown = sorted(key for key in set(data) - MCP_ALLOWED_TOP_LEVEL if not key.startswith("x-"))
    if unknown:
        raise McpParseError(f"{source}: unknown MCP server field(s): {', '.join(unknown)}")
    name = _text(data.get("name"), "name", source)
    if not _MCP_NAME_RE.fullmatch(name):
        raise McpParseError(f"{source}: MCP server name must match [A-Za-z0-9][A-Za-z0-9._/-]*")
    version = _text(data.get("version"), "version", source)
    if not _VERSION_RE.fullmatch(version):
        raise McpParseError(f"{source}: invalid MCP server version")
    try:
        publisher_did = validate_publisher_did(data.get("publisher_did"))
    except PublisherIdentityError as exc:
        raise McpParseError(f"{source}: {exc}") from exc
    description = _text(data.get("description"), "description", source)
    tools_value = data.get("tools", [])
    if not isinstance(tools_value, list):
        raise McpParseError(f"{source}: tools must be a list")
    tools = tuple(_parse_tool(tool, index, source) for index, tool in enumerate(tools_value))
    package_count = 0
    if "packages" in data:
        packages = data["packages"]
        if not isinstance(packages, list):
            raise McpParseError(f"{source}: packages must be a list")
        for index, package in enumerate(packages):
            _mapping(package, f"packages[{index}]", source)
        package_count = len(packages)
    remote_count = 0
    if "remotes" in data:
        remotes = data["remotes"]
        if not isinstance(remotes, list):
            raise McpParseError(f"{source}: remotes must be a list")
        for index, remote in enumerate(remotes):
            _mapping(remote, f"remotes[{index}]", source)
        remote_count = len(remotes)
    for field in ("serverInfo", "capabilities", "_meta", "repository"):
        if field in data:
            _mapping(data[field], field, source)
    if "x-mcp-annotations" in data:
        _mapping(data["x-mcp-annotations"], "x-mcp-annotations", source)
    schema_uri = data.get("$schema")
    if schema_uri is not None and not isinstance(schema_uri, str):
        raise McpParseError(f"{source}: $schema must be a string")
    return McpServer(
        name=name,
        version=version,
        publisher_did=publisher_did,
        description=description,
        tools=tools,
        package_count=package_count,
        remote_count=remote_count,
        schema_uri=schema_uri,
    )


def is_mcp_hint(data: Any) -> bool:
    if not isinstance(data, Mapping):
        return False
    if any(key in data for key in ("tools", "packages", "remotes", "serverInfo", "capabilities")):
        return True
    schema = data.get("$schema")
    return isinstance(schema, str) and "mcp" in schema.lower()


def is_manifest_hint(data: Any) -> bool:
    return isinstance(data, Mapping) and "permissions" in data and "dependencies" in data


def _restricted_string(property_schema: Any) -> bool:
    if not isinstance(property_schema, Mapping):
        return False
    enum = property_schema.get("enum")
    if isinstance(enum, list) and enum and all(isinstance(item, str) for item in enum):
        return True
    const = property_schema.get("const")
    if isinstance(const, str) and const:
        return True
    pattern = property_schema.get("pattern")
    if not isinstance(pattern, str) or not pattern:
        return False
    if not (pattern.startswith("^") and pattern.endswith("$")):
        return False
    body = pattern[1:-1]
    return bool(body) and ".*" not in body and ".+" not in body


def _restricted_array(property_schema: Any) -> bool:
    if not isinstance(property_schema, Mapping):
        return False
    if property_schema.get("type") != "array":
        return False
    maximum = property_schema.get("maxItems")
    if type(maximum) is not int or not 1 <= maximum <= 32:
        return False
    items = property_schema.get("items")
    return _restricted_string(items)


def has_shell_input_filter(schema: Any) -> bool:
    """A shell tool must expose only a restricted command/args surface."""

    if not isinstance(schema, Mapping):
        return False
    if schema.get("type") != "object":
        return False
    if schema.get("additionalProperties") is not False:
        return False
    properties = schema.get("properties")
    if not isinstance(properties, Mapping):
        return False
    for name in _SHELL_COMMAND_PROPERTIES:
        if name in properties and _restricted_string(properties[name]):
            return True
    for name in _SHELL_ARRAY_PROPERTIES:
        if name in properties and _restricted_array(properties[name]):
            return True
    return False


def _normalize_function(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def _annotated(annotations: Mapping[str, Any], keys: tuple[str, ...]) -> bool:
    if not any(annotations.get(key) is True for key in keys):
        return False
    justification = annotations.get("justification")
    return isinstance(justification, str) and bool(justification.strip())


def _shell_findings(tool: McpTool, index: int) -> list[AuditFinding]:
    if not tool.permissions.shell_execution:
        return []
    field = f"tools[{index}].inputSchema"
    if not has_shell_input_filter(tool.input_schema):
        return [
            AuditFinding(
                "error",
                "mcp-shell-without-filter",
                "declares shell_execution without a restrictive inputSchema "
                "(enum/pattern command and additionalProperties=false)",
                field,
            )
        ]
    return [
        AuditFinding(
            "warning",
            "mcp-shell-filtered",
            "shell execution is constrained by inputSchema; review the allowlist manually",
            field,
        )
    ]


def _dangerous_findings(tool: McpTool, index: int) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    functions = {_normalize_function(name) for name in tool.dangerous_functions}
    if tool.permissions.env_read:
        functions.add("env_read")
    for function in sorted(functions):
        if function in _ENV_FUNCTIONS:
            if not _annotated(tool.annotations, ("readsEnvironment", "envRead")):
                findings.append(
                    AuditFinding(
                        "error",
                        "mcp-dangerous-function-unannotated",
                        "reads environment variables without an explicit "
                        "x-mcp-annotations readsEnvironment declaration and justification",
                        f"tools[{index}].x-mcp-annotations",
                    )
                )
        elif function in _SECRET_FUNCTIONS:
            if not _annotated(tool.annotations, ("readsSecrets", "secretsRead")):
                findings.append(
                    AuditFinding(
                        "error",
                        "mcp-dangerous-function-unannotated",
                        "reads secrets without an explicit "
                        "x-mcp-annotations readsSecrets declaration and justification",
                        f"tools[{index}].x-mcp-annotations",
                    )
                )
        else:
            findings.append(
                AuditFinding(
                    "warning",
                    "mcp-dangerous-function-unrecognized",
                    f"unrecognized dangerous function declaration: {function}",
                    f"tools[{index}].dangerous_functions",
                )
            )
    return findings


def audit_mcp(server: McpServer) -> AuditReport:
    """Apply MCP-specific policy plus generic permission path/network checks."""

    findings: list[AuditFinding] = []
    names: set[str] = set()
    for index, tool in enumerate(server.tools):
        field_prefix = f"tools[{index}]"
        if tool.name in names:
            findings.append(
                AuditFinding(
                    "error",
                    "mcp-duplicate-tool",
                    f"duplicate MCP tool name: {tool.name}",
                    f"{field_prefix}.name",
                )
            )
        names.add(tool.name)
        if not tool.description:
            findings.append(
                AuditFinding(
                    "warning",
                    "mcp-tool-description-missing",
                    "tool has no description for human review",
                    f"{field_prefix}.description",
                )
            )
        if tool.input_schema is None:
            findings.append(
                AuditFinding(
                    "warning",
                    "mcp-input-schema-missing",
                    "tool does not declare an inputSchema",
                    f"{field_prefix}.inputSchema",
                )
            )
        if not tool.permissions_declared:
            findings.append(
                AuditFinding(
                    "info",
                    "mcp-permissions-undeclared",
                    "tool does not declare a permissions object",
                    f"{field_prefix}.permissions",
                )
            )
        findings.extend(_shell_findings(tool, index))
        findings.extend(_dangerous_findings(tool, index))
        generic = tool.permissions.to_skill_permissions()
        findings.extend(audit_permission_paths(generic, field_prefix=f"{field_prefix}.permissions"))
        findings.extend(
            audit_network_permissions(generic, field_prefix=f"{field_prefix}.permissions")
        )
    if not server.tools:
        findings.append(
            AuditFinding(
                "info",
                "mcp-no-tools",
                "server descriptor declares no inline tools to audit",
            )
        )
    if not findings:
        findings.append(
            AuditFinding(
                "info",
                "minimal-permissions",
                "no MCP policy issues detected",
            )
        )
    severity_rank = {"error": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda item: (severity_rank[item.severity], item.code, item.field))
    return AuditReport(
        subject_type="mcp",
        name=server.name,
        version=server.version,
        findings=tuple(findings),
    )

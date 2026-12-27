"""JSON-only manifest/MCP loading, type detection, and schema validation."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .identity import PublisherIdentityError, validate_publisher_did
from .mcp import McpParseError, McpServer, is_manifest_hint, is_mcp_hint, parse_mcp
from .models import PayloadError, SkillManifest, SkillPermissions
from .util import DuplicateKeyError, loads_strict

_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}\Z")
_DIGEST_RE = re.compile(r"[0-9a-fA-F]{64}\Z")
_TOP_LEVEL_FIELDS = frozenset(
    {
        "name",
        "version",
        "author",
        "publisher_did",
        "description",
        "permissions",
        "dependencies",
        "digest",
    }
)
_PERMISSION_FIELDS = frozenset({"file_read", "file_write", "network_access", "shell_execution", "env_read"})
_MAX_ITEMS = 256
_MAX_PATH_LENGTH = 1024
_MAX_DEPENDENCY_LENGTH = 512
PAYLOAD_TYPES = frozenset({"manifest", "mcp"})
Payload = SkillManifest | McpServer


class ManifestError(PayloadError):
    """Raised when a manifest cannot be read or fails schema validation."""


class PayloadTypeError(PayloadError):
    """Raised when the payload type is unknown or ambiguous."""


def parse_manifest(data: Any, *, source: str = "<memory>") -> SkillManifest:
    """Validate a decoded manifest object and return immutable models."""

    if not isinstance(data, Mapping):
        raise ManifestError(f"{source}: manifest root must be a mapping")
    for key in data:
        if not isinstance(key, str):
            raise ManifestError(f"{source}: manifest keys must be strings")
    unknown = sorted(set(data) - _TOP_LEVEL_FIELDS)
    if unknown:
        raise ManifestError(f"{source}: unknown manifest field(s): {', '.join(unknown)}")
    missing = sorted(_TOP_LEVEL_FIELDS - set(data) - {"digest"})
    if missing:
        raise ManifestError(f"{source}: missing required manifest field(s): {', '.join(missing)}")

    name = _text_field(data["name"], "name", source, max_length=128)
    if not _NAME_RE.fullmatch(name):
        raise ManifestError(f"{source}: name must match [A-Za-z0-9][A-Za-z0-9._-]*")
    version = _text_field(data["version"], "version", source, max_length=64)
    if not _VERSION_RE.fullmatch(version):
        raise ManifestError(f"{source}: version must match [A-Za-z0-9][A-Za-z0-9.+_-]*")
    author = _text_field(data["author"], "author", source, max_length=256)
    try:
        publisher_did = validate_publisher_did(data["publisher_did"])
    except PublisherIdentityError as exc:
        raise ManifestError(f"{source}: {exc}") from exc
    description = _text_field(
        data["description"], "description", source, max_length=4096, multiline=True
    )

    permissions_data = data["permissions"]
    if not isinstance(permissions_data, Mapping):
        raise ManifestError(f"{source}: permissions must be a mapping")
    for key in permissions_data:
        if not isinstance(key, str):
            raise ManifestError(f"{source}: permission keys must be strings")
    unknown_permissions = sorted(set(permissions_data) - _PERMISSION_FIELDS)
    if unknown_permissions:
        raise ManifestError(
            f"{source}: unknown permission field(s): " + ", ".join(unknown_permissions)
        )
    missing_permissions = sorted((_PERMISSION_FIELDS - {"env_read"}) - set(permissions_data))
    if missing_permissions:
        raise ManifestError(
            f"{source}: missing permission field(s): " + ", ".join(missing_permissions)
        )

    file_read = _string_list(
        permissions_data["file_read"],
        "permissions.file_read",
        source,
        max_length=_MAX_PATH_LENGTH,
    )
    file_write = _string_list(
        permissions_data["file_write"],
        "permissions.file_write",
        source,
        max_length=_MAX_PATH_LENGTH,
    )
    network_access = _bool_field(
        permissions_data["network_access"], "permissions.network_access", source
    )
    shell_execution = _bool_field(
        permissions_data["shell_execution"], "permissions.shell_execution", source
    )
    env_read = _bool_field(
        permissions_data.get("env_read", False), "permissions.env_read", source
    )

    dependencies = _string_list(
        data["dependencies"],
        "dependencies",
        source,
        max_length=_MAX_DEPENDENCY_LENGTH,
    )

    digest: str | None = None
    if data.get("digest") is not None:
        raw_digest = data["digest"]
        if not isinstance(raw_digest, str) or not _DIGEST_RE.fullmatch(raw_digest):
            raise ManifestError(f"{source}: digest must be a 64-character hexadecimal SHA-256")
        digest = raw_digest.lower()

    return SkillManifest(
        name=name,
        version=version,
        author=author,
        publisher_did=publisher_did,
        description=description,
        permissions=SkillPermissions(
            file_read=file_read,
            file_write=file_write,
            network_access=network_access,
            shell_execution=shell_execution,
            env_read=env_read,
        ),
        dependencies=dependencies,
        digest=digest,
    )


def _text_field(
    value: Any,
    field: str,
    source: str,
    *,
    max_length: int,
    multiline: bool = False,
) -> str:
    if not isinstance(value, str):
        raise ManifestError(f"{source}: {field} must be a string")
    if not value:
        raise ManifestError(f"{source}: {field} must not be empty")
    if len(value) > max_length:
        raise ManifestError(f"{source}: {field} is too long (max {max_length})")
    if value != value.strip():
        raise ManifestError(f"{source}: {field} must not have surrounding whitespace")
    for char in value:
        if ord(char) < 0x20 and not (multiline and char in "\n\t"):
            raise ManifestError(f"{source}: {field} contains control characters")
    return value


def _bool_field(value: Any, field: str, source: str) -> bool:
    if type(value) is not bool:
        raise ManifestError(f"{source}: {field} must be a boolean")
    return value


def _string_list(
    value: Any,
    field: str,
    source: str,
    *,
    max_length: int,
) -> list[str]:
    if not isinstance(value, (list, tuple)):
        raise ManifestError(f"{source}: {field} must be a list of strings")
    if len(value) > _MAX_ITEMS:
        raise ManifestError(f"{source}: {field} has too many items (max {_MAX_ITEMS})")
    result: list[str] = []
    for index, item in enumerate(value):
        location = f"{source}: {field}[{index}]"
        if not isinstance(item, str):
            raise ManifestError(f"{location} must be a string")
        if not item:
            raise ManifestError(f"{location} must not be empty")
        if item != item.strip():
            raise ManifestError(f"{location} must not have surrounding whitespace")
        if len(item) > max_length:
            raise ManifestError(f"{location} is too long (max {max_length})")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in item):
            raise ManifestError(f"{location} contains control characters")
        result.append(item)
    return result


def decode_json_document(raw: bytes, source: str) -> Any:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PayloadError(f"{source}: payload is not valid UTF-8") from exc
    try:
        return loads_strict(text)
    except DuplicateKeyError as exc:
        raise PayloadError(f"{source}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise PayloadError(
            f"{source}: invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc


def detect_payload_type(data: Any, *, payload_type: str | None = None) -> str:
    """Determine whether a document is a skill manifest or an MCP descriptor."""

    if payload_type is not None:
        if payload_type not in PAYLOAD_TYPES:
            raise PayloadTypeError(f"unsupported payload type: {payload_type}")
        return payload_type
    mcp = is_mcp_hint(data)
    manifest = is_manifest_hint(data)
    if mcp and manifest:
        raise PayloadTypeError(
            "ambiguous document: contains both MCP and manifest fields; pass --type"
        )
    if mcp:
        return "mcp"
    return "manifest"


def parse_payload(
    data: Any,
    *,
    source: str = "<memory>",
    payload_type: str | None = None,
) -> Payload:
    selected = detect_payload_type(data, payload_type=payload_type)
    if selected == "mcp":
        return parse_mcp(data, source=source)
    return parse_manifest(data, source=source)


def payload_type_of(payload: Payload) -> str:
    if isinstance(payload, McpServer):
        return "mcp"
    return "manifest"


def parse_payload_bytes(
    raw: bytes,
    *,
    source: str = "<memory>",
    payload_type: str | None = None,
) -> Payload:
    document = decode_json_document(raw, source)
    return parse_payload(document, source=source, payload_type=payload_type)


def parse_manifest_bytes(raw: bytes, *, source: str = "<memory>") -> SkillManifest:
    document = decode_json_document(raw, source)
    return parse_manifest(document, source=source)


def load_payload(
    path: str | Path,
    *,
    payload_type: str | None = None,
) -> Payload:
    payload_path = Path(path)
    try:
        raw = payload_path.read_bytes()
    except OSError as exc:
        raise PayloadError(f"cannot read payload {payload_path}: {exc}") from exc
    if payload_path.suffix.lower() in {".yaml", ".yml"}:
        raise PayloadError(f"{payload_path}: YAML is not supported; use JSON")
    return parse_payload_bytes(
        raw,
        source=str(payload_path),
        payload_type=payload_type,
    )


def load_manifest(path: str | Path) -> SkillManifest:
    manifest_path = Path(path)
    try:
        raw = manifest_path.read_bytes()
    except OSError as exc:
        raise ManifestError(f"cannot read manifest {manifest_path}: {exc}") from exc
    if manifest_path.suffix.lower() in {".yaml", ".yml"}:
        raise ManifestError(f"{manifest_path}: YAML is not supported; use JSON")
    return parse_manifest_bytes(raw, source=str(manifest_path))


__all__ = [
    "ManifestError",
    "McpParseError",
    "Payload",
    "PayloadError",
    "PayloadTypeError",
    "decode_json_document",
    "detect_payload_type",
    "load_manifest",
    "load_payload",
    "parse_manifest",
    "parse_manifest_bytes",
    "parse_payload",
    "parse_payload_bytes",
    "payload_type_of",
]

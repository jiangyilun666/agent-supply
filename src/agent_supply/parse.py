"""Manifest loading and strict schema validation."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .models import SkillManifest, SkillPermissions
from .yamlmini import YamlSubsetError, load_yaml

_FORMAT_SUFFIXES = {".json": "json", ".yaml": "yaml", ".yml": "yaml"}
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}\Z")
_DIGEST_RE = re.compile(r"[0-9a-fA-F]{64}\Z")
_TOP_LEVEL_FIELDS = frozenset(
    {
        "name",
        "version",
        "author",
        "description",
        "permissions",
        "dependencies",
        "digest",
    }
)
_PERMISSION_FIELDS = frozenset({"file_read", "file_write", "network_access", "shell_execution"})
_MAX_ITEMS = 256
_MAX_PATH_LENGTH = 1024
_MAX_DEPENDENCY_LENGTH = 512


class ManifestError(ValueError):
    """Raised when a manifest cannot be read or fails schema validation."""


class _DuplicateKeyError(ValueError):
    pass


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKeyError(f"duplicate key: {key!r}")
        result[key] = value
    return result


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
    missing_permissions = sorted(_PERMISSION_FIELDS - set(permissions_data))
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
        description=description,
        permissions=SkillPermissions(
            file_read=file_read,
            file_write=file_write,
            network_access=network_access,
            shell_execution=shell_execution,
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


def _detect_format(source: str, text: str) -> str:
    suffix = Path(source).suffix.lower()
    if suffix in _FORMAT_SUFFIXES:
        return _FORMAT_SUFFIXES[suffix]
    return "json" if text.lstrip().startswith("{") else "yaml"


def parse_manifest_bytes(
    raw: bytes, *, source: str = "<memory>", format: str | None = None
) -> SkillManifest:
    """Decode and parse a UTF-8 JSON or YAML manifest."""

    if format is not None and format not in {"json", "yaml"}:
        raise ManifestError(f"{source}: unsupported manifest format: {format}")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ManifestError(f"{source}: manifest is not valid UTF-8") from exc
    selected = format or _detect_format(source, text)
    if selected == "json":
        try:
            document = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
        except _DuplicateKeyError as exc:
            raise ManifestError(f"{source}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise ManifestError(
                f"{source}: invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
            ) from exc
    else:
        try:
            document = load_yaml(text)
        except YamlSubsetError as exc:
            raise ManifestError(f"{source}: invalid YAML: {exc}") from exc
    return parse_manifest(document, source=source)


def load_manifest(path: str | Path, *, format: str | None = None) -> SkillManifest:
    """Read and validate a manifest from disk."""

    manifest_path = Path(path)
    try:
        raw = manifest_path.read_bytes()
    except OSError as exc:
        raise ManifestError(f"cannot read manifest {manifest_path}: {exc}") from exc
    return parse_manifest_bytes(raw, source=str(manifest_path), format=format)

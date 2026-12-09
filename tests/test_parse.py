from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_supply.mcp import McpServer
from agent_supply.models import PayloadError, SkillManifest, compute_manifest_digest
from agent_supply.parse import (
    ManifestError,
    PayloadTypeError,
    detect_payload_type,
    load_manifest,
    load_payload,
    parse_manifest,
    parse_manifest_bytes,
    parse_payload,
    parse_payload_bytes,
    payload_type_of,
)


def test_parse_manifest_builds_models(manifest_dict) -> None:
    manifest = parse_manifest(manifest_dict)
    assert isinstance(manifest, SkillManifest)
    assert manifest.name == "safe-config-reader"
    assert manifest.permissions.file_read == ["config/*.json"]
    assert manifest.permissions.network_access is False
    assert manifest.digest is None


def test_parse_manifest_accepts_tuple_lists_and_uppercase_digest(manifest_dict) -> None:
    manifest_dict["permissions"]["file_read"] = ("config/*.json",)
    manifest_dict["permissions"]["file_write"] = ("out.txt",)
    manifest_dict["digest"] = "A" * 64
    manifest = parse_manifest(manifest_dict)
    assert manifest.permissions.file_read == ["config/*.json"]
    assert manifest.permissions.file_write == ["out.txt"]
    assert manifest.digest == "a" * 64


def test_parse_manifest_accepts_multiline_description(manifest_dict) -> None:
    manifest_dict["description"] = "line one\nline two\twith tab"
    assert "\n" in parse_manifest(manifest_dict).description


def test_parse_json_bytes_and_bom(manifest_dict) -> None:
    raw = json.dumps(manifest_dict).encode("utf-8")
    assert parse_manifest_bytes(raw).name == "safe-config-reader"
    bom = b"\xef\xbb\xbf" + raw
    assert parse_manifest_bytes(bom, source="manifest.json").name == "safe-config-reader"


def test_parse_yaml_bytes(manifest_dict) -> None:
    yaml_text = """
name: safe-config-reader
version: "1.0.0"
author: Example Security Team
description: Reads local configuration.
permissions:
  file_read:
    - "config/*.json"
  file_write: []
  network_access: false
  shell_execution: false
dependencies:
  - "requests==2.32.3"
digest: null
"""
    manifest = parse_manifest_bytes(yaml_text.encode(), source="manifest.yaml")
    assert manifest.dependencies == ["requests==2.32.3"]


def test_format_detection_sniffing(manifest_dict) -> None:
    raw_json = json.dumps(manifest_dict).encode()
    raw_yaml = b"name: x\n"
    assert parse_manifest_bytes(raw_json, source="manifest.txt").name == "safe-config-reader"
    with pytest.raises(ManifestError, match="missing required"):
        parse_manifest_bytes(raw_yaml, source="manifest.txt")
    assert (
        parse_manifest_bytes(raw_json, source="unknown", format="json").name == "safe-config-reader"
    )


def test_explicit_yaml_format_on_json_fails(manifest_dict) -> None:
    raw = json.dumps(manifest_dict).encode()
    with pytest.raises(PayloadError, match="invalid YAML"):
        parse_manifest_bytes(raw, format="yaml")


def test_unsupported_explicit_format() -> None:
    with pytest.raises(PayloadError, match="unsupported manifest format"):
        parse_manifest_bytes(b"{}", format="toml")


def test_invalid_utf8() -> None:
    with pytest.raises(PayloadError, match="not valid UTF-8"):
        parse_manifest_bytes(b"\xff\xfe")


def test_invalid_json_reports_location() -> None:
    with pytest.raises(PayloadError, match="invalid JSON at line 1"):
        parse_manifest_bytes(b'{"name": ', source="manifest.json")


def test_duplicate_json_keys_rejected() -> None:
    with pytest.raises(PayloadError, match="duplicate key"):
        parse_manifest_bytes(b'{"name": "x", "name": "y"}', source="manifest.json")


def test_invalid_yaml_is_wrapped() -> None:
    with pytest.raises(PayloadError, match="invalid YAML"):
        parse_manifest_bytes(b"name:\n\tbad: 1\n", source="manifest.yaml")


def test_load_manifest_json_and_yaml(tmp_path: Path, manifest_dict) -> None:
    json_path = tmp_path / "manifest.json"
    json_path.write_text(json.dumps(manifest_dict), encoding="utf-8")
    assert load_manifest(json_path).name == "safe-config-reader"

    yaml_path = tmp_path / "manifest.yaml"
    yaml_path.write_text(
        'name: "safe-config-reader"\n'
        'version: "1.0.0"\n'
        "author: Author\n"
        "description: Desc\n"
        "permissions:\n"
        "  file_read: []\n"
        "  file_write: []\n"
        "  network_access: false\n"
        "  shell_execution: false\n"
        "dependencies: []\n",
        encoding="utf-8",
    )
    assert load_manifest(yaml_path).name == "safe-config-reader"


def test_load_manifest_missing_and_directory(tmp_path: Path) -> None:
    with pytest.raises(ManifestError, match="cannot read manifest"):
        load_manifest(tmp_path / "missing.json")
    with pytest.raises(ManifestError, match="cannot read manifest"):
        load_manifest(tmp_path)


def test_load_manifest_format_override(tmp_path: Path, manifest_dict) -> None:
    path = tmp_path / "manifest.data"
    path.write_text(json.dumps(manifest_dict), encoding="utf-8")
    assert load_manifest(path, format="json").name == "safe-config-reader"
    with pytest.raises(PayloadError, match="unsupported manifest format"):
        load_manifest(path, format="xml")


def test_manifest_root_must_be_mapping() -> None:
    with pytest.raises(ManifestError, match="root must be a mapping"):
        parse_manifest([])
    with pytest.raises(ManifestError, match="root must be a mapping"):
        parse_manifest("manifest")


def test_non_string_top_level_key() -> None:
    with pytest.raises(ManifestError, match="keys must be strings"):
        parse_manifest({1: "x"})


def test_unknown_and_missing_fields(manifest_dict) -> None:
    manifest_dict["unexpected"] = True
    with pytest.raises(ManifestError, match="unknown manifest field"):
        parse_manifest(manifest_dict)

    fresh = {k: v for k, v in manifest_dict.items() if k != "unexpected"}
    del fresh["author"]
    with pytest.raises(ManifestError, match="missing required manifest field"):
        parse_manifest(fresh)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("name", "", "must not be empty"),
        ("name", " bad", "surrounding whitespace"),
        ("name", ".hidden", "name must match"),
        ("name", "a" * 129, "too long"),
        ("name", True, "must be a string"),
        ("name", "bad\x00name", "control characters"),
        ("version", "1.0 beta", "version must match"),
        ("version", "1" * 65, "too long"),
        ("version", 1, "must be a string"),
        ("author", "", "must not be empty"),
        ("author", "a" * 257, "too long"),
        ("author", "x\x01", "control characters"),
        ("description", " ", "surrounding whitespace"),
        ("description", "x" * 4097, "too long"),
        ("description", "x\x01", "control characters"),
    ],
)
def test_text_field_validation(manifest_dict, field: str, value, message: str) -> None:
    manifest_dict[field] = value
    with pytest.raises(ManifestError, match=message):
        parse_manifest(manifest_dict)


def test_permissions_validation(manifest_dict) -> None:
    manifest_dict["permissions"] = []
    with pytest.raises(ManifestError, match="permissions must be a mapping"):
        parse_manifest(manifest_dict)

    manifest_dict["permissions"] = {1: []}
    with pytest.raises(ManifestError, match="permission keys must be strings"):
        parse_manifest(manifest_dict)

    manifest_dict["permissions"] = {"file_read": []}
    with pytest.raises(ManifestError, match="missing permission field"):
        parse_manifest(manifest_dict)

    manifest_dict["permissions"] = {
        "file_read": [],
        "file_write": [],
        "network_access": False,
        "shell_execution": False,
        "extra": True,
    }
    with pytest.raises(ManifestError, match="unknown permission field"):
        parse_manifest(manifest_dict)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("file_read", "config/*.json", "must be a list"),
        ("file_read", ["/x"] * 257, "too many items"),
        ("file_read", [1], r"file_read\[0\] must be a string"),
        ("file_read", [""], r"file_read\[0\] must not be empty"),
        ("file_read", [" x"], r"file_read\[0\] must not have surrounding whitespace"),
        ("file_read", ["x" * 1025], "too long"),
        ("file_read", ["x\x01"], "control characters"),
        ("file_read", ["x\x7f"], "control characters"),
        ("dependencies", "requests", "must be a list"),
        ("dependencies", [""], r"dependencies\[0\] must not be empty"),
        ("dependencies", ["x" * 513], "too long"),
    ],
)
def test_string_list_validation(manifest_dict, field: str, value, message: str) -> None:
    if field == "dependencies":
        manifest_dict[field] = value
    else:
        manifest_dict["permissions"][field] = value
    with pytest.raises(ManifestError, match=message):
        parse_manifest(manifest_dict)


@pytest.mark.parametrize("value", [1, 0, "false", None, []])
def test_boolean_fields_are_strict(manifest_dict, value) -> None:
    manifest_dict["permissions"]["network_access"] = value
    with pytest.raises(ManifestError, match="network_access must be a boolean"):
        parse_manifest(manifest_dict)
    manifest_dict["permissions"]["network_access"] = False
    manifest_dict["permissions"]["shell_execution"] = value
    with pytest.raises(ManifestError, match="shell_execution must be a boolean"):
        parse_manifest(manifest_dict)


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (123, "must be a 64-character hexadecimal"),
        ("abc", "must be a 64-character hexadecimal"),
        ("g" * 64, "must be a 64-character hexadecimal"),
    ],
)
def test_digest_validation(manifest_dict, value, message: str) -> None:
    manifest_dict["digest"] = value
    with pytest.raises(ManifestError, match=message):
        parse_manifest(manifest_dict)


def test_digest_can_be_omitted(manifest_dict) -> None:
    del manifest_dict["digest"]
    assert parse_manifest(manifest_dict).digest is None


def test_parsed_manifest_digest_is_canonical(manifest_dict) -> None:
    base = parse_manifest(manifest_dict)
    expected = compute_manifest_digest(base)
    manifest_dict["digest"] = expected
    assert parse_manifest(manifest_dict).digest == expected


def test_error_messages_include_source(manifest_dict) -> None:
    manifest_dict["name"] = ""
    with pytest.raises(ManifestError, match=r"unit-test\.json"):
        parse_manifest(manifest_dict, source="unit-test.json")


def test_parse_mcp_payload_and_detection(mcp_server_dict) -> None:
    raw = json.dumps(mcp_server_dict).encode()
    payload = parse_payload_bytes(raw, source="server.json")
    assert isinstance(payload, McpServer)
    assert payload_type_of(payload) == "mcp"
    assert detect_payload_type(mcp_server_dict) == "mcp"
    assert detect_payload_type({}, payload_type="mcp") == "mcp"
    assert detect_payload_type({}, payload_type="manifest") == "manifest"
    with pytest.raises(PayloadTypeError, match="unsupported payload type"):
        detect_payload_type({}, payload_type="other")


def test_parse_payload_explicit_type(manifest_dict, mcp_server_dict) -> None:
    assert isinstance(parse_payload(manifest_dict, payload_type="manifest"), SkillManifest)
    with pytest.raises(PayloadError):
        parse_payload(manifest_dict, payload_type="mcp")
    with pytest.raises(PayloadError):
        parse_payload(mcp_server_dict, payload_type="manifest")


def test_ambiguous_payload_is_rejected(manifest_dict, mcp_server_dict) -> None:
    ambiguous = dict(mcp_server_dict)
    ambiguous["permissions"] = manifest_dict["permissions"]
    ambiguous["dependencies"] = []
    with pytest.raises(PayloadTypeError, match="ambiguous"):
        detect_payload_type(ambiguous)
    with pytest.raises(PayloadTypeError, match="ambiguous"):
        parse_payload(ambiguous)


def test_parse_mcp_yaml_and_load_payload(tmp_path: Path, mcp_server_dict) -> None:
    yaml_text = f"""
$schema: "{mcp_server_dict["$schema"]}"
name: acme/safe-ops
version: "1.0.0"
description: Safe MCP demo.
tools: []
"""
    path = tmp_path / "server.yaml"
    path.write_text(yaml_text, encoding="utf-8")
    payload = load_payload(path)
    assert isinstance(payload, McpServer)
    assert payload.tools == ()


def test_load_payload_missing_and_invalid_type(tmp_path: Path) -> None:
    with pytest.raises(PayloadError, match="cannot read payload"):
        load_payload(tmp_path / "missing.json")
    path = tmp_path / "payload.json"
    path.write_text("{}", encoding="utf-8")
    with pytest.raises(PayloadError):
        load_payload(path, payload_type="other")


def test_parse_payload_bytes_bom_and_duplicate_keys(mcp_server_dict) -> None:
    raw = json.dumps(mcp_server_dict).encode()
    assert isinstance(parse_payload_bytes(b"\xef\xbb\xbf" + raw, source="server.json"), McpServer)
    with pytest.raises(PayloadError, match="duplicate key"):
        parse_payload_bytes(b'{"a":1,"a":2}')

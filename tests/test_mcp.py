from __future__ import annotations

import copy

import pytest

from agent_supply.mcp import (
    McpParseError,
    has_shell_input_filter,
    parse_mcp,
)


def make_server(mcp_server_dict, tools=None):
    data = copy.deepcopy(mcp_server_dict)
    if tools is not None:
        data["tools"] = tools
    return data


def tool(**overrides):
    base = {
        "name": "tool",
        "description": "A tool.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "permissions": {
            "file_read": [],
            "file_write": [],
            "network_access": False,
            "shell_execution": False,
            "env_read": False,
        },
    }
    base.update(overrides)
    return base


def codes(server) -> set[str]:
    from agent_supply.mcp import audit_mcp

    return {finding.code for finding in audit_mcp(server).findings}


def test_parse_safe_mcp_server(mcp_server_dict) -> None:
    server = parse_mcp(mcp_server_dict)
    assert server.name == "acme/safe-ops"
    assert server.schema_uri is not None
    assert len(server.tools) == 1
    assert server.tools[0].permissions_declared is True
    assert server.tools[0].permissions.file_read == []


def test_parse_permissions_defaults_and_server_counts(mcp_server_dict) -> None:
    data = make_server(mcp_server_dict, tools=[{"name": "bare"}])
    data["packages"] = [{"registryType": "pypi", "identifier": "pkg"}]
    data["remotes"] = [{"type": "streamable-http", "url": "https://example.test"}]
    data["serverInfo"] = {"name": "demo"}
    data["capabilities"] = {"tools": {}}
    server = parse_mcp(data)
    assert server.tools[0].permissions_declared is False
    assert server.tools[0].permissions.shell_execution is False
    assert server.package_count == 1
    assert server.remote_count == 1


def test_permissions_to_dict(mcp_server_dict) -> None:
    server = parse_mcp(
        make_server(
            mcp_server_dict,
            tools=[
                tool(
                    permissions={
                        "file_read": ["a"],
                        "file_write": ["b"],
                        "network_access": True,
                        "shell_execution": True,
                        "env_read": True,
                    }
                )
            ],
        )
    )
    assert server.tools[0].permissions.to_dict()["env_read"] is True
    assert server.tools[0].permissions.to_skill_permissions().network_access is True


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda data: data.update({"name": ""}), "name"),
        (lambda data: data.update({"name": " bad/name"}), "name"),
        (lambda data: data.update({"version": "1.0 beta"}), "version"),
        (lambda data: data.update({"description": ""}), "description"),
        (lambda data: data.update({"tools": "bad"}), "tools"),
        (lambda data: data.update({"packages": "bad"}), "packages"),
        (lambda data: data.update({"remotes": "bad"}), "remotes"),
        (lambda data: data.update({"serverInfo": []}), "serverInfo"),
        (lambda data: data.update({"capabilities": []}), "capabilities"),
        (lambda data: data.update({"$schema": []}), r"\$schema"),
        (lambda data: data.update({"unknown": True}), "unknown"),
        (lambda data: data["tools"][0].update({"unknown": True}), "unknown MCP tool"),
        (lambda data: data["tools"][0].update({"name": ""}), "name"),
        (lambda data: data["tools"][0].update({"inputSchema": []}), "inputSchema"),
        (lambda data: data["tools"][0].update({"outputSchema": []}), "outputSchema"),
        (
            lambda data: data["tools"][0]["permissions"].update({"unknown": True}),
            "unknown MCP permission",
        ),
        (
            lambda data: data["tools"][0].update({"x-mcp-annotations": []}),
            "x-mcp-annotations",
        ),
        (
            lambda data: data["tools"][0].update({"dangerous_functions": "x"}),
            "dangerous_functions",
        ),
        (lambda data: data["tools"][0].update({"permissions": {"env_read": 1}}), "boolean"),
        (lambda data: data["tools"][0].update({"permissions": {"file_read": "x"}}), "list"),
        (lambda data: data["tools"][0].update({"permissions": {"file_read": [1]}}), "non-empty"),
    ],
)
def test_parse_mcp_errors(mcp_server_dict, mutate, message: str) -> None:
    data = make_server(mcp_server_dict)
    mutate(data)
    with pytest.raises(McpParseError, match=message):
        parse_mcp(data)


def test_parse_mcp_edge_types(mcp_server_dict) -> None:
    with pytest.raises(McpParseError, match="root"):
        parse_mcp([])
    data = make_server(mcp_server_dict)
    data[1] = "x"
    with pytest.raises(McpParseError, match="keys"):
        parse_mcp(data)
    data = make_server(mcp_server_dict)
    data["x-extension"] = {"anything": True}
    assert parse_mcp(data).name == "acme/safe-ops"
    data = make_server(mcp_server_dict)
    data["packages"] = ["not object"]
    with pytest.raises(McpParseError, match="packages"):
        parse_mcp(data)


def test_shell_filter_detection() -> None:
    assert has_shell_input_filter(
        {
            "type": "object",
            "properties": {"command": {"type": "string", "enum": ["status"]}},
            "additionalProperties": False,
        }
    )
    assert has_shell_input_filter(
        {
            "type": "object",
            "properties": {"cmd": {"type": "string", "pattern": "^[a-z]+$"}},
            "additionalProperties": False,
        }
    )
    assert has_shell_input_filter(
        {
            "type": "object",
            "properties": {"script": {"type": "string", "const": "status"}},
            "additionalProperties": False,
        }
    )
    assert has_shell_input_filter(
        {
            "type": "object",
            "properties": {
                "args": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["--status"]},
                    "maxItems": 1,
                }
            },
            "additionalProperties": False,
        }
    )
    assert not has_shell_input_filter(
        {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "additionalProperties": False,
        }
    )
    assert not has_shell_input_filter(
        {
            "type": "object",
            "properties": {"command": {"type": "string", "pattern": "^.*$"}},
            "additionalProperties": False,
        }
    )
    assert not has_shell_input_filter(
        {
            "type": "object",
            "properties": {"command": {"type": "string", "enum": ["status"]}},
        }
    )
    assert not has_shell_input_filter(
        {
            "type": "array",
            "properties": {"command": {"type": "string", "enum": ["status"]}},
            "additionalProperties": False,
        }
    )
    assert not has_shell_input_filter(None)
    assert not has_shell_input_filter({"type": "object", "properties": []})


def test_audit_safe_mcp_is_clean(mcp_server_dict) -> None:
    from agent_supply.mcp import audit_mcp

    report = audit_mcp(parse_mcp(mcp_server_dict))
    assert report.ok
    assert [finding.code for finding in report.findings] == ["minimal-permissions"]


def test_audit_shell_without_filter(mcp_server_dict) -> None:
    server = parse_mcp(
        make_server(
            mcp_server_dict,
            tools=[tool(name="run", permissions={"shell_execution": True})],
        )
    )
    assert "mcp-shell-without-filter" in codes(server)


def test_audit_shell_with_filter_warns(mcp_server_dict) -> None:
    server = parse_mcp(
        make_server(
            mcp_server_dict,
            tools=[
                tool(
                    name="run",
                    inputSchema={
                        "type": "object",
                        "properties": {"command": {"type": "string", "enum": ["status"]}},
                        "additionalProperties": False,
                    },
                    permissions={"shell_execution": True},
                )
            ],
        )
    )
    report_codes = codes(server)
    assert "mcp-shell-filtered" in report_codes
    from agent_supply.mcp import audit_mcp

    report = audit_mcp(server)
    assert report.exit_code == 0


def test_audit_environment_annotation(mcp_server_dict) -> None:
    annotated = tool(
        name="env",
        permissions={"env_read": True},
        **{
            "x-mcp-annotations": {
                "readsEnvironment": True,
                "justification": "Only documented values.",
            }
        },
    )
    server = parse_mcp(make_server(mcp_server_dict, tools=[annotated]))
    assert "mcp-dangerous-function-unannotated" not in codes(server)

    unannotated = tool(name="env", permissions={"env_read": True})
    server = parse_mcp(make_server(mcp_server_dict, tools=[unannotated]))
    assert "mcp-dangerous-function-unannotated" in codes(server)

    no_justification = tool(
        name="env",
        permissions={"env_read": True},
        **{"x-mcp-annotations": {"readsEnvironment": True}},
    )
    server = parse_mcp(make_server(mcp_server_dict, tools=[no_justification]))
    assert "mcp-dangerous-function-unannotated" in codes(server)


def test_audit_dangerous_functions(mcp_server_dict) -> None:
    unknown = tool(name="unknown", dangerous_functions=["do_something_weird"])
    server = parse_mcp(make_server(mcp_server_dict, tools=[unknown]))
    assert "mcp-dangerous-function-unrecognized" in codes(server)

    secret = tool(name="secret", dangerous_functions=["read_secrets"])
    server = parse_mcp(make_server(mcp_server_dict, tools=[secret]))
    assert "mcp-dangerous-function-unannotated" in codes(server)

    secret_annotated = tool(
        name="secret",
        dangerous_functions=["read_secrets"],
        **{
            "x-mcp-annotations": {
                "readsSecrets": True,
                "justification": "Needed for the documented operation.",
            }
        },
    )
    server = parse_mcp(make_server(mcp_server_dict, tools=[secret_annotated]))
    assert "mcp-dangerous-function-unannotated" not in codes(server)


def test_audit_duplicate_missing_metadata_and_permissions(mcp_server_dict) -> None:
    duplicate = tool(name="same")
    bare = {
        "name": "same",
        "permissions": {
            "file_write": ["/etc/passwd"],
            "network_access": True,
        },
    }
    server = parse_mcp(make_server(mcp_server_dict, tools=[duplicate, bare]))
    report_codes = codes(server)
    assert "mcp-duplicate-tool" in report_codes
    assert "mcp-tool-description-missing" in report_codes
    assert "mcp-input-schema-missing" in report_codes
    assert "dangerous-write" in report_codes
    assert "network-access" in report_codes
    assert "mcp-permissions-undeclared" not in report_codes


def test_audit_undeclared_permissions_and_no_tools(mcp_server_dict) -> None:
    server = parse_mcp(make_server(mcp_server_dict, tools=[{"name": "bare"}]))
    report_codes = codes(server)
    assert "mcp-permissions-undeclared" in report_codes
    assert "mcp-input-schema-missing" in report_codes
    assert "mcp-tool-description-missing" in report_codes

    server = parse_mcp(make_server(mcp_server_dict, tools=[]))
    assert "mcp-no-tools" in codes(server)

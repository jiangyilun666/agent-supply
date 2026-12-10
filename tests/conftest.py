from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from agent_supply.keys import KeyPairResult, write_keypair


@pytest.fixture
def manifest_dict() -> dict[str, Any]:
    return {
        "name": "safe-config-reader",
        "version": "1.0.0",
        "author": "Example Security Team",
        "publisher_did": "did:web:example.com:safe-config-reader",
        "description": "Reads local configuration.",
        "permissions": {
            "file_read": ["config/*.json"],
            "file_write": [],
            "network_access": False,
            "shell_execution": False,
        },
        "dependencies": ["requests==2.32.3"],
        "digest": None,
    }


@pytest.fixture
def manifest_factory(manifest_dict: dict[str, Any]):
    def make(**overrides: Any) -> dict[str, Any]:
        data = copy.deepcopy(manifest_dict)
        data.update(overrides)
        return data

    return make


@pytest.fixture
def mcp_server_dict() -> dict[str, Any]:
    return {
        "$schema": "https://agent-supply.dev/schemas/mcp-server-v1.json",
        "name": "acme/safe-ops",
        "version": "1.0.0",
        "publisher_did": "did:web:example.com:acme-safe-ops",
        "description": "Safe MCP demo.",
        "tools": [
            {
                "name": "status",
                "description": "Return status for an allowlisted component.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"component": {"type": "string", "enum": ["api", "db"]}},
                    "required": ["component"],
                    "additionalProperties": False,
                },
                "permissions": {
                    "file_read": [],
                    "file_write": [],
                    "network_access": False,
                    "shell_execution": False,
                    "env_read": False,
                },
                "x-mcp-annotations": {"readOnlyHint": True},
            }
        ],
    }


@pytest.fixture
def requirements_text() -> str:
    return "\n".join(
        [
            "# demo requirements",
            "--index-url https://pypi.org/simple",
            "acme-internal-billing>=1.0",
            "requests==2.32.3",
            "reqeusts==1.0.0",
            "flask>=3.0",
            "https://example.invalid/tool.whl#egg=agent-tool",
        ]
    )


@pytest.fixture
def payload_writer(tmp_path: Path):
    def write(
        data: dict[str, Any],
        name: str = "payload.json",
        *,
        raw: bytes | None = None,
    ) -> Path:
        path = tmp_path / name
        if raw is not None:
            path.write_bytes(raw)
        else:
            path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return path

    return write


@pytest.fixture
def keypair(tmp_path: Path) -> KeyPairResult:
    return write_keypair(tmp_path / "keys" / "demo.key")


@pytest.fixture
def trust_policy_path(tmp_path: Path) -> Path:
    path = tmp_path / "trust-policy.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "allowed_dids": [
                    "did:web:example.com:safe-config-reader",
                    "did:web:example.com:acme-safe-ops",
                ],
            }
        ),
        encoding="utf-8",
    )
    return path

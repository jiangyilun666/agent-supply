from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest


@pytest.fixture
def manifest_dict() -> dict[str, Any]:
    return {
        "name": "safe-config-reader",
        "version": "1.0.0",
        "author": "Example Security Team",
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
def manifest_writer(tmp_path: Path):
    def write(
        data: dict[str, Any],
        name: str = "manifest.json",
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

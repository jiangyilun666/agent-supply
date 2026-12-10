from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from agent_supply.ast_audit import PermissionMismatchError, audit_skill_dir
from agent_supply.audit import audit_manifest
from agent_supply.dependencies import audit_requirements_file
from agent_supply.mcp import McpServer, audit_mcp
from agent_supply.models import compute_manifest_digest
from agent_supply.parse import load_manifest, load_payload
from agent_supply.typosquat import TyposquattingError

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def test_example_manifest_digests_are_current() -> None:
    for relative in (
        "examples/safe-skill/manifest.json",
        "examples/dangerous-skill/manifest.json",
        "examples/tampered-skill/manifest.json",
        "examples/lying-skill/manifest.json",
    ):
        manifest = load_manifest(ROOT / relative)
        assert manifest.digest == compute_manifest_digest(manifest), relative


def test_safe_skill_directory_ast_audit() -> None:
    report = audit_skill_dir(EXAMPLES / "safe-skill")
    assert report.ok
    assert "ast-audit-clean" in {finding.code for finding in report.findings}


def test_lying_skill_directory_is_caught() -> None:
    with pytest.raises(PermissionMismatchError):
        audit_skill_dir(EXAMPLES / "lying-skill")


def test_dangerous_manifest_example() -> None:
    report = audit_manifest(load_manifest(EXAMPLES / "dangerous-skill" / "manifest.json"))
    assert report.exit_code == 1
    assert "shell-execution" in {finding.code for finding in report.findings}


def test_mcp_examples() -> None:
    safe = load_payload(EXAMPLES / "safe-mcp" / "server.json")
    dangerous = load_payload(EXAMPLES / "dangerous-mcp" / "server.json")
    assert isinstance(safe, McpServer)
    assert isinstance(dangerous, McpServer)
    assert audit_mcp(safe).ok
    assert audit_mcp(dangerous).exit_code == 1


def test_requirements_example_typosquatting() -> None:
    with pytest.raises(TyposquattingError):
        audit_requirements_file(EXAMPLES / "requirements" / "insecure-requirements.txt")


def test_run_demos_script_exit_zero() -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    completed = subprocess.run(
        [sys.executable, str(EXAMPLES / "run_demos.py")],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "All demo exit codes match the V4.1 contract" in completed.stdout

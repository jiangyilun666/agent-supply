from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from agent_supply.audit import audit_manifest
from agent_supply.crypto import verify_manifest
from agent_supply.models import compute_manifest_digest
from agent_supply.parse import load_manifest

ROOT = Path(__file__).resolve().parents[1]
DEMO_KEY = "agent-supply-demo-key-2026"


def test_example_digests_are_current() -> None:
    for relative in (
        "examples/safe-skill/manifest.json",
        "examples/dangerous-skill/manifest.json",
        "examples/tampered-skill/manifest.json",
    ):
        manifest = load_manifest(ROOT / relative)
        assert manifest.digest == compute_manifest_digest(manifest), relative


def test_safe_example_audits_clean() -> None:
    report = audit_manifest(load_manifest(ROOT / "examples/safe-skill/manifest.json"))
    assert report.ok
    assert report.summary()["errors"] == 0
    assert report.summary()["warnings"] == 0


def test_dangerous_example_has_expected_errors() -> None:
    report = audit_manifest(load_manifest(ROOT / "examples/dangerous-skill/manifest.json"))
    codes = {finding.code for finding in report.findings}
    assert report.exit_code == 1
    assert "shell-execution" in codes
    assert "dangerous-write" in codes
    assert "credential-read" in codes
    assert "data-exfiltration-risk" in codes


def test_tampered_example_fails_verification() -> None:
    result = verify_manifest(
        ROOT / "examples/tampered-skill/manifest.json",
        ROOT / "examples/tampered-skill/manifest.json.skill.sig",
        DEMO_KEY,
    )
    assert result.valid is False
    assert "bytes" in result.reason


def test_run_demos_script_exit_zero() -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    completed = subprocess.run(
        [sys.executable, str(ROOT / "examples/run_demos.py")],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "All demo exit codes match" in completed.stdout

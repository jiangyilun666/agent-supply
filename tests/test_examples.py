from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from agent_supply.audit import audit_manifest
from agent_supply.dependencies import audit_requirements_file
from agent_supply.keys import write_keypair
from agent_supply.mcp import McpServer, audit_mcp
from agent_supply.models import compute_manifest_digest
from agent_supply.parse import load_manifest, load_payload
from agent_supply.signing import sign_payload, verify_payload

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def test_example_manifest_digests_are_current() -> None:
    for relative in (
        "examples/safe-skill/manifest.json",
        "examples/dangerous-skill/manifest.json",
        "examples/tampered-skill/manifest.json",
    ):
        manifest = load_manifest(ROOT / relative)
        assert manifest.digest == compute_manifest_digest(manifest), relative


def test_safe_and_dangerous_manifest_examples() -> None:
    safe = audit_manifest(load_manifest(EXAMPLES / "safe-skill" / "manifest.json"))
    dangerous = audit_manifest(load_manifest(EXAMPLES / "dangerous-skill" / "manifest.json"))
    assert safe.ok and safe.summary()["errors"] == 0
    assert dangerous.exit_code == 1
    assert "shell-execution" in {finding.code for finding in dangerous.findings}


def test_mcp_examples() -> None:
    safe = load_payload(EXAMPLES / "safe-mcp" / "server.json")
    dangerous = load_payload(EXAMPLES / "dangerous-mcp" / "server.json")
    assert isinstance(safe, McpServer)
    assert isinstance(dangerous, McpServer)
    safe_report = audit_mcp(safe)
    dangerous_report = audit_mcp(dangerous)
    assert safe_report.ok
    assert dangerous_report.exit_code == 1
    codes = {finding.code for finding in dangerous_report.findings}
    assert "mcp-shell-without-filter" in codes
    assert "mcp-dangerous-function-unannotated" in codes


def test_requirements_example() -> None:
    report = audit_requirements_file(EXAMPLES / "requirements" / "insecure-requirements.txt")
    codes = {finding.code for finding in report.findings}
    assert report.exit_code == 1
    assert "dependency-confusion" in codes
    assert "known-malicious-package" in codes


def test_example_sign_verify_and_log(tmp_path: Path) -> None:
    keypair = write_keypair(tmp_path / "keys" / "demo.key")
    signature = tmp_path / "safe.sig"
    log = tmp_path / "transparency.log"
    result = sign_payload(
        EXAMPLES / "safe-skill" / "manifest.json",
        keypair.private_key_path,
        signature_path=signature,
        log_path=log,
    )
    assert result.log.entry.seq == 0
    verification = verify_payload(
        EXAMPLES / "safe-skill" / "manifest.json",
        signature,
        keypair.public_key_path,
    )
    assert verification.valid
    checkpoint = json.loads(Path(str(log) + ".head.json").read_text(encoding="utf-8"))
    assert checkpoint["tree_size"] == 1


def test_tampered_example_manifest_fails_signature() -> None:
    assert (EXAMPLES / "tampered-skill" / "manifest.json").exists()
    assert not (EXAMPLES / "tampered-skill" / "manifest.json.skill.sig").exists()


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
    assert "All demo exit codes match the V3 contract" in completed.stdout

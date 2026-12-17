from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_supply.ast_audit import SkillAuditError
from agent_supply.attestation import (
    ATTESTATION_KIND,
    ATTESTATION_VERSION,
    AttestationError,
    attestation_digest,
    build_supply_attestation,
    format_issued_at,
    normalize_attestation_text,
    write_attestation,
)
from agent_supply.models import PayloadError
from agent_supply.util import canonical_json

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
FIXED_ISSUED_AT = "2026-12-17T00:00:00.000Z"

# Independent vector shared with the omni-guard / omni-receipt teams.
VECTOR_BODY: dict[str, Any] = {
    "attestationVersion": 1,
    "kind": "agent-supply.skill-audit",
    "issuedAt": "2026-12-17T00:00:00.000Z",
    "skill": {"files": [], "name": "demo-skill", "version": "0.1.0"},
    "verdict": "pass",
    "summary": {"errors": 0, "info": 0, "warnings": 0},
    "findings": [],
}
VECTOR_CANONICAL = (
    '{"attestationVersion":1,"findings":[],"issuedAt":"2026-12-17T00:00:00.000Z",'
    '"kind":"agent-supply.skill-audit","skill":{"files":[],"name":"demo-skill",'
    '"version":"0.1.0"},"summary":{"errors":0,"info":0,"warnings":0},"verdict":"pass"}'
)
VECTOR_DIGEST = "e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95"


def manifest_dict(name: str = "attest-skill", **permissions: Any) -> dict[str, Any]:
    return {
        "name": name,
        "version": "0.1.0",
        "author": "Test Author",
        "publisher_did": f"did:web:example.com:{name}",
        "description": "Attestation test skill.",
        "permissions": {
            "file_read": [],
            "file_write": [],
            "network_access": False,
            "shell_execution": False,
            **permissions,
        },
        "dependencies": [],
    }


def write_skill(tmp_path: Path, files: dict[str, str], **manifest: Any) -> Path:
    root = tmp_path / "skill"
    root.mkdir(parents=True)
    (root / "manifest.json").write_text(json.dumps(manifest_dict(**manifest)), encoding="utf-8")
    for relative, source in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    return root


# ---------------------------------------------------------------------------
# Fixed vector and digest
# ---------------------------------------------------------------------------


def test_fixed_vector_canonical_json_and_digest() -> None:
    assert canonical_json(VECTOR_BODY) == VECTOR_CANONICAL
    assert hashlib.sha256(VECTOR_CANONICAL.encode("utf-8")).hexdigest() == VECTOR_DIGEST
    assert attestation_digest(VECTOR_BODY) == VECTOR_DIGEST
    # The digest field itself is never part of the hashed body.
    with_digest = {**VECTOR_BODY, "attestationDigest": "anything"}
    assert attestation_digest(with_digest) == VECTOR_DIGEST
    # Key insertion order does not matter for the canonical body.
    reordered = {key: VECTOR_BODY[key] for key in reversed(list(VECTOR_BODY))}
    assert attestation_digest(reordered) == VECTOR_DIGEST
    # Every field participates in the digest.
    for key in VECTOR_BODY:
        altered = json.loads(json.dumps(VECTOR_BODY))
        altered[key] = "tampered"
        if key == "skill":
            altered["skill"] = {"files": [], "name": "evil", "version": "0.1.0"}
        assert attestation_digest(altered) != VECTOR_DIGEST, key


def test_attestation_digest_rejects_bad_input() -> None:
    with pytest.raises(AttestationError, match="must be a JSON object"):
        attestation_digest(["not", "a", "dict"])  # type: ignore[arg-type]
    with pytest.raises(AttestationError, match="must be a JSON object"):
        attestation_digest("nope")  # type: ignore[arg-type]
    with pytest.raises(AttestationError, match="not JSON-serializable"):
        attestation_digest({"value": object()})


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------


def test_build_safe_example_attestation() -> None:
    attestation = build_supply_attestation(EXAMPLES / "safe-skill", issued_at=FIXED_ISSUED_AT)
    assert set(attestation) == {
        "attestationVersion",
        "kind",
        "issuedAt",
        "skill",
        "verdict",
        "summary",
        "findings",
        "attestationDigest",
    }
    assert attestation["attestationVersion"] == ATTESTATION_VERSION == 1
    assert attestation["kind"] == ATTESTATION_KIND == "agent-supply.skill-audit"
    assert attestation["issuedAt"] == FIXED_ISSUED_AT
    assert attestation["verdict"] == "pass"
    assert attestation["skill"]["name"] == "safe-config-reader"
    assert attestation["skill"]["version"] == "1.0.0"
    files = attestation["skill"]["files"]
    assert [entry["path"] for entry in files] == ["config_reader.py", "manifest.json"]
    for entry in files:
        raw = (EXAMPLES / "safe-skill" / entry["path"]).read_bytes()
        assert entry["sha256"] == hashlib.sha256(raw).hexdigest()
        assert len(entry["sha256"]) == 64
    assert attestation["summary"] == {"errors": 0, "warnings": 0, "info": 1}
    assert attestation["findings"] == [
        {
            "severity": "info",
            "code": "ast-audit-clean",
            "message": "AST policy matched declared permissions across 1 source file(s)",
            "field": "",
        }
    ]
    body = {key: value for key, value in attestation.items() if key != "attestationDigest"}
    assert attestation["attestationDigest"] == attestation_digest(body)
    assert (
        attestation["attestationDigest"]
        == hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
    )


def test_builder_is_deterministic_for_fixed_issued_at() -> None:
    first = build_supply_attestation(EXAMPLES / "safe-skill", issued_at=FIXED_ISSUED_AT)
    second = build_supply_attestation(EXAMPLES / "safe-skill", issued_at=FIXED_ISSUED_AT)
    assert first == second
    serialized = json.dumps(first, ensure_ascii=False, sort_keys=True)
    assert attestation_digest(json.loads(serialized)) == first["attestationDigest"]
    other = build_supply_attestation(EXAMPLES / "safe-skill", issued_at="2026-12-18T00:00:00.000Z")
    assert other["issuedAt"] != first["issuedAt"]
    assert other["attestationDigest"] != first["attestationDigest"]
    assert other["skill"] == first["skill"]


def test_builder_defaults_issued_at_to_current_utc() -> None:
    before = datetime.now(timezone.utc) - timedelta(seconds=5)
    attestation = build_supply_attestation(EXAMPLES / "safe-skill")
    after = datetime.now(timezone.utc) + timedelta(seconds=5)
    text = attestation["issuedAt"]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", text)
    parsed = datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    assert before <= parsed <= after


def test_builder_marks_failing_skill_as_fail() -> None:
    attestation = build_supply_attestation(EXAMPLES / "lying-skill", issued_at=FIXED_ISSUED_AT)
    assert attestation["verdict"] == "fail"
    assert attestation["summary"]["errors"] == len(
        [finding for finding in attestation["findings"] if finding["severity"] == "error"]
    )
    codes = {finding["code"] for finding in attestation["findings"]}
    assert "ast-shell-execution" in codes
    assert "ast-network-access" in codes
    assert attestation["skill"]["files"][0]["path"] == "manifest.json"
    assert {entry["path"] for entry in attestation["skill"]["files"]} == {
        "manifest.json",
        "tool.py",
    }
    assert attestation_digest(attestation) == attestation["attestationDigest"]


def test_builder_includes_dataflow_errors_in_verdict(tmp_path: Path) -> None:
    root = write_skill(
        tmp_path,
        {"tool.py": "def run():\n    return __import__(input())\n"},
    )
    attestation = build_supply_attestation(root, issued_at=FIXED_ISSUED_AT)
    assert attestation["verdict"] == "fail"
    codes = [finding["code"] for finding in attestation["findings"]]
    assert "taint-flow-to-dynamic-code" in codes
    assert "dynamic-code-execution" in codes
    assert "digest-absent" in codes
    assert attestation["summary"]["errors"] >= 1
    assert attestation["summary"]["warnings"] >= 1
    assert attestation["summary"] == {
        "errors": sum(1 for f in attestation["findings"] if f["severity"] == "error"),
        "warnings": sum(1 for f in attestation["findings"] if f["severity"] == "warning"),
        "info": sum(1 for f in attestation["findings"] if f["severity"] == "info"),
    }
    assert [entry["path"] for entry in attestation["skill"]["files"]] == [
        "manifest.json",
        "tool.py",
    ]
    assert attestation_digest(attestation) == attestation["attestationDigest"]


def test_builder_clean_skill_without_findings_errors(tmp_path: Path) -> None:
    root = write_skill(tmp_path, {"helper.py": "def add(a, b):\n    return a + b\n"})
    attestation = build_supply_attestation(root, issued_at=FIXED_ISSUED_AT)
    assert attestation["verdict"] == "pass"
    assert attestation["summary"]["errors"] == 0
    assert [entry["path"] for entry in attestation["skill"]["files"]] == [
        "helper.py",
        "manifest.json",
    ]


def test_builder_normalizes_nfd_and_control_characters(tmp_path: Path) -> None:
    root = write_skill(
        tmp_path,
        {"cafe\u0301.py": "import os\ndef handler(cmd):\n    os.system(cmd)\n"},
    )
    attestation = build_supply_attestation(root, issued_at=FIXED_ISSUED_AT)
    paths = [entry["path"] for entry in attestation["skill"]["files"]]
    assert "caf\u00e9.py" in paths
    assert all(path == normalize_attestation_text(path) for path in paths)
    fields = [finding["field"] for finding in attestation["findings"]]
    assert any(field.startswith("caf\u00e9.py:") for field in fields)
    assert not any(
        "\u0301" in json.dumps(finding, ensure_ascii=False) for finding in attestation["findings"]
    )


def test_audited_file_read_failure_is_attestation_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pathlib import Path as PathClass

    root = write_skill(tmp_path, {"helper.py": "x = 1\n"})
    original = PathClass.read_bytes
    manifest_reads = {"count": 0}

    def fake_read_bytes(self: Path) -> bytes:
        if self.name == "manifest.json":
            manifest_reads["count"] += 1
            if manifest_reads["count"] >= 3:
                raise OSError("disk gone")
        return original(self)

    monkeypatch.setattr(PathClass, "read_bytes", fake_read_bytes)
    with pytest.raises(AttestationError, match=r"cannot read audited file manifest\.json"):
        build_supply_attestation(root, issued_at=FIXED_ISSUED_AT)


def test_normalize_attestation_text() -> None:
    assert normalize_attestation_text("cafe\u0301") == "caf\u00e9"
    assert normalize_attestation_text("a\nb\x00c\td") == "a b c d"
    assert normalize_attestation_text("plain") == "plain"
    assert normalize_attestation_text("") == ""


def test_builder_propagates_audit_errors(tmp_path: Path) -> None:
    with pytest.raises(SkillAuditError):
        build_supply_attestation(tmp_path / "missing", issued_at=FIXED_ISSUED_AT)
    root = tmp_path / "broken"
    root.mkdir()
    (root / "manifest.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(PayloadError):
        build_supply_attestation(root, issued_at=FIXED_ISSUED_AT)


def test_tampering_changes_digest() -> None:
    attestation = build_supply_attestation(EXAMPLES / "safe-skill", issued_at=FIXED_ISSUED_AT)
    original = attestation["attestationDigest"]

    def tampered(**changes: Any) -> dict[str, Any]:
        copy = json.loads(json.dumps(attestation))
        copy.update(changes)
        return copy

    assert attestation_digest(tampered(verdict="fail")) != original
    assert attestation_digest(tampered(issuedAt="2026-12-18T00:00:00.000Z")) != original
    changed_skill = json.loads(json.dumps(attestation["skill"]))
    changed_skill["files"][0]["sha256"] = "0" * 64
    assert attestation_digest(tampered(skill=changed_skill)) != original
    changed_findings = json.loads(json.dumps(attestation["findings"]))
    changed_findings[0]["message"] = "tampered"
    assert attestation_digest(tampered(findings=changed_findings)) != original
    changed_summary = dict(attestation["summary"])
    changed_summary["errors"] = 1
    assert attestation_digest(tampered(summary=changed_summary)) != original
    # Sneaking control characters or NFD text back into a stored string is a change.
    sneaky = json.loads(json.dumps(attestation))
    sneaky["findings"][0]["message"] = sneaky["findings"][0]["message"] + "\n"
    assert attestation_digest(sneaky) != original


# ---------------------------------------------------------------------------
# issuedAt normalization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-12-17T00:00:00Z", "2026-12-17T00:00:00.000Z"),
        ("2026-12-17T00:00:00.000Z", "2026-12-17T00:00:00.000Z"),
        ("2026-12-17T00:00:00z", "2026-12-17T00:00:00.000Z"),
        ("2026-12-17T08:00:00+08:00", "2026-12-17T00:00:00.000Z"),
        ("2026-12-16T19:00:00-05:00", "2026-12-17T00:00:00.000Z"),
        ("2026-12-17T00:00:00.123456Z", "2026-12-17T00:00:00.123Z"),
        ("2026-12-17T00:00:00.1Z", "2026-12-17T00:00:00.100Z"),
        ("2026-12-17 00:00:00", "2026-12-17T00:00:00.000Z"),
        ("2026-12-17T00:00:00", "2026-12-17T00:00:00.000Z"),
        ("  2026-12-17T00:00:00Z  ", "2026-12-17T00:00:00.000Z"),
    ],
)
def test_format_issued_at(value: str, expected: str) -> None:
    assert format_issued_at(value) == expected


def test_format_issued_at_datetime_objects() -> None:
    aware = datetime(2026, 12, 17, 8, 0, 0, tzinfo=timezone(timedelta(hours=8)))
    assert format_issued_at(aware) == FIXED_ISSUED_AT
    naive = datetime(2026, 12, 17, 0, 0, 0)
    assert format_issued_at(naive) == FIXED_ISSUED_AT
    with_micros = datetime(2026, 12, 17, 0, 0, 0, 999999, tzinfo=timezone.utc)
    assert format_issued_at(with_micros) == "2026-12-17T00:00:00.999Z"
    assert format_issued_at(None).endswith("Z")


@pytest.mark.parametrize(
    "value",
    ["", "   ", "not-a-timestamp", "2026-13-40T00:00:00Z", "2026-12-17T25:00:00Z"],
)
def test_format_issued_at_rejects_invalid_strings(value: str) -> None:
    with pytest.raises(AttestationError):
        format_issued_at(value)


def test_format_issued_at_rejects_other_types() -> None:
    with pytest.raises(AttestationError, match="ISO 8601 string"):
        format_issued_at(12345)  # type: ignore[arg-type]
    with pytest.raises(AttestationError, match="ISO 8601 string"):
        format_issued_at(["2026-12-17T00:00:00Z"])  # type: ignore[arg-type]


def test_builder_accepts_datetime_issued_at() -> None:
    aware = datetime(2026, 12, 17, 0, 0, 0, tzinfo=timezone.utc)
    attestation = build_supply_attestation(EXAMPLES / "safe-skill", issued_at=aware)
    assert attestation["issuedAt"] == FIXED_ISSUED_AT
    assert attestation == build_supply_attestation(
        EXAMPLES / "safe-skill", issued_at=FIXED_ISSUED_AT
    )
    with pytest.raises(AttestationError):
        build_supply_attestation(EXAMPLES / "safe-skill", issued_at="not-a-date")


# ---------------------------------------------------------------------------
# File output and CLI
# ---------------------------------------------------------------------------


def test_write_attestation_round_trip(tmp_path: Path) -> None:
    attestation = build_supply_attestation(EXAMPLES / "safe-skill", issued_at=FIXED_ISSUED_AT)
    out = tmp_path / "nested" / "attestation.json"
    written = write_attestation(attestation, out)
    assert written == out
    loaded = json.loads(out.read_text(encoding="utf-8"))
    assert loaded == attestation
    assert out.read_text(encoding="utf-8").endswith("\n")


def test_cli_attest(tmp_path: Path, capsys) -> None:
    from agent_supply.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main

    safe = str(EXAMPLES / "safe-skill")
    assert main(["attest", safe, "--issued-at", "2026-12-17T00:00:00Z"]) == EXIT_OK
    text = capsys.readouterr().out
    assert "Verdict: PASS" in text
    assert "Signature: none (unsigned" in text
    assert "config_reader.py" in text
    assert "Digest: " in text

    assert main(["attest", safe, "--issued-at", FIXED_ISSUED_AT, "--json"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["attestationVersion"] == 1
    assert payload["kind"] == "agent-supply.skill-audit"
    assert payload["issuedAt"] == FIXED_ISSUED_AT
    assert payload["verdict"] == "pass"
    assert "attestationDigest" in payload
    assert "command" not in payload
    assert attestation_digest(payload) == payload["attestationDigest"]

    first_out = tmp_path / "first.json"
    second_out = tmp_path / "second.json"
    assert (
        main(["attest", safe, "--issued-at", FIXED_ISSUED_AT, "--out", str(first_out)]) == EXIT_OK
    )
    assert "Written: " in capsys.readouterr().out
    assert (
        main(
            [
                "attest",
                safe,
                "--issued-at",
                FIXED_ISSUED_AT,
                "--out",
                str(second_out),
                "--json",
            ]
        )
        == EXIT_OK
    )
    stdout_payload = json.loads(capsys.readouterr().out)
    first_bytes = first_out.read_bytes()
    assert first_bytes == second_out.read_bytes()
    assert json.loads(first_bytes) == stdout_payload
    # Default issued_at is "now"; only structural checks apply.
    assert main(["attest", safe, "--json"]) == EXIT_OK
    now_payload = json.loads(capsys.readouterr().out)
    assert now_payload["issuedAt"].endswith("Z")

    lying = str(EXAMPLES / "lying-skill")
    assert main(["attest", lying, "--issued-at", FIXED_ISSUED_AT, "--json"]) == EXIT_FINDINGS
    failing = json.loads(capsys.readouterr().out)
    assert failing["verdict"] == "fail"
    assert failing["summary"]["errors"] >= 1

    fail_out = tmp_path / "failing.json"
    assert (
        main(
            [
                "attest",
                lying,
                "--issued-at",
                FIXED_ISSUED_AT,
                "--out",
                str(fail_out),
            ]
        )
        == EXIT_FINDINGS
    )
    assert json.loads(fail_out.read_text(encoding="utf-8"))["verdict"] == "fail"
    assert "Verdict: FAIL" in capsys.readouterr().out

    assert main(["attest", safe, "--issued-at", "nope", "--json"]) == EXIT_ERROR
    error_payload = json.loads(capsys.readouterr().out)
    assert error_payload["error"]["type"] == "AttestationError"
    assert main(["attest", str(tmp_path / "missing"), "--issued-at", FIXED_ISSUED_AT]) == EXIT_ERROR
    assert "not a directory" in capsys.readouterr().err


def test_cli_attest_json_stdout_is_ascii_safe(tmp_path: Path, capsys) -> None:
    from agent_supply.cli import EXIT_OK, main

    root = tmp_path / "技能-é"
    root.mkdir()
    (root / "café.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (root / "manifest.json").write_text(
        json.dumps(manifest_dict(name="unicode-skill")), encoding="utf-8"
    )
    builder = build_supply_attestation(root, issued_at=FIXED_ISSUED_AT)
    assert "café.py" in [entry["path"] for entry in builder["skill"]["files"]]

    assert main(["attest", str(root), "--issued-at", FIXED_ISSUED_AT, "--json"]) == EXIT_OK
    out = capsys.readouterr().out
    assert out.isascii()
    assert "\\u00e9" in out
    payload = json.loads(out)
    assert payload == builder
    assert (
        attestation_digest(payload) == payload["attestationDigest"] == builder["attestationDigest"]
    )

    # The --out file stays UTF-8 (human-readable, same canonical digest).
    out_file = tmp_path / "attestation.json"
    assert (
        main(["attest", str(root), "--issued-at", FIXED_ISSUED_AT, "--out", str(out_file)])
        == EXIT_OK
    )
    capsys.readouterr()
    file_text = out_file.read_text(encoding="utf-8")
    assert "café.py" in file_text
    assert json.loads(file_text) == builder

    # Simulate a Windows console with a legacy code page (cp936/gbk): stdout
    # must stay ASCII so redirection cannot corrupt the JSON or raise
    # UnicodeEncodeError.
    repo_root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root / "src") + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONIOENCODING"] = "gbk"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "agent_supply",
            "attest",
            str(root),
            "--issued-at",
            FIXED_ISSUED_AT,
            "--json",
        ],
        cwd=repo_root,
        env=env,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr.decode("ascii", errors="replace")
    stdout_text = completed.stdout.decode("ascii")
    assert "\\u00e9" in stdout_text
    parsed = json.loads(stdout_text)
    assert parsed == builder
    assert attestation_digest(parsed) == parsed["attestationDigest"]
    assert completed.stderr == b""


def test_cli_attest_out_write_failure(tmp_path: Path, capsys) -> None:
    from agent_supply.cli import EXIT_ERROR, main

    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    out = blocker / "attestation.json"
    assert (
        main(
            [
                "attest",
                str(EXAMPLES / "safe-skill"),
                "--issued-at",
                FIXED_ISSUED_AT,
                "--out",
                str(out),
                "--json",
            ]
        )
        == EXIT_ERROR
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["error"]["type"] == "AttestationError"
    assert "cannot write attestation" in payload["error"]["message"]

from __future__ import annotations

import json
import runpy
import sys
from pathlib import Path

import pytest

from agent_supply.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main


def test_audit_text_success(tmp_path: Path, manifest_writer, manifest_dict, capsys) -> None:
    path = manifest_writer(manifest_dict)
    code = main(["audit", str(path)])
    assert code == EXIT_OK
    output = capsys.readouterr().out
    assert "Audit: safe-config-reader@1.0.0" in output
    assert "Result: PASS" in output
    assert "[INFO] digest-absent" in output


def test_audit_text_error_and_field(tmp_path: Path, manifest_writer, manifest_dict, capsys) -> None:
    manifest_dict["permissions"]["shell_execution"] = True
    path = manifest_writer(manifest_dict)
    assert main(["audit", str(path)]) == EXIT_FINDINGS
    output = capsys.readouterr().out
    assert "Result: FAIL" in output
    assert "[ERROR] shell-execution" in output
    assert "[permissions.shell_execution]" in output


def test_audit_warning_only_exits_zero(tmp_path: Path, manifest_writer, manifest_dict) -> None:
    manifest_dict["permissions"]["network_access"] = True
    path = manifest_writer(manifest_dict)
    assert main(["audit", str(path)]) == EXIT_OK


def test_audit_missing_or_invalid_manifest(tmp_path: Path, capsys) -> None:
    capsys.readouterr()
    assert main(["audit", str(tmp_path / "missing.json")]) == EXIT_ERROR
    assert "ERROR:" in capsys.readouterr().err

    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert main(["audit", str(bad)]) == EXIT_ERROR
    assert "invalid JSON" in capsys.readouterr().err


def test_audit_json_output(tmp_path: Path, manifest_writer, manifest_dict, capsys) -> None:
    manifest_dict["permissions"]["file_write"] = ["/etc/passwd"]
    path = manifest_writer(manifest_dict)
    code = main(["audit", str(path), "--json"])
    assert code == EXIT_FINDINGS
    payload = json.loads(capsys.readouterr().out)
    assert payload["command"] == "audit"
    assert payload["ok"] is False
    assert payload["exit_code"] == 1
    assert payload["summary"]["errors"] >= 1
    assert any(f["code"] == "dangerous-write" for f in payload["findings"])


def test_audit_json_error(tmp_path: Path, capsys) -> None:
    code = main(["audit", str(tmp_path / "missing.json"), "--json"])
    assert code == EXIT_ERROR
    payload = json.loads(capsys.readouterr().out)
    assert payload["command"] == "audit"
    assert payload["ok"] is False
    assert payload["exit_code"] == 2
    assert payload["error"]["type"] == "ManifestError"


def test_sign_text_and_verify_round_trip(
    tmp_path: Path, manifest_writer, manifest_dict, capsys
) -> None:
    path = manifest_writer(manifest_dict)
    assert main(["sign", str(path), "--key", "test-key"]) == EXIT_OK
    output = capsys.readouterr().out
    signature_path = Path(str(path) + ".skill.sig")
    assert signature_path.exists()
    assert "Signed:" in output
    assert str(signature_path) in output

    assert main(["verify", str(path), "--sig", str(signature_path), "--key", "test-key"]) == EXIT_OK
    assert "OK: signature matches" in capsys.readouterr().out


def test_sign_json_and_custom_signature_path(
    tmp_path: Path, manifest_writer, manifest_dict, capsys
) -> None:
    path = manifest_writer(manifest_dict)
    signature_path = tmp_path / "custom.sig"
    code = main(
        [
            "sign",
            str(path),
            "--key",
            "test-key",
            "--sig",
            str(signature_path),
            "--json",
        ]
    )
    assert code == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["command"] == "sign"
    assert payload["ok"] is True
    assert payload["signature_file"] == str(signature_path)
    assert "key" not in json.dumps(payload)
    assert signature_path.exists()


def test_sign_failure_json_does_not_leak_key(
    tmp_path: Path, manifest_writer, manifest_dict, capsys
) -> None:
    path = manifest_writer(manifest_dict)
    secret = "super-secret-value"
    code = main(["sign", str(path), "--key", secret, "--sig", str(tmp_path), "--json"])
    assert code == EXIT_ERROR
    output = capsys.readouterr().out
    payload = json.loads(output)
    assert payload["ok"] is False
    assert secret not in output
    assert payload["error"]["type"] == "SigningError"


def test_sign_empty_key_is_error(tmp_path: Path, manifest_writer, manifest_dict, capsys) -> None:
    path = manifest_writer(manifest_dict)
    assert main(["sign", str(path), "--key", ""]) == EXIT_ERROR
    assert "key must not be empty" in capsys.readouterr().err


def test_sign_bad_manifest_is_error(tmp_path: Path, manifest_dict, manifest_writer) -> None:
    path = manifest_writer(manifest_dict, raw=b"{")
    assert main(["sign", str(path), "--key", "test-key"]) == EXIT_ERROR


def test_verify_wrong_key_is_mismatch(
    tmp_path: Path, manifest_writer, manifest_dict, capsys
) -> None:
    path = manifest_writer(manifest_dict)
    main(["sign", str(path), "--key", "right-key"])
    signature_path = Path(str(path) + ".skill.sig")
    capsys.readouterr()
    assert (
        main(["verify", str(path), "--sig", str(signature_path), "--key", "wrong-key"])
        == EXIT_FINDINGS
    )
    assert "FAILED:" in capsys.readouterr().out


def test_verify_tampered_manifest_is_mismatch(
    tmp_path: Path, manifest_writer, manifest_dict, capsys
) -> None:
    path = manifest_writer(manifest_dict)
    main(["sign", str(path), "--key", "test-key"])
    signature_path = Path(str(path) + ".skill.sig")
    manifest_dict["description"] = "changed"
    manifest_writer(manifest_dict)
    capsys.readouterr()
    assert (
        main(["verify", str(path), "--sig", str(signature_path), "--key", "test-key"])
        == EXIT_FINDINGS
    )
    assert "FAILED:" in capsys.readouterr().out


def test_verify_json_success_and_failure(
    tmp_path: Path, manifest_writer, manifest_dict, capsys
) -> None:
    path = manifest_writer(manifest_dict)
    main(["sign", str(path), "--key", "test-key"])
    signature_path = Path(str(path) + ".skill.sig")
    capsys.readouterr()
    assert (
        main(
            [
                "verify",
                str(path),
                "--sig",
                str(signature_path),
                "--key",
                "test-key",
                "--json",
            ]
        )
        == EXIT_OK
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid"] is True
    assert payload["command"] == "verify"
    assert "key" not in json.dumps(payload)


def test_verify_json_failure(tmp_path: Path, manifest_writer, manifest_dict, capsys) -> None:
    path = manifest_writer(manifest_dict)
    main(["sign", str(path), "--key", "test-key"])
    signature_path = Path(str(path) + ".skill.sig")
    manifest_dict["description"] = "changed after signing"
    manifest_writer(manifest_dict)
    capsys.readouterr()
    code = main(
        [
            "verify",
            str(path),
            "--sig",
            str(signature_path),
            "--key",
            "test-key",
            "--json",
        ]
    )
    assert code == EXIT_FINDINGS
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["valid"] is False
    assert payload["exit_code"] == 1
    assert "key" not in json.dumps(payload)


def test_verify_format_error_json(tmp_path: Path, manifest_writer, manifest_dict, capsys) -> None:
    path = manifest_writer(manifest_dict)
    bad_sig = tmp_path / "bad.sig"
    bad_sig.write_text("not json", encoding="utf-8")
    assert (
        main(
            [
                "verify",
                str(path),
                "--sig",
                str(bad_sig),
                "--key",
                "test-key",
                "--json",
            ]
        )
        == EXIT_ERROR
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["error"]["type"] == "SignatureFormatError"
    assert payload["exit_code"] == 2


def test_verify_missing_signature_is_format_error(
    tmp_path: Path, manifest_writer, manifest_dict, capsys
) -> None:
    path = manifest_writer(manifest_dict)
    assert (
        main(
            [
                "verify",
                str(path),
                "--sig",
                str(tmp_path / "missing.sig"),
                "--key",
                "test-key",
            ]
        )
        == EXIT_ERROR
    )
    assert "ERROR:" in capsys.readouterr().err


def test_argument_parser_behaviour(capsys) -> None:
    assert main([]) == EXIT_ERROR
    assert "usage:" in capsys.readouterr().err

    assert main(["--help"]) == EXIT_OK
    assert "audit" in capsys.readouterr().out

    assert main(["--version"]) == EXIT_OK
    assert "agent-supply" in capsys.readouterr().out

    assert main(["unknown"]) == EXIT_ERROR

    assert main(["audit", "--help"]) == EXIT_OK
    assert "manifest" in capsys.readouterr().out


def test_main_module_entrypoint(monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys, "argv", ["agent-supply", "--version"])
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("agent_supply.__main__", run_name="__main__")
    assert excinfo.value.code == 0
    assert "0.1.0" in capsys.readouterr().out

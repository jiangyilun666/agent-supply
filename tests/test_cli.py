from __future__ import annotations

import json
import runpy
import sys
from pathlib import Path

import pytest

from agent_supply.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main


def sign_cli(
    payload: Path,
    keypair,
    log: Path,
    *,
    sig: Path | None = None,
    force: bool = False,
) -> Path:
    signature = sig or payload.with_name("custom.sig")
    args = [
        "sign",
        str(payload),
        "--private-key",
        str(keypair.private_key_path),
        "--sig",
        str(signature),
        "--log",
        str(log),
    ]
    if force:
        args.append("--force")
    assert main(args) == EXIT_OK
    return signature


def test_keygen_text_and_json(tmp_path: Path, capsys) -> None:
    private = tmp_path / "demo.key"
    assert main(["keygen", "--private-key", str(private)]) == EXIT_OK
    output = capsys.readouterr().out
    assert private.exists()
    assert (tmp_path / "demo.pub").exists()
    assert "Key ID: sha256:" in output

    private2 = tmp_path / "json.key"
    assert (
        main(
            [
                "keygen",
                "--private-key",
                str(private2),
                "--public-key",
                str(tmp_path / "json.pub"),
                "--json",
            ]
        )
        == EXIT_OK
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["algorithm"] == "ed25519"
    assert payload["ok"] is True
    assert "private_key" in payload
    assert "seed" not in json.dumps(payload)


def test_keygen_refuses_overwrite_and_force(tmp_path: Path, capsys) -> None:
    private = tmp_path / "demo.key"
    assert main(["keygen", "--private-key", str(private)]) == EXIT_OK
    capsys.readouterr()
    assert main(["keygen", "--private-key", str(private)]) == EXIT_ERROR
    assert "overwrite" in capsys.readouterr().err
    assert main(["keygen", "--private-key", str(private), "--force"]) == EXIT_OK


def test_audit_manifest_text_and_json(
    tmp_path: Path, payload_writer, manifest_dict, capsys
) -> None:
    path = payload_writer(manifest_dict)
    assert main(["audit", str(path)]) == EXIT_OK
    output = capsys.readouterr().out
    assert "Audit: safe-config-reader@1.0.0" in output
    assert "Result: PASS" in output
    assert "[manifest]" in output

    manifest_dict["permissions"]["shell_execution"] = True
    path = payload_writer(manifest_dict)
    assert main(["audit", str(path), "--json"]) == EXIT_FINDINGS
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["exit_code"] == 1
    assert any(item["code"] == "shell-execution" for item in payload["findings"])


def test_audit_mcp_and_explicit_type(
    tmp_path: Path, payload_writer, mcp_server_dict, manifest_dict, capsys
) -> None:
    path = payload_writer(mcp_server_dict, "server.json")
    assert main(["audit", str(path)]) == EXIT_OK
    assert "[mcp]" in capsys.readouterr().out

    data = dict(mcp_server_dict)
    data["tools"] = [
        {
            "name": "run",
            "description": "run",
            "inputSchema": {"type": "object", "properties": {}},
            "permissions": {"shell_execution": True},
        }
    ]
    path = payload_writer(data, "bad-server.json")
    assert main(["audit", str(path), "--json"]) == EXIT_FINDINGS
    payload = json.loads(capsys.readouterr().out)
    assert any(item["code"] == "mcp-shell-without-filter" for item in payload["findings"])

    manifest_path = payload_writer(manifest_dict, "manifest.json")
    assert main(["audit", str(manifest_path), "--type", "mcp"]) == EXIT_ERROR


def test_audit_invalid_payload_json(tmp_path: Path, capsys) -> None:
    assert main(["audit", str(tmp_path / "missing.json"), "--json"]) == EXIT_ERROR
    payload = json.loads(capsys.readouterr().out)
    assert payload["command"] == "audit"
    assert payload["error"]["type"] == "PayloadError"
    assert payload["exit_code"] == 2


def test_sign_verify_and_verify_log(
    tmp_path: Path, payload_writer, manifest_dict, keypair, capsys
) -> None:
    path = payload_writer(manifest_dict)
    log = tmp_path / "log.jsonl"
    signature = sign_cli(path, keypair, log)
    assert "Signature:" in capsys.readouterr().out
    assert signature.exists()

    assert (
        main(
            [
                "verify",
                str(path),
                "--sig",
                str(signature),
                "--public-key",
                str(keypair.public_key_path),
            ]
        )
        == EXIT_OK
    )
    assert "OK: signature matches" in capsys.readouterr().out

    assert (
        main(
            [
                "verify-log",
                "--log",
                str(log),
                "--manifest",
                str(path),
                "--sig",
                str(signature),
                "--public-key",
                str(keypair.public_key_path),
            ]
        )
        == EXIT_OK
    )
    output = capsys.readouterr().out
    assert "Inclusion: VALID" in output
    assert "Signature: VERIFIED" in output


def test_sign_existing_and_json(
    tmp_path: Path, payload_writer, manifest_dict, keypair, capsys
) -> None:
    path = payload_writer(manifest_dict)
    signature = sign_cli(path, keypair, tmp_path / "log.jsonl")
    capsys.readouterr()
    assert (
        main(
            [
                "sign",
                str(path),
                "--private-key",
                str(keypair.private_key_path),
                "--sig",
                str(signature),
                "--log",
                str(tmp_path / "log.jsonl"),
            ]
        )
        == EXIT_ERROR
    )
    assert "overwrite" in capsys.readouterr().err

    assert (
        main(
            [
                "sign",
                str(path),
                "--private-key",
                str(keypair.private_key_path),
                "--sig",
                str(signature),
                "--log",
                str(tmp_path / "log.jsonl"),
                "--force",
                "--json",
            ]
        )
        == EXIT_OK
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["signature"]["payload_type"] == "manifest"
    assert "private_key" not in json.dumps(payload)


def test_sign_error_json_does_not_leak_key_material(
    tmp_path: Path, payload_writer, manifest_dict, keypair, capsys
) -> None:
    path = payload_writer(manifest_dict)
    log = tmp_path / "log.jsonl"
    log.write_text("bad", encoding="utf-8")
    assert (
        main(
            [
                "sign",
                str(path),
                "--private-key",
                str(keypair.private_key_path),
                "--sig",
                str(tmp_path / "sig"),
                "--log",
                str(log),
                "--json",
            ]
        )
        == EXIT_ERROR
    )
    output = capsys.readouterr().out
    payload = json.loads(output)
    assert payload["ok"] is False
    assert keypair.private_key.seed.hex() not in output


def test_verify_tampered_wrong_key_and_bad_format(
    tmp_path: Path, payload_writer, manifest_dict, keypair, capsys
) -> None:
    from agent_supply.keys import write_keypair

    other = write_keypair(tmp_path / "other.key")
    path = payload_writer(manifest_dict)
    signature = sign_cli(path, keypair, tmp_path / "log.jsonl")
    capsys.readouterr()

    data = json.loads(path.read_text(encoding="utf-8"))
    data["description"] = "changed"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert (
        main(
            [
                "verify",
                str(path),
                "--sig",
                str(signature),
                "--public-key",
                str(keypair.public_key_path),
            ]
        )
        == EXIT_FINDINGS
    )
    assert "FAILED:" in capsys.readouterr().out

    assert (
        main(
            [
                "verify",
                str(path),
                "--sig",
                str(signature),
                "--public-key",
                str(other.public_key_path),
                "--json",
            ]
        )
        == EXIT_FINDINGS
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid"] is False

    bad_sig = tmp_path / "bad.sig"
    bad_sig.write_text("not json", encoding="utf-8")
    assert (
        main(
            [
                "verify",
                str(path),
                "--sig",
                str(bad_sig),
                "--public-key",
                str(keypair.public_key_path),
            ]
        )
        == EXIT_ERROR
    )


def test_verify_log_anchors_and_failures(
    tmp_path: Path, payload_writer, manifest_dict, keypair, capsys
) -> None:
    path = payload_writer(manifest_dict)
    log = tmp_path / "log.jsonl"
    signature = sign_cli(path, keypair, log)
    capsys.readouterr()
    checkpoint = json.loads(Path(str(log) + ".head.json").read_text(encoding="utf-8"))
    root = checkpoint["root_hash"]

    assert (
        main(
            [
                "verify-log",
                "--log",
                str(log),
                "--manifest",
                str(path),
                "--sig",
                str(signature),
                "--root",
                root,
            ]
        )
        == EXIT_OK
    )
    assert "Signature: NOT CHECKED" in capsys.readouterr().out

    assert (
        main(
            [
                "verify-log",
                "--log",
                str(log),
                "--manifest",
                str(path),
                "--sig",
                str(signature),
                "--root",
                "0" * 64,
            ]
        )
        == EXIT_FINDINGS
    )
    assert "Inclusion: INVALID" in capsys.readouterr().out

    original = path.read_bytes()
    data = json.loads(path.read_text(encoding="utf-8"))
    data["description"] = "changed after signing"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert (
        main(
            [
                "verify-log",
                "--log",
                str(log),
                "--manifest",
                str(path),
                "--sig",
                str(signature),
            ]
        )
        == EXIT_FINDINGS
    )
    assert "envelope digest" in capsys.readouterr().err

    path.write_bytes(original)
    assert (
        main(
            [
                "verify-log",
                "--log",
                str(tmp_path / "empty.log"),
                "--manifest",
                str(path),
                "--sig",
                str(signature),
            ]
        )
        == EXIT_FINDINGS
    )
    assert "not present" in capsys.readouterr().err


def test_verify_log_tampered_and_json_success(
    tmp_path: Path, payload_writer, manifest_dict, keypair, capsys
) -> None:
    path = payload_writer(manifest_dict)
    log = tmp_path / "log.jsonl"
    signature = sign_cli(path, keypair, log)
    capsys.readouterr()
    assert (
        main(
            [
                "verify-log",
                "--log",
                str(log),
                "--manifest",
                str(path),
                "--sig",
                str(signature),
                "--json",
            ]
        )
        == EXIT_OK
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["inclusion"]["valid"] is True
    assert "private_key" not in json.dumps(payload)

    lines = log.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[0])
    entry["timestamp"] = "2030-01-01T00:00:00Z"
    lines[0] = json.dumps(entry)
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert (
        main(
            [
                "verify-log",
                "--log",
                str(log),
                "--manifest",
                str(path),
                "--sig",
                str(signature),
            ]
        )
        == EXIT_FINDINGS
    )
    assert "TAMPERED:" in capsys.readouterr().err


def test_verify_log_index_and_format_error(
    tmp_path: Path, payload_writer, manifest_dict, keypair, capsys
) -> None:
    path = payload_writer(manifest_dict)
    log = tmp_path / "log.jsonl"
    signature = sign_cli(path, keypair, log)
    sign_cli(path, keypair, log, sig=signature, force=True)
    capsys.readouterr()
    assert (
        main(
            [
                "verify-log",
                "--log",
                str(log),
                "--manifest",
                str(path),
                "--sig",
                str(signature),
                "--index",
                "1",
            ]
        )
        == EXIT_OK
    )
    capsys.readouterr()
    assert (
        main(
            [
                "verify-log",
                "--log",
                str(log),
                "--manifest",
                str(path),
                "--sig",
                str(signature),
                "--index",
                "9",
            ]
        )
        == EXIT_FINDINGS
    )

    bad_log = tmp_path / "bad.log"
    bad_log.write_text("not a log", encoding="utf-8")
    assert (
        main(
            [
                "verify-log",
                "--log",
                str(bad_log),
                "--manifest",
                str(path),
                "--sig",
                str(signature),
            ]
        )
        == EXIT_ERROR
    )


def test_sbom_and_audit_deps(tmp_path: Path, requirements_text: str, capsys) -> None:
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(requirements_text, encoding="utf-8")
    assert main(["sbom", str(requirements)]) == EXIT_OK
    sbom = json.loads(capsys.readouterr().out)
    assert sbom["bomFormat"] == "CycloneDX"
    output = tmp_path / "sbom.json"
    assert main(["sbom", str(requirements), "--output", str(output)]) == EXIT_OK
    assert output.exists()
    assert "SBOM:" in capsys.readouterr().out
    assert main(["sbom", str(requirements), "--output", str(output), "--json"]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["bomFormat"] == "CycloneDX"

    assert main(["audit-deps", str(requirements)]) == EXIT_FINDINGS
    assert "dependency-confusion" in capsys.readouterr().out
    assert main(["audit-deps", str(requirements), "--json"]) == EXIT_FINDINGS
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["errors"] >= 1


def test_audit_deps_clean(tmp_path: Path, capsys) -> None:
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(
        "--index-url https://internal.example/simple\nrequests==2.32.3\n",
        encoding="utf-8",
    )
    assert main(["audit-deps", str(requirements)]) == EXIT_OK
    assert "Result: PASS" in capsys.readouterr().out


def test_sbom_parse_error(tmp_path: Path) -> None:
    assert main(["sbom", str(tmp_path / "missing.txt")]) == EXIT_ERROR


def test_verify_log_read_errors_and_invalid_signature(
    tmp_path: Path, payload_writer, manifest_dict, keypair, capsys
) -> None:
    from agent_supply.keys import write_keypair

    other = write_keypair(tmp_path / "other.key")
    path = payload_writer(manifest_dict)
    log = tmp_path / "log.jsonl"
    signature = sign_cli(path, keypair, log)
    capsys.readouterr()
    assert (
        main(
            [
                "verify-log",
                "--log",
                str(log),
                "--manifest",
                str(tmp_path / "missing.json"),
                "--sig",
                str(signature),
            ]
        )
        == EXIT_ERROR
    )
    assert (
        main(
            [
                "verify-log",
                "--log",
                str(log),
                "--manifest",
                str(path),
                "--sig",
                str(tmp_path / "missing.sig"),
            ]
        )
        == EXIT_ERROR
    )
    assert (
        main(
            [
                "verify-log",
                "--log",
                str(log),
                "--manifest",
                str(path),
                "--sig",
                str(signature),
                "--public-key",
                str(other.public_key_path),
            ]
        )
        == EXIT_FINDINGS
    )
    assert "Signature: INVALID" in capsys.readouterr().out


def test_argparse_help_version_and_errors(capsys) -> None:
    assert main([]) == EXIT_ERROR
    assert "usage:" in capsys.readouterr().err
    assert main(["--help"]) == EXIT_OK
    assert "keygen" in capsys.readouterr().out
    assert main(["--version"]) == EXIT_OK
    assert "3.0.0" in capsys.readouterr().out
    assert main(["unknown"]) == EXIT_ERROR
    assert main(["audit", "--help"]) == EXIT_OK


def test_sbom_output_write_error(tmp_path: Path, monkeypatch) -> None:
    import agent_supply.cli as cli_module

    def fail(*args, **kwargs):
        raise OSError("write failed")

    path = tmp_path / "requirements.txt"
    path.write_text("requests==2.32.3\n", encoding="utf-8")
    monkeypatch.setattr(cli_module, "atomic_write_text", fail)
    assert main(["sbom", str(path), "--output", str(tmp_path / "sbom.json")]) == EXIT_ERROR


def test_main_module_entrypoint(monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys, "argv", ["agent-supply", "--version"])
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("agent_supply.__main__", run_name="__main__")
    assert excinfo.value.code == 0
    assert "3.0.0" in capsys.readouterr().out

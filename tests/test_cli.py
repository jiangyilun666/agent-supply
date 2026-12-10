from __future__ import annotations

import json
import runpy
import sys
from pathlib import Path

import pytest

from agent_supply.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def sign_cli(
    payload: Path, keypair, *, sig: Path | None = None, receipt: Path | None = None
) -> tuple[Path, Path]:
    signature = sig or payload.with_name("custom.sig")
    receipt_path = receipt or payload.with_name("custom.receipt.json")
    assert (
        main(
            [
                "sign",
                str(payload),
                "--private-key",
                str(keypair.private_key_path),
                "--sig",
                str(signature),
                "--receipt",
                str(receipt_path),
            ]
        )
        == EXIT_OK
    )
    return signature, receipt_path


def test_keygen_text_and_json(tmp_path: Path, capsys) -> None:
    private = tmp_path / "demo.key"
    assert main(["keygen", "--private-key", str(private)]) == EXIT_OK
    output = capsys.readouterr().out
    assert "Key ID: sha256:" in output
    assert private.exists() and (tmp_path / "demo.pub").exists()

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
    assert payload["algorithm"] == "ed25519-reference"
    assert "seed" not in json.dumps(payload)


def test_keygen_overwrite_and_force(tmp_path: Path, capsys) -> None:
    private = tmp_path / "demo.key"
    assert main(["keygen", "--private-key", str(private)]) == EXIT_OK
    capsys.readouterr()
    assert main(["keygen", "--private-key", str(private)]) == EXIT_ERROR
    assert "overwrite" in capsys.readouterr().err
    assert main(["keygen", "--private-key", str(private), "--force"]) == EXIT_OK


def test_sign_verify_and_receipt(
    tmp_path: Path, payload_writer, manifest_dict, keypair, trust_policy_path, capsys
) -> None:
    path = payload_writer(manifest_dict)
    signature, receipt = sign_cli(path, keypair)
    output = capsys.readouterr().out
    assert "Receipt:" in output
    assert signature.exists() and receipt.exists()

    assert (
        main(
            [
                "verify",
                str(path),
                "--sig",
                str(signature),
                "--public-key",
                str(keypair.public_key_path),
                "--trust-policy",
                str(trust_policy_path),
            ]
        )
        == EXIT_OK
    )
    assert "publisher DID verified" in capsys.readouterr().out

    assert (
        main(
            [
                "verify-receipt",
                "--receipt",
                str(receipt),
                "--payload",
                str(path),
                "--public-key",
                str(keypair.public_key_path),
                "--trust-policy",
                str(trust_policy_path),
            ]
        )
        == EXIT_OK
    )
    assert "receipt verified" in capsys.readouterr().out


def test_sign_json_and_existing(
    tmp_path: Path, payload_writer, manifest_dict, keypair, capsys
) -> None:
    path = payload_writer(manifest_dict)
    signature = path.with_name("s.sig")
    receipt = path.with_name("s.receipt.json")
    base = [
        "sign",
        str(path),
        "--private-key",
        str(keypair.private_key_path),
        "--sig",
        str(signature),
        "--receipt",
        str(receipt),
    ]
    assert main([*base, "--json"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["signature"]["publisher_did"] == manifest_dict["publisher_did"]
    assert "private_key" not in json.dumps(payload)
    assert main(base) == EXIT_ERROR
    assert "overwrite" in capsys.readouterr().err
    assert main([*base, "--force", "--json"]) == EXIT_OK


def test_verify_tampered_wrong_key_and_trust_denied(
    tmp_path: Path, payload_writer, manifest_dict, keypair, trust_policy_path, capsys
) -> None:
    path = payload_writer(manifest_dict)
    signature, _ = sign_cli(path, keypair)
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
                "--trust-policy",
                str(trust_policy_path),
            ]
        )
        == EXIT_FINDINGS
    )
    assert "FAILED:" in capsys.readouterr().out

    deny = tmp_path / "deny.json"
    deny.write_text(
        json.dumps({"version": 1, "allowed_dids": ["did:web:other.example"]}),
        encoding="utf-8",
    )
    path.write_text(json.dumps(manifest_dict), encoding="utf-8")
    assert (
        main(
            [
                "verify",
                str(path),
                "--sig",
                str(signature),
                "--public-key",
                str(keypair.public_key_path),
                "--trust-policy",
                str(deny),
                "--json",
            ]
        )
        == EXIT_FINDINGS
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid"] is False
    assert "trust policy" in payload["reason"]


def test_verify_receipt_tampered_and_malformed(
    tmp_path: Path, payload_writer, manifest_dict, keypair, trust_policy_path, capsys
) -> None:
    path = payload_writer(manifest_dict)
    _, receipt = sign_cli(path, keypair)
    capsys.readouterr()
    path.write_bytes(path.read_bytes() + b"\n")
    assert (
        main(
            [
                "verify-receipt",
                "--receipt",
                str(receipt),
                "--payload",
                str(path),
                "--public-key",
                str(keypair.public_key_path),
                "--trust-policy",
                str(trust_policy_path),
            ]
        )
        == EXIT_FINDINGS
    )
    bad = tmp_path / "bad.receipt.json"
    bad.write_text("not json", encoding="utf-8")
    assert (
        main(
            [
                "verify-receipt",
                "--receipt",
                str(bad),
                "--payload",
                str(path),
                "--public-key",
                str(keypair.public_key_path),
                "--trust-policy",
                str(trust_policy_path),
            ]
        )
        == EXIT_ERROR
    )


def test_audit_directories_and_files(capsys) -> None:
    assert main(["audit", str(EXAMPLES / "safe-skill")]) == EXIT_OK
    assert "ast-audit-clean" in capsys.readouterr().out
    assert main(["audit", str(EXAMPLES / "lying-skill")]) == EXIT_FINDINGS
    output = capsys.readouterr().out
    assert "ast-shell-execution" in output
    assert "ast-network-access" in output

    assert main(["audit", str(EXAMPLES / "lying-skill"), "--json"]) == EXIT_FINDINGS
    payload = json.loads(capsys.readouterr().out)
    assert payload["exit_code"] == 1
    assert payload["mismatches"]
    assert payload["sandbox_policy_hint"]["network"]["enabled"] is False
    assert payload["sandbox_policy_hint"]["denied_capabilities"]

    assert main(["audit", str(EXAMPLES / "dangerous-skill")]) == EXIT_FINDINGS
    assert main(["audit", str(EXAMPLES / "safe-mcp" / "server.json")]) == EXIT_OK
    assert main(["audit", str(EXAMPLES / "dangerous-mcp" / "server.json")]) == EXIT_FINDINGS


def test_audit_errors(tmp_path: Path, manifest_dict, capsys) -> None:
    yaml = tmp_path / "manifest.yaml"
    yaml.write_text("{}", encoding="utf-8")
    assert main(["audit", str(yaml)]) == EXIT_ERROR
    assert "YAML" in capsys.readouterr().err
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(json.dumps(manifest_dict), encoding="utf-8")
    assert main(["audit", str(manifest_file)]) == EXIT_ERROR
    assert "declaration-only" in capsys.readouterr().err
    assert main(["audit", str(tmp_path / "missing.json"), "--json"]) == EXIT_ERROR
    payload = json.loads(capsys.readouterr().out)
    assert payload["error"]["type"] == "PayloadError"


def test_audit_deps_and_sbom(tmp_path: Path, requirements_text: str, capsys) -> None:
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(requirements_text, encoding="utf-8")
    assert main(["audit-deps", str(requirements)]) == EXIT_FINDINGS
    assert "typosquatting" in capsys.readouterr().out
    assert main(["audit-deps", str(requirements), "--json"]) == EXIT_FINDINGS
    payload = json.loads(capsys.readouterr().out)
    assert any(item["code"] == "typosquatting" for item in payload["findings"])

    clean = tmp_path / "clean.txt"
    clean.write_text(
        "--index-url https://internal.example/simple\nrequests==2.32.3\n",
        encoding="utf-8",
    )
    assert main(["audit-deps", str(clean)]) == EXIT_OK
    capsys.readouterr()

    unknown = tmp_path / "unknown.txt"
    unknown.write_text("totally-unrelated-package-name==1.0\n", encoding="utf-8")
    assert main(["audit-deps", str(unknown)]) == EXIT_OK
    assert "unknown-package-baseline" in capsys.readouterr().out
    assert main(["audit-deps", str(unknown), "--ignore-unknown"]) == EXIT_OK
    assert "unknown-package-baseline" not in capsys.readouterr().out
    assert main(["audit-deps", str(unknown), "--fail-on-unknown"]) == EXIT_FINDINGS
    assert "unknown-package-baseline" in capsys.readouterr().out

    assert main(["sbom", str(requirements)]) == EXIT_OK
    sbom = json.loads(capsys.readouterr().out)
    assert sbom["bomFormat"] == "CycloneDX"
    output = tmp_path / "sbom.json"
    assert main(["sbom", str(requirements), "--output", str(output)]) == EXIT_OK
    assert output.exists()


def test_cli_error_paths(
    tmp_path: Path, payload_writer, manifest_dict, keypair, trust_policy_path, capsys
) -> None:
    path = payload_writer(manifest_dict)
    signature, receipt = sign_cli(path, keypair)
    capsys.readouterr()
    assert (
        main(
            [
                "verify",
                str(path),
                "--sig",
                str(tmp_path / "missing.sig"),
                "--public-key",
                str(keypair.public_key_path),
                "--trust-policy",
                str(trust_policy_path),
            ]
        )
        == EXIT_ERROR
    )
    bad_policy = tmp_path / "bad-policy.json"
    bad_policy.write_text("not json", encoding="utf-8")
    assert (
        main(
            [
                "verify",
                str(path),
                "--sig",
                str(signature),
                "--public-key",
                str(keypair.public_key_path),
                "--trust-policy",
                str(bad_policy),
            ]
        )
        == EXIT_ERROR
    )
    assert main(["sbom", str(tmp_path / "missing.txt")]) == EXIT_ERROR
    assert (
        main(
            [
                "verify-receipt",
                "--receipt",
                str(receipt),
                "--payload",
                str(tmp_path / "missing.json"),
                "--public-key",
                str(keypair.public_key_path),
                "--trust-policy",
                str(trust_policy_path),
            ]
        )
        == EXIT_ERROR
    )


def test_expired_trust_policy_rejects(
    tmp_path: Path, payload_writer, manifest_dict, keypair, capsys
) -> None:
    path = payload_writer(manifest_dict)
    signature, receipt = sign_cli(path, keypair)
    expired = tmp_path / "expired-policy.json"
    expired.write_text(
        json.dumps(
            {
                "version": 1,
                "allowed_dids": [manifest_dict["publisher_did"]],
                "expires_at": "2020-01-01T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    capsys.readouterr()
    assert (
        main(
            [
                "verify",
                str(path),
                "--sig",
                str(signature),
                "--public-key",
                str(keypair.public_key_path),
                "--trust-policy",
                str(expired),
                "--json",
            ]
        )
        == EXIT_FINDINGS
    )
    payload = json.loads(capsys.readouterr().out)
    assert "expired" in payload["reason"]
    assert (
        main(
            [
                "verify-receipt",
                "--receipt",
                str(receipt),
                "--payload",
                str(path),
                "--public-key",
                str(keypair.public_key_path),
                "--trust-policy",
                str(expired),
            ]
        )
        == EXIT_FINDINGS
    )
    assert "expired" in capsys.readouterr().out


def test_argparse_help_and_main_module(monkeypatch, capsys) -> None:
    assert main([]) == EXIT_ERROR
    assert "usage:" in capsys.readouterr().err
    assert main(["--help"]) == EXIT_OK
    assert "audit" in capsys.readouterr().out
    assert main(["--version"]) == EXIT_OK
    assert "4.2.0" in capsys.readouterr().out
    assert main(["unknown"]) == EXIT_ERROR

    monkeypatch.setattr(sys, "argv", ["agent-supply", "--version"])
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("agent_supply.__main__", run_name="__main__")
    assert excinfo.value.code == 0

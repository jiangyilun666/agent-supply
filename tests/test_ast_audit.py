from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from agent_supply.ast_audit import (
    PermissionMismatchError,
    SkillAuditError,
    audit_skill_dir,
)
from agent_supply.models import compute_manifest_digest
from agent_supply.parse import parse_manifest


def build_skill(
    tmp_path: Path,
    manifest_dict: dict,
    files: dict[str, str] | None = None,
    *,
    name: str = "skill",
    digest: bool = True,
) -> Path:
    root = tmp_path / name
    root.mkdir()
    data = copy.deepcopy(manifest_dict)
    data["publisher_did"] = "did:web:example.com:test-skill"
    data["digest"] = None
    if digest:
        data["digest"] = compute_manifest_digest(parse_manifest(data))
    (root / "manifest.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    for relative, source in (files or {}).items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    return root


def build_manifest(
    manifest_dict: dict,
    *,
    file_read: list[str] | None = None,
    file_write: list[str] | None = None,
    network_access: bool = False,
    shell_execution: bool = False,
    env_read: bool = False,
) -> dict:
    data = copy.deepcopy(manifest_dict)
    data["permissions"] = {
        "file_read": [] if file_read is None else file_read,
        "file_write": [] if file_write is None else file_write,
        "network_access": network_access,
        "shell_execution": shell_execution,
        "env_read": env_read,
    }
    data["dependencies"] = []
    return data


def test_safe_ast_audit(tmp_path: Path, manifest_dict) -> None:
    root = build_skill(
        tmp_path,
        build_manifest(manifest_dict, file_read=["config/*.json"]),
        {
            "config_reader.py": (
                "import json\n"
                "from pathlib import Path\n"
                "def load(path):\n"
                "    return json.loads(Path(path).read_text())\n"
            )
        },
    )
    report = audit_skill_dir(root)
    assert report.ok
    assert report.findings[0].code == "ast-audit-clean"
    hint = report.sandbox_policy_hint
    assert hint is not None
    assert hint.read_only_paths == ("config/*.json",)
    assert hint.write_paths == ()
    assert hint.network_enabled is False
    assert hint.shell_enabled is False
    assert hint.denied_capabilities == ()
    assert report.to_dict()["sandbox_policy_hint"]["filesystem"]["read_only"] == ["config/*.json"]


def test_shell_import_mismatch(tmp_path: Path, manifest_dict) -> None:
    root = build_skill(
        tmp_path,
        build_manifest(manifest_dict),
        {"tool.py": "import subprocess\nsubprocess.run(['echo', 'x'])\n"},
    )
    with pytest.raises(PermissionMismatchError) as excinfo:
        audit_skill_dir(root)
    codes = {finding.code for finding in excinfo.value.mismatches}
    assert "ast-shell-execution" in codes
    assert excinfo.value.report.exit_code == 1
    assert excinfo.value.source_files == ("tool.py",)
    hint = excinfo.value.report.sandbox_policy_hint
    assert hint is not None
    assert hint.network_enabled is False
    assert hint.shell_enabled is False
    assert "shell" in hint.denied_capabilities


def test_network_import_mismatch(tmp_path: Path, manifest_dict) -> None:
    root = build_skill(
        tmp_path,
        build_manifest(manifest_dict),
        {"tool.py": "import urllib.request\n"},
    )
    with pytest.raises(PermissionMismatchError) as excinfo:
        audit_skill_dir(root)
    assert any(f.code == "ast-network-access" for f in excinfo.value.mismatches)


def test_file_write_mismatch(tmp_path: Path, manifest_dict) -> None:
    root = build_skill(
        tmp_path,
        build_manifest(manifest_dict),
        {"tool.py": "from pathlib import Path\nPath('out').write_text('x')\n"},
    )
    with pytest.raises(PermissionMismatchError) as excinfo:
        audit_skill_dir(root)
    assert any(f.code == "ast-file-write" for f in excinfo.value.mismatches)


def test_file_read_mismatch(tmp_path: Path, manifest_dict) -> None:
    root = build_skill(
        tmp_path,
        build_manifest(manifest_dict),
        {"tool.py": "open('secret', 'r').read()\n"},
    )
    with pytest.raises(PermissionMismatchError) as excinfo:
        audit_skill_dir(root)
    assert any(f.code == "ast-file-read" for f in excinfo.value.mismatches)


def test_aliases_and_calls_are_detected(tmp_path: Path, manifest_dict) -> None:
    sources = {
        "shell.py": (
            "import subprocess as sp\nsp.run(['x'])\n"
            "from os import system\nsystem('x')\n"
            "import os\nos.popen('x')\n"
            "eval('1+1')\n"
        ),
        "network.py": "from urllib import request\nrequest.urlopen('https://x')\n",
    }
    root = build_skill(tmp_path, build_manifest(manifest_dict), sources)
    with pytest.raises(PermissionMismatchError) as excinfo:
        audit_skill_dir(root)
    codes = {finding.code for finding in excinfo.value.mismatches}
    assert "ast-shell-execution" in codes
    assert "ast-network-access" in codes


def test_path_open_write_and_dynamic_mode(tmp_path: Path, manifest_dict) -> None:
    sources = {
        "tool.py": (
            "from pathlib import Path\n"
            "Path('out').open('w').write('x')\n"
            "def f(mode):\n"
            "    return open('x', mode)\n"
        )
    }
    root = build_skill(tmp_path, build_manifest(manifest_dict), sources)
    with pytest.raises(PermissionMismatchError) as excinfo:
        audit_skill_dir(root)
    codes = {finding.code for finding in excinfo.value.mismatches}
    assert "ast-file-write" in codes
    assert "ast-file-read" in codes


def test_declared_shell_still_fails_dangerous_permission(tmp_path: Path, manifest_dict) -> None:
    root = build_skill(
        tmp_path,
        build_manifest(manifest_dict, shell_execution=True),
        {"tool.py": "import subprocess\nsubprocess.run(['x'])\n"},
    )
    report = audit_skill_dir(root)
    assert report.exit_code == 1
    assert any(f.code == "shell-execution" for f in report.findings)
    assert not any(f.code.startswith("ast-") for f in report.findings)


def test_empty_skill_directory_is_clean(tmp_path: Path, manifest_dict) -> None:
    root = build_skill(tmp_path, build_manifest(manifest_dict), {})
    report = audit_skill_dir(root)
    assert report.ok
    assert "ast-audit-clean" in {finding.code for finding in report.findings}


def test_skip_virtualenv_sources(tmp_path: Path, manifest_dict) -> None:
    root = build_skill(
        tmp_path,
        build_manifest(manifest_dict),
        {".venv/lib/tool.py": "import subprocess\n"},
    )
    report = audit_skill_dir(root)
    assert report.ok


def test_build_manifest_digest_absent_allows_info(tmp_path: Path, manifest_dict) -> None:
    root = build_skill(tmp_path, build_manifest(manifest_dict), digest=False)
    report = audit_skill_dir(root)
    assert "digest-absent" in {finding.code for finding in report.findings}


def test_skill_directory_errors(tmp_path: Path, manifest_dict) -> None:
    with pytest.raises(SkillAuditError, match="not a directory"):
        audit_skill_dir(tmp_path / "missing")
    root = tmp_path / "no-manifest"
    root.mkdir()
    with pytest.raises(SkillAuditError, match=r"manifest\.json"):
        audit_skill_dir(root)


def test_syntax_error_and_invalid_utf8(tmp_path: Path, manifest_dict) -> None:
    root = build_skill(tmp_path, build_manifest(manifest_dict), {"bad.py": "def broken(:\n"})
    with pytest.raises(SkillAuditError, match="cannot parse"):
        audit_skill_dir(root)
    root2 = build_skill(
        tmp_path, build_manifest(manifest_dict), {"bad.py": "pass\n"}, name="skill2"
    )
    (root2 / "bad.py").write_bytes(b"\xff")
    with pytest.raises(SkillAuditError, match="not valid UTF-8"):
        audit_skill_dir(root2)


def test_shutil_and_os_operations(tmp_path: Path, manifest_dict) -> None:
    source = (
        "import shutil, os, tempfile\n"
        "shutil.copy('a', 'b')\n"
        "os.remove('a')\n"
        "os.mkdir('d')\n"
        "tempfile.mkstemp()\n"
    )
    root = build_skill(tmp_path, build_manifest(manifest_dict), {"tool.py": source})
    with pytest.raises(PermissionMismatchError) as excinfo:
        audit_skill_dir(root)
    codes = {finding.code for finding in excinfo.value.mismatches}
    assert "ast-file-read" in codes
    assert "ast-file-write" in codes


def test_env_read_undeclared_is_rejected(tmp_path: Path, manifest_dict: dict) -> None:
    """v1.0.1: os.environ/os.getenv without env_read=true is an AST mismatch (the old env-read gap)."""
    root = build_skill(
        tmp_path,
        build_manifest(manifest_dict),
        {
            "handler.py": "import os\n\ndef run():\n    return os.environ.get('SECRET_TOKEN', '')\n",
        },
    )
    with pytest.raises(PermissionMismatchError) as excinfo:
        audit_skill_dir(root)
    assert any(f.code == "ast-env-read" for f in excinfo.value.mismatches)


def test_env_read_declared_allows_access(tmp_path: Path, manifest_dict: dict) -> None:
    root = build_skill(
        tmp_path,
        build_manifest(manifest_dict, env_read=True),
        {
            "handler.py": "import os\n\ndef run():\n    return os.getenv('SECRET_TOKEN', '')\n",
        },
    )
    report = audit_skill_dir(root)
    assert report.ok
    assert report.findings[0].code == "ast-audit-clean"
    assert report.sandbox_policy_hint is not None

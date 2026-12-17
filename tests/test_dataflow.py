from __future__ import annotations

import json
from pathlib import Path

import pytest

import agent_supply.dataflow as dataflow
from agent_supply.ast_audit import PermissionMismatchError, audit_skill_dir
from agent_supply.dataflow import (
    CallGraph,
    DataflowError,
    DataflowResult,
    analyze_dataflow,
    build_call_graph,
)
from agent_supply.models import AuditFinding
from agent_supply.parse import parse_manifest

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def write_skill(tmp_path: Path, files: dict[str, str], name: str = "skill") -> Path:
    root = tmp_path / name
    root.mkdir(parents=True)
    for relative, source in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    return root


def analyze(tmp_path: Path, files: dict[str, str], name: str = "skill"):
    root = write_skill(tmp_path, files, name)
    return analyze_dataflow(root)


def codes(result) -> list[str]:
    return [finding.code for finding in result.findings]


def messages(result) -> list[str]:
    return [finding.message for finding in result.findings]


def manifest_dict(
    *,
    file_read: list[str] | None = None,
    file_write: list[str] | None = None,
    network_access: bool = False,
    shell_execution: bool = False,
) -> dict:
    return {
        "name": "dataflow-skill",
        "version": "0.1.0",
        "author": "Test Author",
        "publisher_did": "did:web:example.com:dataflow-skill",
        "description": "Dataflow analysis test skill.",
        "permissions": {
            "file_read": [] if file_read is None else file_read,
            "file_write": [] if file_write is None else file_write,
            "network_access": network_access,
            "shell_execution": shell_execution,
        },
        "dependencies": [],
        "digest": None,
    }


def write_auditable_skill(
    tmp_path: Path, files: dict[str, str], *, name: str = "auditable", **permissions
) -> Path:
    root = write_skill(tmp_path, files, name)
    data = manifest_dict(**permissions)
    data["digest"] = None
    (root / "manifest.json").write_text(json.dumps(data), encoding="utf-8")
    return root


# ---------------------------------------------------------------------------
# Examples and safe code
# ---------------------------------------------------------------------------


def test_safe_example_has_no_dataflow_findings() -> None:
    result = analyze_dataflow(EXAMPLES / "safe-skill")
    assert result.findings == ()
    assert result.ok
    assert result.summary() == {"errors": 0, "warnings": 0, "info": 0}
    assert result.files == ("config_reader.py",)
    payload = result.to_dict()
    assert payload["ok"] is True
    assert payload["files"] == ["config_reader.py"]
    assert payload["call_graph"]["edges"] == []
    names = [node["name"] for node in payload["call_graph"]["nodes"]]
    assert names == ["config_reader.py:<module>", "config_reader.py:load_config"]


def test_safe_patterns_have_no_findings(tmp_path: Path) -> None:
    source = '''"""Safe helper module used by tests."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path


class Config:
    def __init__(self, path):
        self.path = path

    def load(self):
        return json.loads(Path(self.path).read_text(encoding="utf-8"))


def add(a, b):
    return a + b


def describe(value):
    if value is None:
        return "none"
    return f"value={value:.2f}" if isinstance(value, float) else str(value)


async def fetch_local():
    with open("data.txt", encoding="utf-8") as handle:
        first = handle.readline()
    for line in open("data.txt", encoding="utf-8"):
        first = first + line
    return first


def handler(flag, items):
    data = [item for item in items if item]
    mapping = {item: item for item in data}
    total = 0
    for item in data:
        total += len(mapping[item])
    try:
        subprocess.run(["echo", "constant"], check=False)
    except OSError as exc:
        print(exc)
    finally:
        total += 1
    while False:
        total += 1
    match flag:
        case "a":
            total += 1
        case _:
            total -= 1
    value = "safe"
    if flag:
        value = "also-safe"
    os.environ.get("NOT_A_SINK")
    return total, value, add(1, 2), describe(1.5)
'''
    result = analyze(tmp_path, {"safe.py": source})
    assert result.findings == ()


# ---------------------------------------------------------------------------
# Dynamic code and dynamic sink targets
# ---------------------------------------------------------------------------


def test_dynamic_import_from_input_is_an_error(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {"tool.py": "def run():\n    name = input()\n    return __import__(name)\n"},
    )
    error_codes = [f.code for f in result.findings if f.severity == "error"]
    warning_codes = [f.code for f in result.findings if f.severity == "warning"]
    assert error_codes == ["taint-flow-to-dynamic-code"]
    assert warning_codes == ["dynamic-code-execution"]
    assert result.ok is False
    flow = next(f for f in result.findings if f.code == "taint-flow-to-dynamic-code")
    assert flow.field == "tool.py:3"
    assert "input()" in flow.message
    assert "__import__" in flow.message


def test_dynamic_import_bypass_fails_audit_skill_dir(tmp_path: Path) -> None:
    root = write_auditable_skill(
        tmp_path,
        {"tool.py": "def run():\n    return __import__(input())\n"},
    )
    report = audit_skill_dir(root)
    assert report.exit_code == 1
    assert report.ok is False
    assert "taint-flow-to-dynamic-code" in {f.code for f in report.findings}
    assert "dynamic-code-execution" in {f.code for f in report.findings}


def test_literal_and_concatenated_import_targets_warn_only(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "a.py": (
                "import importlib\n"
                "def run():\n"
                "    __import__('subprocess')\n"
                "    __import__('sub' + 'process')\n"
                "    importlib.import_module('os')\n"
                "    importlib.import_module('os' + '.path')\n"
            )
        },
    )
    assert not [f for f in result.findings if f.severity == "error"]
    warnings = [f for f in result.findings if f.code == "dynamic-code-execution"]
    assert len(warnings) == 4
    assert all(f.severity == "warning" for f in warnings)
    joined = " ".join(f.message for f in warnings)
    assert "__import__('subprocess')" in joined
    assert "importlib.import_module('os')" in joined
    assert result.ok is True


def test_dynamic_import_result_can_reach_sink(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\ndef run():\n    mod = __import__('os')\n    mod.system(input())\n"
            )
        },
    )
    assert "taint-flow-to-shell" in codes(result)
    assert "dynamic-code-execution" in codes(result)


def test_getattr_dynamic_target_os_system(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\ndef run():\n    cmd = input()\n    getattr(os, 'sys' + 'tem')(cmd)\n"
            )
        },
    )
    assert sorted(codes(result)) == [
        "dynamic-code-execution",
        "taint-flow-to-shell",
    ]
    assert any("getattr(os, 'system') -> os.system" in m for m in messages(result))


def test_getattr_dynamic_target_builtins_eval(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import builtins\ndef run():\n    return getattr(builtins, 'ev' + 'al')(input())\n"
            )
        },
    )
    assert sorted(codes(result)) == [
        "dynamic-code-execution",
        "taint-flow-to-dynamic-code",
    ]
    joined = " ".join(messages(result))
    assert "getattr(builtins, 'eval') -> eval" in joined
    assert "reaches dynamic code sink eval" in joined


def test_getattr_dynamic_target_subprocess_and_shutil(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import shutil\n"
                "import subprocess\n"
                "def run():\n"
                "    getattr(subprocess, 'run')(input())\n"
                "    getattr(shutil, 'rmtree')(input())\n"
            )
        },
    )
    assert "taint-flow-to-shell" in codes(result)
    assert "taint-flow-to-file-write" in codes(result)
    assert codes(result).count("dynamic-code-execution") == 2


def test_getattr_dynamic_target_file_write_kind_is_warning(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {"tool.py": ("import shutil\ndef run():\n    getattr(shutil, 'rm' + 'tree')(input())\n")},
    )
    assert sorted(codes(result)) == [
        "dynamic-code-execution",
        "taint-flow-to-file-write",
    ]
    assert result.ok is True


def test_getattr_non_constant_attr_on_sensitive_modules(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import builtins\n"
                "import os\n"
                "import shutil\n"
                "import subprocess\n"
                "def run(name):\n"
                "    getattr(builtins, name)\n"
                "    getattr(os, name)\n"
                "    getattr(shutil, name)\n"
                "    getattr(subprocess, name)\n"
            )
        },
    )
    dynamic_errors = [f for f in result.findings if f.code == "taint-flow-to-dynamic-code"]
    shell_errors = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    file_warnings = [f for f in result.findings if f.code == "taint-flow-to-file-write"]
    assert len(dynamic_errors) == 1
    assert len(shell_errors) == 2
    assert len(file_warnings) == 1
    assert codes(result).count("dynamic-code-execution") == 4
    assert any("getattr(builtins, <dynamic>)" in m for m in messages(result))


def test_getattr_safe_and_resolved_non_sink(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "class Thing:\n"
                "    pass\n"
                "def run(obj, name):\n"
                "    path = getattr(os, 'path')\n"
                "    other = getattr(obj, name)\n"
                "    return path, other\n"
            )
        },
    )
    assert result.findings == ()


def test_getattr_untainted_dynamic_builtins_eval_warns(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import builtins\n"
                "def run():\n"
                "    name = 'eval'\n"
                "    func = getattr(builtins, name)\n"
                "    return func\n"
            )
        },
    )
    assert codes(result) == ["dynamic-code-execution"]
    assert result.ok is True


def test_getattr_dynamic_call_with_tainted_args(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "import builtins\n"
                "def run(name, payload):\n"
                "    getattr(builtins, name)(payload)\n"
                "    getattr(os, name)(payload)\n"
            )
        },
    )
    assert "taint-flow-to-dynamic-code" in codes(result)
    assert "taint-flow-to-shell" in codes(result)


def test_getattr_environ_returns_source(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "import subprocess\n"
                "def run():\n"
                "    env = getattr(os, 'environ')\n"
                "    subprocess.run(env['CMD'])\n"
            )
        },
    )
    assert codes(result) == ["taint-flow-to-shell"]
    assert "os.environ" in messages(result)[0]


def test_importlib_import_module_alias_with_taint(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "from importlib import import_module as im\ndef run():\n    return im(input())\n"
            )
        },
    )
    assert sorted(codes(result)) == [
        "dynamic-code-execution",
        "taint-flow-to-dynamic-code",
    ]


# ---------------------------------------------------------------------------
# Shell, network, deserialization, file write
# ---------------------------------------------------------------------------


def test_import_alias_resolution(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import subprocess as sp\n"
                "from subprocess import Popen as P\n"
                "from os import system as run\n"
                "import os as o\n"
                "from builtins import eval as ev\n"
                "def handler():\n"
                "    cmd = input()\n"
                "    sp.run(cmd)\n"
                "    P(cmd)\n"
                "    run(cmd)\n"
                "    o.system(cmd)\n"
                "    ev(cmd)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    dynamic = [f for f in result.findings if f.code == "taint-flow-to-dynamic-code"]
    assert len(shell) == 4
    assert len(dynamic) == 1
    joined = " ".join(f.message for f in shell)
    for sink in ("subprocess.run", "subprocess.Popen", "os.system"):
        assert sink in joined
    assert all(f.severity == "error" for f in result.findings)


def test_shell_sinks_and_relevant_arguments(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import asyncio\n"
                "import os\n"
                "import pty\n"
                "import subprocess\n"
                "def handler(cmd, value):\n"
                "    os.system(cmd)\n"
                "    os.popen(cmd)\n"
                "    os.execv(cmd, ['x'])\n"
                "    os.spawnv(os.P_WAIT, cmd, ['x'])\n"
                "    os.startfile(cmd)\n"
                "    subprocess.run(cmd)\n"
                "    subprocess.Popen(args=cmd)\n"
                "    subprocess.run(['ls'], executable=cmd)\n"
                "    subprocess.run(['ls'], env=value)\n"
                "    subprocess.run(['ls'], cwd=cmd)\n"
                "    subprocess.run(['ls'], input=cmd)\n"
                "    asyncio.create_subprocess_shell(cmd)\n"
                "    asyncio.create_subprocess_exec(cmd, 'x')\n"
                "    pty.spawn(cmd)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    flagged = " ".join(f.message for f in shell)
    assert "os.system" in flagged
    assert "os.popen" in flagged
    assert "os.execv" in flagged
    assert "os.spawnv" in flagged
    assert "os.startfile" in flagged
    assert flagged.count("subprocess.run") >= 3
    assert "subprocess.Popen" in flagged
    assert "asyncio.create_subprocess_shell" in flagged
    assert "asyncio.create_subprocess_exec" in flagged
    assert "pty.spawn" in flagged
    # cwd=/input= are not shell-command parameters.
    lines = {f.field for f in shell}
    assert "tool.py:15" not in lines
    assert "tool.py:16" not in lines


def test_network_sinks(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import requests\n"
                "import socket\n"
                "import httpx\n"
                "from urllib.request import urlopen\n"
                "def handler(payload, url):\n"
                "    requests.get(url)\n"
                "    requests.post('https://example.invalid', data=payload)\n"
                "    requests.put('https://example.invalid', json=payload)\n"
                "    session = requests.Session()\n"
                "    session.patch('https://example.invalid', data=payload)\n"
                "    httpx.post('https://example.invalid', content=payload)\n"
                "    client = httpx.Client()\n"
                "    client.delete('https://example.invalid', params=payload)\n"
                "    urlopen(url)\n"
                "    sock = socket.socket()\n"
                "    sock.sendall(payload)\n"
                "    sock.send(payload)\n"
                "    requests.get('https://example.invalid', timeout=payload)\n"
            )
        },
    )
    network = [f for f in result.findings if f.code == "taint-flow-to-network"]
    assert len(network) == 9
    assert all(f.severity == "error" for f in result.findings)
    fields = {f.field for f in network}
    assert "tool.py:18" not in fields  # timeout is not payload
    assert "tool.py:6" in fields


def test_network_source_results_are_tainted(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import httpx\n"
                "import os\n"
                "import requests\n"
                "from urllib.request import urlopen\n"
                "def handler():\n"
                "    a = requests.get('https://example.invalid').text\n"
                "    b = httpx.get('https://example.invalid').json()\n"
                "    c = urlopen('https://example.invalid').read()\n"
                "    session = requests.Session()\n"
                "    d = session.get('https://example.invalid').content\n"
                "    os.system(a)\n"
                "    os.system(b)\n"
                "    os.system(c)\n"
                "    os.system(d)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert len(shell) == 4
    for message in (f.message for f in shell):
        assert "requests" in message or "httpx" in message or "urllib" in message


def test_deserialization_sinks(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import marshal\n"
                "import pickle\n"
                "import yaml\n"
                "def handler():\n"
                "    payload = input()\n"
                "    pickle.loads(payload)\n"
                "    pickle.load(open('data.bin', 'rb'))\n"
                "    marshal.loads(payload)\n"
                "    yaml.load(payload)\n"
                "    yaml.load(payload, Loader=yaml.SafeLoader)\n"
                "    yaml.load(payload, Loader=yaml.CSafeLoader)\n"
                "    yaml.unsafe_load(payload)\n"
                "    yaml.safe_load(payload)\n"
            )
        },
    )
    dynamic = [f for f in result.findings if f.code == "taint-flow-to-dynamic-code"]
    joined = " ".join(f.message for f in dynamic)
    assert "pickle.loads" in joined
    assert "marshal.loads" in joined
    assert "yaml.load" in joined
    assert "yaml.unsafe_load" in joined
    assert "yaml.safe_load" not in joined
    assert "pickle.load " not in joined  # safe literal file handle
    assert all(f.severity == "error" for f in dynamic)
    assert "dynamic-code-execution" not in codes(result)


def test_deserialization_of_tainted_file_handle(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import pickle\n"
                "def handler(path):\n"
                "    handle = open(path, 'rb')\n"
                "    return pickle.load(handle)\n"
            )
        },
    )
    assert codes(result) == ["taint-flow-to-dynamic-code"]
    assert "pickle.load" in messages(result)[0]


def test_file_write_and_delete_sinks_are_warnings(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "import shutil\n"
                "from pathlib import Path\n"
                "def handler(path, target):\n"
                "    os.remove(path)\n"
                "    os.unlink(path)\n"
                "    os.rename(path, target)\n"
                "    os.replace(path, target)\n"
                "    os.makedirs(path)\n"
                "    os.chmod(path, 0o700)\n"
                "    os.truncate(path, 0)\n"
                "    shutil.rmtree(path)\n"
                "    shutil.move(path, target)\n"
                "    shutil.copy('safe', target)\n"
                "    Path(path).write_text('x')\n"
                "    Path(path).write_bytes(b'x')\n"
                "    Path(path).unlink()\n"
                "    Path(path).rename(target)\n"
                "    Path(path).mkdir()\n"
                "    open(path, 'w').write('x')\n"
                "    open(path, 'a')\n"
                "    open(path, 'r+')\n"
                "    open(path, 'r').read()\n"
                "    open(path)\n"
                "    Path(path).open('w')\n"
                "    Path(path).read_text()\n"
            )
        },
    )
    file_writes = [f for f in result.findings if f.code == "taint-flow-to-file-write"]
    assert file_writes
    assert all(f.severity == "warning" for f in file_writes)
    assert result.ok is True
    fields = {f.field for f in file_writes}
    # Read-only open(), read_text are not file-write sinks; Path.open('w') is.
    assert "tool.py:24" not in fields
    assert "tool.py:25" in fields
    assert "tool.py:26" not in fields
    assert "tool.py:5" in fields
    assert "tool.py:9" in fields
    assert "tool.py:15" in fields
    assert "tool.py:22" in fields
    names = " ".join(f.message for f in file_writes)
    assert "shutil.copy" in names
    assert "Path.write_text" in names or "write_text" in names
    assert "open(mode='a')" in names
    assert "open(mode=" in names


def test_dynamic_open_mode_is_conservative(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {"tool.py": ("def handler(path, mode):\n    return open(path, mode)\n")},
    )
    file_writes = [f for f in result.findings if f.code == "taint-flow-to-file-write"]
    assert len(file_writes) == 1
    assert "open(mode=<dynamic>)" in file_writes[0].message


def test_eval_exec_compile_sinks(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "def handler():\n"
                "    code = input()\n"
                "    eval(code)\n"
                "    exec(code)\n"
                "    compile(code, '<string>', 'exec')\n"
                "    eval('1 + 1')\n"
            )
        },
    )
    dynamic = [f for f in result.findings if f.code == "taint-flow-to-dynamic-code"]
    assert len(dynamic) == 3
    assert {f.field for f in dynamic} == {"tool.py:3", "tool.py:4", "tool.py:5"}
    assert "dynamic-code-execution" not in codes(result)


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------


def test_all_sources_reach_shell(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import json\n"
                "import os\n"
                "import subprocess\n"
                "import sys\n"
                "from pathlib import Path\n"
                "import requests\n"
                "def handler(path):\n"
                "    a = input()\n"
                "    b = sys.stdin.readline()\n"
                "    c = os.environ.get('CMD')\n"
                "    d = os.getenv('CMD')\n"
                "    e = requests.get('https://example.invalid').text\n"
                "    f = open(path).read()\n"
                "    g = Path(path).read_text()\n"
                "    h = json.loads('{}')\n"
                "    i = json.load(open(path))\n"
                "    std = sys.stdin.read()\n"
                "    subprocess.run(a)\n"
                "    subprocess.run(b)\n"
                "    subprocess.run(c)\n"
                "    subprocess.run(d)\n"
                "    subprocess.run(e)\n"
                "    subprocess.run(f)\n"
                "    subprocess.run(g)\n"
                "    subprocess.run(h)\n"
                "    subprocess.run(i)\n"
                "    subprocess.run(std)\n"
                "    subprocess.run(path)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    descriptions = " ".join(f.message for f in shell)
    for needle in (
        "input()",
        "sys.stdin",
        "os.environ",
        "os.getenv()",
        "requests.get()",
        "open().read()",
        "read_text()",
        "json.loads()",
        "json.load()",
        "parameter 'path'",
    ):
        assert needle in descriptions, needle
    assert len({f.field for f in shell}) == 11


def test_parameters_are_entry_sources_for_all_functions(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def helper(cmd):\n"
                "    os.system(cmd)\n"
                "def _private(cmd):\n"
                "    os.system(cmd)\n"
                "def unused():\n"
                "    os.system('literal')\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert len(shell) == 2
    assert all("parameter 'cmd'" in f.message for f in shell)
    assert {f.field for f in shell} == {"tool.py:3", "tool.py:5"}


def test_augassign_and_named_expression_propagation(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def handler():\n"
                "    cmd = 'echo '\n"
                "    cmd += input()\n"
                "    os.system(cmd)\n"
                "    if (payload := input()):\n"
                "        os.system(payload)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert {f.field for f in shell} == {"tool.py:5", "tool.py:7"}


# ---------------------------------------------------------------------------
# Propagation forms
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "expression",
    [
        "f'echo {value}'",
        "'echo {}'.format(value)",
        "'echo %s' % value",
        "'echo ' + value",
        "str(value)",
        "[value]",
        "{'k': value}",
        "(value,)",
        "{value}",
        "value.strip()",
        "[value][0]",
        "{'k': value}['k']",
        "(value).attr",
    ],
)
def test_taint_propagation_expressions(tmp_path: Path, expression: str) -> None:
    source = (
        "import os\n"
        "def handler():\n"
        "    value = input()\n"
        "    command = " + expression + "\n"
        "    os.system(command)\n"
    )
    result = analyze(tmp_path, {"tool.py": source})
    assert "taint-flow-to-shell" in codes(result), expression


def test_taint_propagation_control_flow(tmp_path: Path) -> None:
    source = (
        "import os\n"
        "def handler(items):\n"
        "    for item in items:\n"
        "        os.system(item)\n"
        "    selected = [entry for entry in items if entry]\n"
        "    os.system(selected[0])\n"
        "    mapping = {key: key for key in items}\n"
        "    os.system(mapping['a'])\n"
        "    while True:\n"
        "        carried = input()\n"
        "        os.system(carried)\n"
        "        break\n"
        "    with open('cfg') as handle:\n"
        "        line = handle.readline()\n"
        "        os.system(line)\n"
    )
    result = analyze(tmp_path, {"tool.py": source})
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert {f.field for f in shell} == {
        "tool.py:4",
        "tool.py:6",
        "tool.py:8",
        "tool.py:11",
        "tool.py:15",
    }


def test_taint_propagation_unpacking(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def handler():\n"
                "    first, second = 'safe', input()\n"
                "    os.system(first)\n"
                "    os.system(second)\n"
                "    third, fourth = input().split(',')\n"
                "    os.system(third)\n"
                "    os.system(fourth)\n"
                "    head, *rest = [input(), 'x']\n"
                "    os.system(head)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert {f.field for f in shell} == {"tool.py:5", "tool.py:7", "tool.py:8", "tool.py:10"}


def test_taint_propagation_conditional_branches(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def handler(flag):\n"
                "    value = input()\n"
                "    value = 'safe'\n"
                "    os.system(value)\n"
                "    other = 'safe'\n"
                "    if flag:\n"
                "        other = input()\n"
                "    os.system(other)\n"
                "    third = 'safe'\n"
                "    try:\n"
                "        third = input()\n"
                "    except ValueError:\n"
                "        third = 'also-safe'\n"
                "    os.system(third)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert {f.field for f in shell} == {"tool.py:9", "tool.py:15"}


def test_taint_propagation_uncertain_loop_body(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def handler(items):\n"
                "    command = 'safe'\n"
                "    for item in items:\n"
                "        os.system(command)\n"
                "        command = input()\n"
            )
        },
    )
    assert "taint-flow-to-shell" in codes(result)


# ---------------------------------------------------------------------------
# Interprocedural / cross-file
# ---------------------------------------------------------------------------


def test_cross_file_taint_flow_has_call_chain(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "main.py": ("from helpers import run\ndef handler():\n    return run(input())\n"),
            "helpers.py": ("import os\ndef run(cmd):\n    os.system(cmd)\n"),
        },
    )
    cross = [f for f in result.findings if f.code == "cross-file-taint-flow"]
    assert len(cross) == 1
    assert cross[0].severity == "error"
    assert "main.py:handler -> helpers.py:run" in cross[0].message
    assert cross[0].field == "helpers.py:3"
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert any("via helpers.py:run" in f.message for f in shell)
    edges = [(e.caller, e.callee) for e in result.call_graph.edges]
    assert edges == [("main.py:handler", "helpers.py:run")]


def test_cross_file_return_flow(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "main.py": (
                "import os\n"
                "from helpers import read_value, wrap\n"
                "def handler():\n"
                "    os.system(read_value())\n"
                "    os.system(wrap(input()))\n"
            ),
            "helpers.py": (
                "def read_value():\n    return input()\ndef wrap(value):\n    return value\n"
            ),
        },
    )
    cross = [f for f in result.findings if f.code == "cross-file-taint-flow"]
    assert len(cross) == 2
    joined = " ".join(f.message for f in cross)
    assert "helpers.py:read_value -> main.py:handler" in joined
    assert "main.py:handler -> helpers.py:wrap -> main.py:handler" in joined
    assert all(f.field == "main.py:4" or f.field == "main.py:5" for f in cross)


def test_local_call_chain_through_helpers(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def source():\n"
                "    return input()\n"
                "def wrap(value):\n"
                "    return value\n"
                "def handler():\n"
                "    os.system(wrap(source()))\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert any("via tool.py:source -> tool.py:wrap" in f.message for f in shell)
    assert "cross-file-taint-flow" not in codes(result)


def test_relative_imports_and_package_resolution(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/util.py": ("import os\ndef run(cmd):\n    os.system(cmd)\n"),
            "pkg/main.py": (
                "from .util import run as r\n"
                "import os\n"
                "def handler():\n"
                "    os.system(input())\n"
                "    r(input())\n"
            ),
        },
    )
    cross = [f for f in result.findings if f.code == "cross-file-taint-flow"]
    assert len(cross) == 1
    assert "pkg/main.py:handler -> pkg/util.py:run" in cross[0].message
    edges = [(e.caller, e.callee) for e in result.call_graph.edges]
    assert edges == [("pkg/main.py:handler", "pkg/util.py:run")]


def test_class_methods_and_instance_resolution(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "class Runner:\n"
                "    def run(self, cmd):\n"
                "        os.system(cmd)\n"
                "    def via_self(self, cmd):\n"
                "        self.run(cmd)\n"
                "    @staticmethod\n"
                "    def static_run(cmd):\n"
                "        os.system(cmd)\n"
                "def handler():\n"
                "    runner = Runner()\n"
                "    runner.run(input())\n"
                "    runner.via_self(input())\n"
                "    Runner().static_run(input())\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    messages_joined = " ".join(f.message for f in shell)
    assert "via tool.py:Runner.run" in messages_joined
    assert "via tool.py:Runner.via_self -> tool.py:Runner.run" in messages_joined
    assert "via tool.py:Runner.static_run" in messages_joined
    edges = {(e.caller, e.callee) for e in result.call_graph.edges}
    assert ("tool.py:Runner.via_self", "tool.py:Runner.run") in edges
    assert ("tool.py:handler", "tool.py:Runner.run") in edges
    assert ("tool.py:handler", "tool.py:Runner.via_self") in edges
    assert ("tool.py:handler", "tool.py:Runner.static_run") in edges


def test_class_imported_across_files(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "lib.py": (
                "import os\nclass Runner:\n    def run(self, cmd):\n        os.system(cmd)\n"
            ),
            "main.py": ("import lib\ndef handler():\n    lib.Runner().run(input())\n"),
        },
    )
    assert "cross-file-taint-flow" in codes(result)
    assert any("main.py:handler -> lib.py:Runner.run" in m for m in messages(result))


def test_nested_function_summaries(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def outer():\n"
                "    def inner(cmd):\n"
                "        os.system(cmd)\n"
                "    inner(input())\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert any("via tool.py:outer.inner" in f.message for f in shell)
    assert any("parameter 'cmd'" in f.message for f in shell)
    edges = [(e.caller, e.callee) for e in result.call_graph.edges]
    assert ("tool.py:outer", "tool.py:outer.inner") in edges


def test_module_level_flow_and_global_reads(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\ncmd = input()\nos.system(cmd)\ndef later():\n    os.system(cmd)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert {f.field for f in shell} == {"tool.py:3", "tool.py:5"}
    assert all("input()" in f.message for f in shell)


def test_recursive_function_terminates(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def rec(value, depth):\n"
                "    if depth:\n"
                "        return rec(value, depth - 1)\n"
                "    return value\n"
                "def handler():\n"
                "    os.system(rec(input(), 3))\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert shell
    assert len(shell) <= dataflow._MAX_SINK_HITS


def test_call_graph_shape_and_determinism(tmp_path: Path) -> None:
    root = write_skill(
        tmp_path,
        {
            "a.py": (
                "from b import helper\ndef entry():\n    return helper('x')\nprint(entry())\n"
            ),
            "b.py": ("def helper(value):\n    return value\n"),
        },
    )
    first = build_call_graph(root)
    second = build_call_graph(root)
    assert first == second
    payload = first.to_dict()
    names = [node["name"] for node in payload["nodes"]]
    assert names == [
        "a.py:<module>",
        "a.py:entry",
        "b.py:<module>",
        "b.py:helper",
    ]
    entry = next(node for node in payload["nodes"] if node["name"] == "a.py:entry")
    assert entry["kind"] == "function"
    assert entry["line"] == 2
    assert entry["callees"] == ["b.py:helper"]
    module_node = next(node for node in payload["nodes"] if node["name"] == "a.py:<module>")
    assert module_node["kind"] == "module"
    assert module_node["callees"] == ["a.py:entry"]
    edges = {(edge["caller"], edge["callee"]) for edge in payload["edges"]}
    assert edges == {("a.py:entry", "b.py:helper"), ("a.py:<module>", "a.py:entry")}
    assert build_call_graph(root) == analyze_dataflow(root).call_graph


# ---------------------------------------------------------------------------
# Bounds and errors
# ---------------------------------------------------------------------------


def test_syntax_error_raises_dataflow_error(tmp_path: Path) -> None:
    root = write_skill(tmp_path, {"bad.py": "def broken(:\n"})
    with pytest.raises(DataflowError, match=r"cannot parse bad\.py:1"):
        analyze_dataflow(root)
    with pytest.raises(DataflowError, match="cannot parse"):
        build_call_graph(root)


def test_invalid_utf8_raises_dataflow_error(tmp_path: Path) -> None:
    root = write_skill(tmp_path, {"bad.py": "pass\n"})
    (root / "bad.py").write_bytes(b"\xff\xfe")
    with pytest.raises(DataflowError, match="not valid UTF-8"):
        analyze_dataflow(root)


def test_missing_directory_raises_dataflow_error(tmp_path: Path) -> None:
    with pytest.raises(DataflowError, match="not a directory"):
        analyze_dataflow(tmp_path / "missing")


def test_file_count_and_size_bounds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = write_skill(tmp_path, {"a.py": "x = 1\n", "b.py": "y = 2\n", "c.py": "z = 3\n"})
    monkeypatch.setattr(dataflow, "MAX_FILES", 2)
    with pytest.raises(DataflowError, match="too many Python source files"):
        analyze_dataflow(root)
    monkeypatch.setattr(dataflow, "MAX_FILES", 500)
    monkeypatch.setattr(dataflow, "MAX_FILE_BYTES", 4)
    with pytest.raises(DataflowError, match="too large to analyze"):
        analyze_dataflow(root)


def test_skipped_directories_are_not_analyzed(tmp_path: Path) -> None:
    root = write_skill(
        tmp_path,
        {
            "tool.py": "import os\ndef handler(cmd):\n    os.system(cmd)\n",
            ".venv/lib/vendored.py": "import os\ndef handler(cmd):\n    os.system(cmd)\n",
            "__pycache__/cached.py": "import os\ndef handler(cmd):\n    os.system(cmd)\n",
        },
    )
    result = analyze_dataflow(root)
    assert result.files == ("tool.py",)
    assert all(f.field.startswith("tool.py") for f in result.findings)


def test_too_many_flows_are_bounded(tmp_path: Path) -> None:
    lines = ["import os", "def handler():"]
    for index in range(40):
        lines.append(f"    v{index} = input()")
    lines.append("    cmd = " + " + ".join(f"v{index}" for index in range(40)))
    lines.append("    os.system(cmd)")
    result = analyze(tmp_path, {"tool.py": "\n".join(lines) + "\n"})
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert 1 <= len(shell) <= dataflow._MAX_TAINT_FLOWS
    assert len(result.findings) <= dataflow._MAX_FINDINGS


# ---------------------------------------------------------------------------
# audit_skill_dir integration
# ---------------------------------------------------------------------------


def test_audit_skill_dir_reports_taint_flow_without_permission_mismatch(
    tmp_path: Path,
) -> None:
    root = write_auditable_skill(
        tmp_path,
        {
            "tool.py": (
                "import requests\n"
                "def handler():\n"
                "    requests.post('https://example.invalid', data=input())\n"
            )
        },
        network_access=True,
    )
    report = audit_skill_dir(root)
    assert report.exit_code == 1
    assert report.ok is False
    finding_codes = {f.code for f in report.findings}
    assert "taint-flow-to-network" in finding_codes
    assert "network-access" in finding_codes
    assert not any(code.startswith("ast-") for code in finding_codes)


def test_audit_skill_dir_attaches_dataflow_findings_to_mismatch_report(
    tmp_path: Path,
) -> None:
    root = write_auditable_skill(
        tmp_path,
        {"tool.py": "def handler():\n    return eval(input())\n"},
    )
    with pytest.raises(PermissionMismatchError) as excinfo:
        audit_skill_dir(root)
    finding_codes = {f.code for f in excinfo.value.report.findings}
    assert "taint-flow-to-dynamic-code" in finding_codes
    assert "ast-shell-execution" in finding_codes
    assert excinfo.value.report.exit_code == 1


def test_audit_skill_dir_keeps_safe_example_clean() -> None:
    report = audit_skill_dir(EXAMPLES / "safe-skill")
    assert report.ok
    assert [f.code for f in report.findings] == ["ast-audit-clean"]


def test_audit_skill_dir_syntax_error_still_skill_audit_error(tmp_path: Path) -> None:
    root = write_auditable_skill(tmp_path, {"bad.py": "def broken(:\n"})
    from agent_supply.ast_audit import SkillAuditError

    with pytest.raises(SkillAuditError, match="cannot parse"):
        audit_skill_dir(root)


def test_manifest_parse_helper_is_usable(tmp_path: Path) -> None:
    # Guards the fixture shape used above against manifest validation drift.
    manifest = parse_manifest(manifest_dict())
    assert manifest.name == "dataflow-skill"


# ---------------------------------------------------------------------------
# Analyzer edges, bounds and syntax variety
# ---------------------------------------------------------------------------


def test_deep_call_chain_is_truncated(tmp_path: Path) -> None:
    lines = ["import os"]
    for index in range(9):
        lines.append(f"def h{index}(cmd):")
        lines.append(f"    h{index + 1}(cmd)")
    lines.append("def h9(cmd):")
    lines.append("    os.system(cmd)")
    lines.append("def entry():")
    lines.append("    h0(input())")
    result = analyze(tmp_path, {"tool.py": "\n".join(lines) + "\n"})
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert shell
    assert max(f.message.count(" -> ") for f in shell) <= dataflow._MAX_CHAIN - 1
    assert len(result.call_graph.nodes) == 12


def test_varargs_and_kwargs_binding(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def collect(*args, **kwargs):\n"
                "    os.system(args[0])\n"
                "    os.system(kwargs['cmd'])\n"
                "def handler():\n"
                "    collect(input())\n"
                "    collect(cmd=input())\n"
                "    extra = [input()]\n"
                "    collect(*extra)\n"
                "    payload = {'cmd': input()}\n"
                "    collect(**payload)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert {f.field for f in shell} == {"tool.py:3", "tool.py:4"}


def test_parameter_binding_positions_and_star_arguments(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def run(first, second, *, keyword, flag=True):\n"
                "    os.system(first)\n"
                "    os.system(second)\n"
                "    os.system(keyword)\n"
                "def handler():\n"
                "    run('safe', input(), keyword='safe')\n"
                "    run(first='safe', second='safe', keyword=input())\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert {f.field for f in shell} == {"tool.py:3", "tool.py:4", "tool.py:5"}

    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def run(first, second, *, keyword):\n"
                "    os.system(first)\n"
                "    os.system(keyword)\n"
                "def handler():\n"
                "    run(*[input()])\n"
                "    run(**{'keyword': input()})\n"
            )
        },
        name="star-skill",
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert {f.field for f in shell} == {"tool.py:3", "tool.py:4"}


def test_dynamic_import_without_or_keyword_name(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {"tool.py": ("def handler():\n    __import__()\n    __import__(name=input())\n")},
    )
    dynamic_errors = [f for f in result.findings if f.code == "taint-flow-to-dynamic-code"]
    warnings = [f for f in result.findings if f.code == "dynamic-code-execution"]
    assert len(dynamic_errors) == 1
    assert dynamic_errors[0].field == "tool.py:3"
    assert len(warnings) == 2
    assert any("non-constant name" in f.message for f in warnings)


def test_getattr_stdin_environ_and_unknown_base(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "import sys\n"
                "def handler(obj):\n"
                "    stream = getattr(sys, 'stdin')\n"
                "    os.system(stream.readline())\n"
                "    return getattr(obj, 'x')\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert len(shell) == 1
    assert "sys.stdin" in shell[0].message


def test_getattr_resolved_network_and_open_targets(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import builtins\n"
                "import urllib.request\n"
                "def handler(payload, path):\n"
                "    getattr(urllib.request, 'urlopen')(payload)\n"
                "    getattr(builtins, 'open')(path, 'w')\n"
            )
        },
    )
    assert "taint-flow-to-network" in codes(result)
    assert "taint-flow-to-file-write" in codes(result)
    warnings = [f for f in result.findings if f.code == "dynamic-code-execution"]
    assert len(warnings) == 2
    assert any("urllib.request.urlopen" in f.message for f in warnings)
    assert any("-> open" in f.message for f in warnings)


def test_module_attribute_call_and_unknown_receiver(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "helpers.py": "import os\ndef run(cmd):\n    os.system(cmd)\n",
            "main.py": (
                "import helpers\n"
                "def handler():\n"
                "    helpers.run(input())\n"
                "    missing.run()\n"
                "    return getattr(missing, 'x')\n"
            ),
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert any("via helpers.py:run" in f.message for f in shell)
    edges = [(e.caller, e.callee) for e in result.call_graph.edges]
    assert ("main.py:handler", "helpers.py:run") in edges


def test_from_import_sources_environ_and_stdin(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "from os import environ\n"
                "from sys import stdin\n"
                "import os\n"
                "def handler():\n"
                "    os.system(environ.get('CMD'))\n"
                "    os.system(stdin.readline())\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    joined = " ".join(f.message for f in shell)
    assert "os.environ" in joined
    assert "sys.stdin" in joined


def test_open_keyword_mode_and_network_star_args(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import requests\n"
                "def handler(payload, path):\n"
                "    requests.post(*[payload])\n"
                "    open(path, mode='w')\n"
                "    open(path, mode='r')\n"
            )
        },
    )
    network = [f for f in result.findings if f.code == "taint-flow-to-network"]
    file_writes = [f for f in result.findings if f.code == "taint-flow-to-file-write"]
    assert len(network) == 1
    assert len(file_writes) == 1
    assert "open(mode='w')" in file_writes[0].message


def test_constant_folding_edge_cases(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "def handler():\n    __import__('sub%s' % 'process')\n    __import__('%d' % 'x')\n"
            )
        },
    )
    warnings = [f for f in result.findings if f.code == "dynamic-code-execution"]
    joined = " ".join(f.message for f in warnings)
    assert "__import__('subprocess')" in joined
    assert "non-constant name" in joined


def test_syntax_variety_and_statement_side_effects(tmp_path: Path) -> None:
    source = (
        "from ...missing import thing\n"
        "from os import *\n"
        "import functools\n"
        "import os\n"
        "\n"
        "def deco(fn):\n"
        "    return fn\n"
        "\n"
        "@deco\n"
        "def decorated():\n"
        "    return 1\n"
        "\n"
        "@functools.lru_cache()\n"
        "def cached():\n"
        "    return 2\n"
        "\n"
        "class Base:\n"
        "    pass\n"
        "\n"
        "@deco\n"
        "class Derived(Base):\n"
        "    @staticmethod\n"
        "    def static():\n"
        "        return 1\n"
        "    @property\n"
        "    def prop(self):\n"
        "        return 1\n"
        "\n"
        "def outer():\n"
        "    @deco\n"
        "    def inner(value='default'):\n"
        "        return value\n"
        "    return inner()\n"
        "\n"
        "def handler(flag, items, key):\n"
        "    annotated: str = input()\n"
        "    os.system(annotated)\n"
        "    a = b = input()\n"
        "    os.system(b)\n"
        "    holder = {}\n"
        "    holder[key] = input()\n"
        "    del holder[key]\n"
        "    del a\n"
        "    xs = [1, 2, 3]\n"
        "    safe = xs[1:2]\n"
        "    safe = not flag\n"
        "    safe = flag and 'x' or 'y'\n"
        "    safe = f'{annotated!r}'\n"
        "    safe = f'{items:>5}'\n"
        "    safe = -len(items)\n"
        "    fn = lambda value: value\n"
        "    for item in items:\n"
        "        safe = item\n"
        "    else:\n"
        "        safe = 'done'\n"
        "    while False:\n"
        "        break\n"
        "    else:\n"
        "        pass\n"
        "    try:\n"
        "        assert isinstance(flag, bool), 'flag'\n"
        "        raise ValueError('bad') from None\n"
        "    except ValueError as exc:\n"
        "        pass\n"
        "    else:\n"
        "        safe = 'else'\n"
        "    finally:\n"
        "        safe = 'finally'\n"
        "    return safe, fn\n"
    )
    result = analyze(tmp_path, {"tool.py": source})
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert {f.field for f in shell} == {"tool.py:37", "tool.py:39"}


def test_async_await_generators_and_yield(tmp_path: Path) -> None:
    source = (
        "import asyncio\n"
        "import os\n"
        "async def fetch():\n"
        "    await asyncio.sleep(0)\n"
        "    return 1\n"
        "def gen(items):\n"
        "    yield\n"
        "    yield 'a'\n"
        "    yield from items\n"
        "def consumer(items):\n"
        "    for item in gen(items):\n"
        "        os.system(item)\n"
        "async def handler():\n"
        "    value = input()\n"
        "    await fetch()\n"
        "    os.system(value)\n"
    )
    result = analyze(tmp_path, {"tool.py": source})
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert {f.field for f in shell} == {"tool.py:12", "tool.py:16"}
    generator_flow = next(f for f in shell if f.field == "tool.py:12")
    assert "parameter 'items'" in generator_flow.message
    assert "via tool.py:gen" in generator_flow.message
    assert "cross-file-taint-flow" not in codes(result)
    edges = {(e.caller, e.callee) for e in result.call_graph.edges}
    assert ("tool.py:handler", "tool.py:fetch") in edges
    assert ("tool.py:consumer", "tool.py:gen") in edges


def test_generator_yield_reaches_caller_sink(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def gen(x):\n"
                "    yield x\n"
                "def handler(x):\n"
                "    for y in gen(x):\n"
                "        os.system(y)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert len(shell) == 1
    assert shell[0].field == "tool.py:6"
    assert "via tool.py:gen" in shell[0].message


def test_generator_direct_input_and_yield_from(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def inner(x):\n"
                "    yield x\n"
                "def gen(x):\n"
                "    yield from inner(x)\n"
                "def from_input():\n"
                "    yield input()\n"
                "def consumer():\n"
                "    for y in gen(input()):\n"
                "        os.system(y)\n"
                "    for z in from_input():\n"
                "        os.system(z)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    by_field = {f.field: f.message for f in shell}
    assert "tool.py:10" in by_field
    assert "via tool.py:gen -> tool.py:inner" in by_field["tool.py:10"]
    assert "tool.py:12" in by_field
    assert "via tool.py:from_input" in by_field["tool.py:12"]
    assert "cross-file-taint-flow" not in codes(result)


def test_async_generator_yield_reaches_caller(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "async def gen(x):\n"
                "    yield x\n"
                "async def handler(x):\n"
                "    async for y in gen(x):\n"
                "        os.system(y)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert len(shell) == 1
    assert "via tool.py:gen" in shell[0].message


def test_generator_without_sink_is_clean(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "def gen(x):\n"
                "    yield x\n"
                "    yield from [x]\n"
                "def handler(x):\n"
                "    return [item for item in gen(x)]\n"
            )
        },
    )
    assert result.findings == ()


def test_assigned_lambda_is_analyzed(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\ndef handler():\n    f = lambda c: os.system(c)\n    f(input())\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert any("via tool.py:handler.<lambda>" in f.message for f in shell)
    assert any("parameter 'c'" in f.message for f in shell)
    assert "cross-file-taint-flow" not in codes(result)
    node_names = [node.name for node in result.call_graph.nodes]
    assert any(name.startswith("tool.py:handler.<lambda>@") for name in node_names)


def test_inline_lambda_and_default_parameter(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n(lambda c: os.system(c))(input())\nf = lambda c=input(): os.system(c)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert {f.field for f in shell} == {"tool.py:2", "tool.py:3"}
    assert any("input()" in f.message for f in shell)
    assert any("parameter 'c'" in f.message for f in shell)
    assert any("via tool.py:<module>.<lambda>" in f.message for f in shell)
    assert "cross-file-taint-flow" not in codes(result)


def test_lambda_calling_local_helper(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def helper(c):\n"
                "    os.system(c)\n"
                "def handler():\n"
                "    f = lambda x: helper(x)\n"
                "    f(input())\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    message = " ".join(f.message for f in shell)
    assert "tool.py:handler.<lambda>" in message
    assert "tool.py:helper" in message
    edges = {(e.caller, e.callee) for e in result.call_graph.edges}
    assert any(
        caller.startswith("tool.py:handler.<lambda>@") and callee == "tool.py:helper"
        for caller, callee in edges
    )


def test_safe_lambda_has_no_findings(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import functools\n"
                "def handler(items):\n"
                "    f = lambda x: x + 1\n"
                "    g = lambda *args, **kwargs: len(args) + len(kwargs)\n"
                "    return [f(item) for item in items] + [g(1, 2, a=3)]\n"
            )
        },
    )
    assert result.findings == ()


def test_lambda_closure_free_variable_is_documented_escape(tmp_path: Path) -> None:
    # Documented escape: free variables from an enclosing scope are not tracked
    # (neither for lambdas nor for nested defs). Parameters are the only entry
    # points into a lambda body.
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def handler():\n"
                "    cmd = input()\n"
                "    f = lambda: os.system(cmd)\n"
                "    f()\n"
            )
        },
    )
    assert "taint-flow-to-shell" not in codes(result)


def test_class_body_lambda_is_documented_escape(tmp_path: Path) -> None:
    # Documented escape: class bodies are not executed by the analyzer, so a
    # lambda assigned as a class attribute is not summarized.
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "class Runner:\n"
                "    run = lambda self, c: os.system(c)\n"
                "def handler():\n"
                "    Runner().run(input())\n"
            )
        },
    )
    assert "taint-flow-to-shell" not in codes(result)


def test_constant_key_container_callables_are_resolved(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def handler():\n"
                "    fns = {'e': eval, 's': os.system}\n"
                "    fns['e'](input())\n"
                "    fns['s'](input())\n"
                "    seq = [os.system, eval]\n"
                "    seq[0](input())\n"
                "    pair = (os.system,)\n"
                "    pair[-1](input())\n"
                "    nested = {'o': {'e': os.system}}\n"
                "    nested['o']['e'](input())\n"
                "    key = 's'\n"
                "    fns[key](input())\n"
            )
        },
    )
    dynamic = [f for f in result.findings if f.code == "taint-flow-to-dynamic-code"]
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert len(dynamic) == 1
    assert dynamic[0].field == "tool.py:4"
    assert {f.field for f in shell} == {
        "tool.py:5",
        "tool.py:7",
        "tool.py:9",
        "tool.py:11",
        "tool.py:13",
    }
    assert all(f.code != "cross-file-taint-flow" for f in result.findings)


def test_container_callable_lookup_safe_cases(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def handler():\n"
                "    cfg = {'retries': 3, 'mode': 'safe'}\n"
                "    fns = {'a': os.system}\n"
                "    value = cfg['retries']\n"
                "    selected = cfg[input()]\n"
                "    missing = fns['missing']\n"
                "    xs = ['a', 'b']\n"
                "    first = xs[0]\n"
                "    out_of_range = xs[10]\n"
                "    return value, selected, missing, first, out_of_range\n"
            )
        },
    )
    assert result.findings == ()


def test_container_get_callable_is_documented_escape(tmp_path: Path) -> None:
    # Documented escape: callables obtained through container operations other
    # than constant-key dict / constant-index list-or-tuple subscript are not
    # resolved (for example dict.get, pop, iteration or unpacking).
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def handler():\n"
                "    fns = {'e': os.system}\n"
                "    fns.get('e')(input())\n"
                "    key, fn = next(iter(fns.items()))\n"
                "    fn(input())\n"
            )
        },
    )
    assert "taint-flow-to-shell" not in codes(result)


def test_nested_lambdas_are_analyzed(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def handler():\n"
                "    f = lambda x: (lambda y: os.system(y))(x)\n"
                "    f(input())\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert any("input()" in f.message for f in shell)
    messages = " ".join(f.message for f in shell)
    assert "tool.py:handler.<lambda>@L3:8.<lambda>@L3:" in messages
    assert "cross-file-taint-flow" not in codes(result)


def test_callable_through_parameter_or_return_is_documented_escape(tmp_path: Path) -> None:
    # Documented escape: summaries propagate taint, not callable identity, so a
    # callable passed as an argument, returned from a function, or reached by
    # iterating/unpacking a container is not resolved as a sink target.
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def apply(fn, value):\n"
                "    fn(value)\n"
                "def get_runner():\n"
                "    return os.system\n"
                "def handler():\n"
                "    apply(os.system, input())\n"
                "    get_runner()(input())\n"
                "    for fn in [os.system]:\n"
                "        fn(input())\n"
            )
        },
    )
    assert "taint-flow-to-shell" not in codes(result)


def test_cli_dataflow_json_stdout_is_ascii_safe(tmp_path: Path) -> None:
    import os
    import subprocess
    import sys

    root = tmp_path / "技能-é"
    root.mkdir()
    (root / "café.py").write_text(
        "import os\ndef handler(cmd):\n    os.system(cmd)\n", encoding="utf-8"
    )
    repo_root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root / "src") + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONIOENCODING"] = "gbk"
    completed = subprocess.run(
        [sys.executable, "-m", "agent_supply", "dataflow", str(root), "--json"],
        cwd=repo_root,
        env=env,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 1, completed.stderr.decode("ascii", errors="replace")
    stdout_text = completed.stdout.decode("ascii")
    assert "\\u00e9" in stdout_text
    payload = json.loads(stdout_text)
    assert payload["ok"] is False
    assert payload["files"] == ["café.py"]
    assert any("café.py" in f["message"] for f in payload["findings"])
    assert completed.stderr == b""


def test_conditional_else_only_binding_merges(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "tool.py": (
                "import os\n"
                "def handler(flag):\n"
                "    if flag:\n"
                "        pass\n"
                "    else:\n"
                "        other = input()\n"
                "    os.system(other)\n"
            )
        },
    )
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert {f.field for f in shell} == {"tool.py:7"}


def test_read_error_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = write_skill(tmp_path, {"bad.py": "x = 1\n", "good.py": "y = 2\n"})
    original = dataflow.Path.read_bytes

    def fake_read_bytes(self: Path) -> bytes:
        if self.name == "bad.py":
            raise OSError("boom")
        return original(self)

    monkeypatch.setattr(dataflow.Path, "read_bytes", fake_read_bytes)
    with pytest.raises(DataflowError, match=r"cannot read source bad\.py"):
        analyze_dataflow(root)


def test_symlinked_sources_are_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = write_skill(tmp_path, {"a.py": "x = 1\n", "b.py": "y = 2\n"})
    monkeypatch.setattr(dataflow.Path, "is_symlink", lambda self: self.name == "b.py")
    result = analyze_dataflow(root)
    assert result.files == ("a.py",)


def test_summary_counts_and_info_findings(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {"tool.py": ("import os\ndef handler(cmd):\n    os.system(cmd)\n    os.remove(cmd)\n")},
    )
    summary = result.summary()
    assert summary["errors"] == 1
    assert summary["warnings"] == 1
    assert len(result.errors) == 1
    info = AuditFinding("info", "dataflow-note", "note")
    synthetic = DataflowResult(findings=(info,), call_graph=CallGraph(nodes=(), edges=()), files=())
    assert synthetic.summary() == {"errors": 0, "warnings": 0, "info": 1}
    assert synthetic.ok is True
    assert synthetic.to_dict()["findings"][0]["severity"] == "info"


def test_result_and_sink_caps_are_enforced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dataflow, "_MAX_SINK_HITS", 1)
    monkeypatch.setattr(dataflow, "_MAX_RETURN_FLOWS", 1)
    lines = ["import os", "def handler():"]
    lines.extend(["    os.system(input())"] * 8)
    lines.append("    if True:")
    lines.extend(["        return input()"] * 8)
    result = analyze(tmp_path, {"tool.py": "\n".join(lines) + "\n"})
    shell = [f for f in result.findings if f.code == "taint-flow-to-shell"]
    assert len(shell) == 1


def test_cross_file_chain_through_returned_value(tmp_path: Path) -> None:
    result = analyze(
        tmp_path,
        {
            "lib.py": (
                "import os\n"
                "def sanitize(value):\n"
                "    return value\n"
                "def sink(value):\n"
                "    os.system(sanitize(value))\n"
            ),
            "main.py": ("from lib import sink\ndef handler():\n    sink(input())\n"),
        },
    )
    cross = [f for f in result.findings if f.code == "cross-file-taint-flow"]
    joined = " ".join(f.message for f in cross)
    assert "main.py:handler -> lib.py:sink -> lib.py:sanitize" in joined
    edges = {(e.caller, e.callee) for e in result.call_graph.edges}
    assert ("lib.py:sink", "lib.py:sanitize") in edges
    assert ("main.py:handler", "lib.py:sink") in edges


def test_directory_symlink_path_is_not_followed(tmp_path: Path) -> None:
    # A directory symlink is not traversed by rglob; sanity check the file list.
    root = write_skill(tmp_path, {"pkg/tool.py": "import os\ndef h(c):\n    os.system(c)\n"})
    result = analyze_dataflow(root)
    assert result.files == ("pkg/tool.py",)
    assert "taint-flow-to-shell" in codes(result)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_dataflow_and_callgraph(tmp_path: Path, capsys) -> None:
    from agent_supply.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main

    root = write_skill(
        tmp_path,
        {
            "main.py": (
                "import os\n"
                "from helpers import run\n"
                "def handler():\n"
                "    os.system(input())\n"
                "    run(input())\n"
            ),
            "helpers.py": "import os\ndef run(cmd):\n    os.system(cmd)\n",
        },
        name="cli-skill",
    )
    assert main(["dataflow", str(root)]) == EXIT_FINDINGS
    output = capsys.readouterr().out
    assert "taint-flow-to-shell" in output
    assert "Call graph: 4 node(s), 1 edge(s)" in output
    assert "Result: FAIL" in output

    assert main(["dataflow", str(root), "--call-graph"]) == EXIT_FINDINGS
    text_output = capsys.readouterr().out
    assert "main.py:handler" in text_output
    assert "helpers.py:run" in text_output

    assert main(["dataflow", str(root), "--json"]) == EXIT_FINDINGS
    payload = json.loads(capsys.readouterr().out)
    assert payload["command"] == "dataflow"
    assert payload["ok"] is False
    assert payload["exit_code"] == 1
    assert payload["summary"]["errors"] >= 2
    assert payload["summary"]["warnings"] == 0
    assert payload["call_graph"]["edges"]
    assert payload["files"] == ["helpers.py", "main.py"]

    assert main(["callgraph", str(root), "--json"]) == EXIT_OK
    graph = json.loads(capsys.readouterr().out)
    assert graph["command"] == "callgraph"
    assert {node["name"] for node in graph["nodes"]} == {
        "helpers.py:<module>",
        "helpers.py:run",
        "main.py:<module>",
        "main.py:handler",
    }
    assert graph["edges"] == [
        {
            "caller": "main.py:handler",
            "callee": "helpers.py:run",
            "file": "main.py",
            "line": 5,
        }
    ]

    assert main(["callgraph", str(root)]) == EXIT_OK
    text_graph = capsys.readouterr().out
    assert "main.py:handler" in text_graph
    assert "helpers.py:run" in text_graph

    assert main(["dataflow", str(EXAMPLES / "safe-skill")]) == EXIT_OK
    assert "Result: PASS" in capsys.readouterr().out

    assert main(["dataflow", str(tmp_path / "missing")]) == EXIT_ERROR
    assert "is not a directory" in capsys.readouterr().err
    assert main(["callgraph", str(tmp_path / "missing"), "--json"]) == EXIT_ERROR
    error_payload = json.loads(capsys.readouterr().out)
    assert error_payload["error"]["type"] == "DataflowError"

"""Static taint/dataflow analysis and cross-file call graph for skill directories.

The module parses Python source with :mod:`ast`; it never imports or executes
skill code.  It is a bounded, best-effort static analysis, not a proof:

* Every ``.py`` file below the skill directory is parsed (same skip rules and
  size/count bounds as :mod:`agent_supply.ast_audit`).
* Every function parameter is treated as a potential external entry point
  (including private helpers).  For methods the instance/class handle is not
  counted as a parameter.
* Taint is tracked as a set of ``(origin, call chain)`` pairs.  Chains, taint
  sets and sink hits are bounded; interprocedural summaries are iterated for
  at most ``_MAX_FIXPOINT_PASSES`` passes.
* Sources, sinks and propagation rules are documented in README.md.  Anything
  that is not modelled here (native extensions, reflection that cannot be
  resolved statically, encoded payloads, instance attributes, closures reading
  enclosing locals, ...) escapes the analysis.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from .models import AuditFinding

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "site-packages",
        "build",
        "dist",
    }
)
MAX_FILES = 500
MAX_FILE_BYTES = 2 * 1024 * 1024

_MAX_TAINT_FLOWS = 24
_MAX_CHAIN = 8
_MAX_SINK_HITS = 128
_MAX_RETURN_FLOWS = 24
_MAX_COLLECT_MULTIPLIER = 4
_MAX_FIXPOINT_PASSES = 8
_MAX_FINDINGS = 200

_TRY_STAR: type[ast.AST] | None = getattr(ast, "TryStar", None)


class DataflowError(ValueError):
    """Raised when a skill directory cannot be analyzed."""


# ---------------------------------------------------------------------------
# Abstract domain
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Source:
    """Where tainted data entered the skill."""

    kind: str
    file: str
    function: str
    line: int
    detail: str

    def sort_key(self) -> tuple[str, str, int, str, str]:
        return (self.file, self.function, self.line, self.kind, self.detail)


@dataclass(frozen=True)
class _Flow:
    """A taint flow: origin plus the calls it passed through after its origin."""

    source: _Source
    chain: tuple[str, ...]

    def sort_key(self) -> tuple[Any, ...]:
        return (self.source.sort_key(), self.chain)


@dataclass(frozen=True)
class _Sink:
    """A dangerous operation reached by tainted data."""

    kind: str
    name: str
    file: str
    function: str
    line: int
    col: int

    def sort_key(self) -> tuple[str, int, int, str, str]:
        return (self.file, self.line, self.col, self.kind, self.name)


@dataclass(frozen=True)
class _SinkHit:
    flow: _Flow
    sink: _Sink

    def sort_key(self) -> tuple[Any, ...]:
        return (self.flow.sort_key(), self.sink.sort_key())


@dataclass(frozen=True)
class _Signature:
    positional: tuple[str, ...] = ()
    kwonly: tuple[str, ...] = ()
    vararg: str | None = None
    kwarg: str | None = None


@dataclass
class _Summary:
    """Per-function (or module) taint summary."""

    key: str
    file: str
    name: str
    kind: str
    signature: _Signature = field(default_factory=_Signature)
    param_sources: dict[str, _Source] = field(default_factory=dict)
    sink_hits: frozenset[_SinkHit] = frozenset()
    returns: frozenset[_Flow] = frozenset()


@dataclass(frozen=True)
class _Val:
    """Abstract value: taint flows plus optional static facts."""

    taint: frozenset[_Flow] = frozenset()
    const: str | None = None
    int_const: int | None = None
    ref: str | None = None
    file_handle: bool = False
    client: str | None = None
    class_key: str | None = None
    dynamic_base: str | None = None
    dynamic_kind: str | None = None
    lambda_key: str | None = None
    lookup: tuple[tuple[str, _Val], ...] | None = None
    sequence: tuple[_Val, ...] | None = None


def _cap_chain(chain: tuple[str, ...]) -> tuple[str, ...]:
    if len(chain) > _MAX_CHAIN:
        return chain[:_MAX_CHAIN]
    return chain


def _prune_flows(flows: Iterable[_Flow], limit: int) -> frozenset[_Flow]:
    ordered = sorted(set(flows), key=_Flow.sort_key)
    return frozenset(ordered[:limit])


def _prune_hits(hits: Iterable[_SinkHit], limit: int) -> frozenset[_SinkHit]:
    ordered = sorted(set(hits), key=_SinkHit.sort_key)
    return frozenset(ordered[:limit])


def _merge_taint(*values: frozenset[_Flow]) -> frozenset[_Flow]:
    combined: set[_Flow] = set()
    for value in values:
        combined.update(value)
    return _prune_flows(combined, _MAX_TAINT_FLOWS)


def _merge_vals(first: _Val | None, second: _Val | None) -> _Val:
    if first is None:
        return second if second is not None else _Val()
    if second is None:
        return first
    return _Val(
        taint=_merge_taint(first.taint, second.taint),
        const=first.const if first.const == second.const else None,
        int_const=first.int_const if first.int_const == second.int_const else None,
        ref=first.ref if first.ref == second.ref else None,
        file_handle=first.file_handle or second.file_handle,
        client=first.client if first.client == second.client else None,
        class_key=first.class_key if first.class_key == second.class_key else None,
        dynamic_base=first.dynamic_base if first.dynamic_base == second.dynamic_base else None,
        dynamic_kind=first.dynamic_kind if first.dynamic_base == second.dynamic_base else None,
        lambda_key=first.lambda_key if first.lambda_key == second.lambda_key else None,
        lookup=first.lookup if first.lookup == second.lookup else None,
        sequence=first.sequence if first.sequence == second.sequence else None,
    )


def _merge_envs(first: dict[str, _Val], second: dict[str, _Val]) -> dict[str, _Val]:
    merged: dict[str, _Val] = {}
    for name in sorted(set(first) | set(second)):
        merged[name] = _merge_vals(first.get(name), second.get(name))
    return merged


def _merge_env_list(envs: list[dict[str, _Val]]) -> dict[str, _Val]:
    result: dict[str, _Val] = {}
    for env in envs:
        result = _merge_envs(result, env)
    return result


# ---------------------------------------------------------------------------
# Import / external-name resolution tables
# ---------------------------------------------------------------------------

_BUILTIN_REFS = frozenset({"eval", "exec", "compile", "__import__", "getattr", "open", "input"})

_IMPORT_SINKS = frozenset({"__import__", "importlib.import_module", "importlib.__import__"})
_CODE_SINKS = frozenset({"eval", "exec", "compile"})
_DESERIALIZATION_SINKS = frozenset(
    {
        "pickle.loads",
        "pickle.load",
        "marshal.loads",
        "marshal.load",
        "yaml.load",
        "yaml.load_all",
        "yaml.unsafe_load",
        "yaml.full_load",
    }
)
_YAML_LOADERS = frozenset({"yaml.load", "yaml.load_all"})
_SAFE_YAML_LOADERS = frozenset({"yaml.SafeLoader", "yaml.CSafeLoader", "SafeLoader", "CSafeLoader"})

_SHELL_ARG0 = frozenset(
    {"os.system", "os.popen", "os.startfile", "asyncio.create_subprocess_shell", "pty.spawn"}
)
_SHELL_ANY_ARG = frozenset(
    {
        "os.execl",
        "os.execle",
        "os.execlp",
        "os.execlpe",
        "os.execv",
        "os.execve",
        "os.execvp",
        "os.execvpe",
        "os.spawnl",
        "os.spawnle",
        "os.spawnlp",
        "os.spawnlpe",
        "os.spawnv",
        "os.spawnve",
        "os.spawnvp",
        "os.spawnvpe",
        "os.posix_spawn",
        "os.posix_spawnp",
        "asyncio.create_subprocess_exec",
    }
)
_SUBPROCESS_SINKS = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
    }
)
_SUBPROCESS_KEYWORDS = frozenset({"args", "executable", "shell", "env"})
_SHELL_SINKS = _SHELL_ARG0 | _SHELL_ANY_ARG | _SUBPROCESS_SINKS

_FILE_WRITE_ARGS: dict[str, tuple[int, ...]] = {
    "os.remove": (0,),
    "os.unlink": (0,),
    "os.rmdir": (0,),
    "os.removedirs": (0,),
    "os.mkdir": (0,),
    "os.makedirs": (0,),
    "os.rename": (0, 1),
    "os.replace": (0, 1),
    "os.renames": (0, 1),
    "os.chmod": (0,),
    "os.chown": (0,),
    "os.lchown": (0,),
    "os.utime": (0,),
    "os.truncate": (0,),
    "os.symlink": (1,),
    "os.link": (1,),
    "shutil.rmtree": (0,),
    "shutil.move": (0, 1),
    "shutil.copy": (1,),
    "shutil.copy2": (1,),
    "shutil.copyfile": (1,),
    "shutil.copytree": (1,),
    "shutil.copymode": (1,),
    "shutil.copystat": (1,),
}
_PATH_WRITE_METHODS = frozenset({"write_text", "write_bytes", "touch", "unlink", "mkdir", "rmdir"})
_PATH_TWO_PATH_METHODS = frozenset({"rename", "replace"})
_OPEN_SINKS = frozenset({"open", "io.open"})
_FILE_HANDLE_CALLS = frozenset({"open", "io.open", "os.fdopen"})

_NETWORK_MODULE_ROOTS = frozenset({"requests", "httpx"})
_NETWORK_CLIENT_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request"}
)
_NETWORK_ANY_METHODS = frozenset({"send", "sendall", "sendto", "sendmail", "send_message"})
_NETWORK_STATIC_SINKS = frozenset({"urllib.request.urlopen", "urllib.request.urlretrieve"})
_NETWORK_CONFIG_KEYWORDS = frozenset(
    {
        "timeout",
        "verify",
        "stream",
        "allow_redirects",
        "cert",
        "proxies",
        "trust_env",
        "follow_redirects",
        "auth",
    }
)
_CLIENT_CONSTRUCTORS: dict[str, str] = {
    "requests.Session": "requests",
    "requests.session": "requests",
    "httpx.Client": "httpx",
    "httpx.AsyncClient": "httpx",
    "aiohttp.ClientSession": "aiohttp",
    "socket.socket": "socket",
    "smtplib.SMTP": "smtplib",
    "smtplib.SMTP_SSL": "smtplib",
}
_NETWORK_SOURCE_ROOTS = frozenset({"requests", "httpx", "aiohttp"})
_NETWORK_SOURCE_CALLS = frozenset({"urllib.request.urlopen", "urllib.request.urlretrieve"})

_SENSITIVE_BASE_KINDS: dict[str, str] = {
    "builtins": "dynamic-code",
    "__builtins__": "dynamic-code",
    "importlib": "dynamic-code",
    "os": "shell",
    "posix": "shell",
    "subprocess": "shell",
    "pty": "shell",
    "asyncio": "shell",
    "shutil": "file-write",
    "pathlib": "file-write",
    "pickle": "deserialization",
    "_pickle": "deserialization",
    "marshal": "deserialization",
    "yaml": "deserialization",
    "requests": "network",
    "httpx": "network",
    "aiohttp": "network",
    "urllib": "network",
    "socket": "network",
    "smtplib": "network",
}

_SINK_FINDINGS: dict[str, tuple[str, str, str]] = {
    "dynamic-code": ("taint-flow-to-dynamic-code", "error", "dynamic code sink"),
    "deserialization": (
        "taint-flow-to-dynamic-code",
        "error",
        "unsafe deserialization sink",
    ),
    "shell": ("taint-flow-to-shell", "error", "shell sink"),
    "network": ("taint-flow-to-network", "error", "outbound network sink"),
    "file-write": ("taint-flow-to-file-write", "warning", "file write/delete sink"),
}


def _canon(name: str) -> str:
    for prefix in ("builtins.", "__builtins__."):
        if name.startswith(prefix):
            return name[len(prefix) :]
    return name


def _is_network_static_sink(name: str) -> bool:
    if name in _NETWORK_STATIC_SINKS:
        return True
    root, _, rest = name.partition(".")
    return root in _NETWORK_MODULE_ROOTS and rest in _NETWORK_CLIENT_METHODS


def _is_sink_target(name: str) -> bool:
    if (
        name in _CODE_SINKS
        or name in _IMPORT_SINKS
        or name in _SHELL_SINKS
        or name in _DESERIALIZATION_SINKS
        or name in _OPEN_SINKS
        or name in _FILE_WRITE_ARGS
        or _is_network_static_sink(name)
    ):
        return True
    return name == "open"


# ---------------------------------------------------------------------------
# Module / function model
# ---------------------------------------------------------------------------


@dataclass
class _Module:
    file: str
    name: str
    package: tuple[str, ...]
    tree: ast.Module
    module_key: str
    aliases: dict[str, str] = field(default_factory=dict)
    funcs: dict[str, str] = field(default_factory=dict)
    classes: dict[str, str] = field(default_factory=dict)
    global_env: dict[str, _Val] = field(default_factory=dict)


@dataclass
class _FuncInfo:
    key: str
    name: str
    file: str
    line: int
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda
    is_method: bool
    class_key: str | None
    signature: _Signature
    param_sources: tuple[tuple[str, _Source], ...]
    is_lambda: bool = False
    extra_aliases: dict[str, str] = field(default_factory=dict)
    extra_local_funcs: dict[str, str] = field(default_factory=dict)


@dataclass
class _Ctx:
    key: str
    file: str
    function: str
    module: _Module
    class_key: str | None
    env: dict[str, _Val]
    aliases: dict[str, str]
    local_funcs: dict[str, str]
    signature: _Signature
    sink_hits: set[_SinkHit] = field(default_factory=set)
    returns: set[_Flow] = field(default_factory=set)


def _decorator_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _decorator_name(node.func)
    return None


def _is_staticmethod(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return any(_decorator_name(decorator) == "staticmethod" for decorator in node.decorator_list)


def _build_signature(
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda, *, drop_first: bool
) -> tuple[_Signature, tuple[tuple[str, str], ...]]:
    """Return the signature and ordered ``(display, bare)`` parameter names."""

    args = node.args
    positional = [arg.arg for arg in (*args.posonlyargs, *args.args)]
    if drop_first and positional:
        positional = positional[1:]
    kwonly = [arg.arg for arg in args.kwonlyargs]
    vararg = args.vararg.arg if args.vararg is not None else None
    kwarg = args.kwarg.arg if args.kwarg is not None else None
    ordered: list[tuple[str, str]] = [(name, name) for name in positional]
    ordered.extend((name, name) for name in kwonly)
    if vararg is not None:
        ordered.append(("*" + vararg, vararg))
    if kwarg is not None:
        ordered.append(("**" + kwarg, kwarg))
    signature = _Signature(
        positional=tuple(positional),
        kwonly=tuple(kwonly),
        vararg=vararg,
        kwarg=kwarg,
    )
    return signature, tuple(ordered)


def _nested_bodies(node: ast.AST) -> list[list[ast.stmt]]:
    bodies: list[list[ast.stmt]] = []
    if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While)):
        bodies.append(node.body)
        bodies.append(node.orelse)
    elif isinstance(node, (ast.With, ast.AsyncWith)):
        bodies.append(node.body)
    elif isinstance(node, ast.Try) or (_TRY_STAR is not None and isinstance(node, _TRY_STAR)):
        try_node = node
        bodies.append(try_node.body)  # type: ignore[attr-defined]
        bodies.extend(handler.body for handler in try_node.handlers)  # type: ignore[attr-defined]
        bodies.append(try_node.orelse)  # type: ignore[attr-defined]
        bodies.append(try_node.finalbody)  # type: ignore[attr-defined]
    elif isinstance(node, ast.Match):
        bodies.extend(case.body for case in node.cases)
    return bodies


def _iter_scope_statements(statements: Iterable[ast.stmt]) -> Iterator[ast.stmt]:
    """Yield statements in a scope, descending into blocks but not defs/classes."""

    for statement in statements:
        yield statement
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for body in _nested_bodies(statement):
            yield from _iter_scope_statements(body)


def _collect_imports(statements: Iterable[ast.stmt], package: tuple[str, ...]) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in _iter_scope_statements(statements):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    root = alias.name.split(".")[0]
                    aliases[root] = root
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                keep = len(package) - (node.level - 1)
                if keep < 0:
                    continue
                parts = list(package[:keep])
                if node.module:
                    parts.extend(node.module.split("."))
            else:
                parts = node.module.split(".") if node.module else []
            base = ".".join(parts)
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                aliases[local] = f"{base}.{alias.name}" if base else alias.name
    return aliases


def _iter_source_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*.py")):
        if path.is_symlink():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_file():
            files.append(path)
    return files


# ---------------------------------------------------------------------------
# Call graph / public result models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CallGraphNode:
    """One function, method or module node in the local call graph."""

    name: str
    file: str
    line: int
    kind: str
    callees: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "file": self.file,
            "line": self.line,
            "kind": self.kind,
            "callees": list(self.callees),
        }


@dataclass(frozen=True)
class CallGraphEdge:
    """A resolved call from one local function/module to another."""

    caller: str
    callee: str
    file: str
    line: int

    def to_dict(self) -> dict[str, Any]:
        return {"caller": self.caller, "callee": self.callee, "file": self.file, "line": self.line}


@dataclass(frozen=True)
class CallGraph:
    """Deterministic local call graph (functions, methods and module bodies)."""

    nodes: tuple[CallGraphNode, ...]
    edges: tuple[CallGraphEdge, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [node.to_dict() for node in self.nodes],
            "edges": [edge.to_dict() for edge in self.edges],
        }


@dataclass(frozen=True)
class DataflowResult:
    """Result of :func:`analyze_dataflow`."""

    findings: tuple[AuditFinding, ...]
    call_graph: CallGraph
    files: tuple[str, ...]

    @property
    def errors(self) -> tuple[AuditFinding, ...]:
        return tuple(finding for finding in self.findings if finding.severity == "error")

    @property
    def ok(self) -> bool:
        return not self.errors

    def summary(self) -> dict[str, int]:
        counts = {"errors": 0, "warnings": 0, "info": 0}
        for finding in self.findings:
            if finding.severity == "error":
                counts["errors"] += 1
            elif finding.severity == "warning":
                counts["warnings"] += 1
            else:
                counts["info"] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "summary": self.summary(),
            "findings": [finding.to_dict() for finding in self.findings],
            "call_graph": self.call_graph.to_dict(),
            "files": list(self.files),
        }


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------


class _Analyzer:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.modules: list[_Module] = []
        self.modules_by_name: dict[str, _Module] = {}
        self.modules_by_file: dict[str, _Module] = {}
        self.functions: dict[str, _FuncInfo] = {}
        self.class_methods: dict[str, dict[str, str]] = {}
        self.summaries: dict[str, _Summary] = {}
        self.edges: set[CallGraphEdge] = set()
        self.warnings: dict[tuple[str, int, int, str], AuditFinding] = {}

    # -- loading ---------------------------------------------------------

    def load(self) -> None:
        paths = _iter_source_files(self.root)
        if len(paths) > MAX_FILES:
            raise DataflowError(f"too many Python source files (max {MAX_FILES})")
        for path in paths:
            relative = path.relative_to(self.root).as_posix()
            try:
                raw = path.read_bytes()
            except OSError as exc:
                raise DataflowError(f"cannot read source {relative}: {exc}") from exc
            if len(raw) > MAX_FILE_BYTES:
                raise DataflowError(f"source file is too large to analyze: {relative}")
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                raise DataflowError(f"source is not valid UTF-8: {relative}") from exc
            try:
                tree = ast.parse(text, filename=relative)
            except SyntaxError as exc:
                raise DataflowError(f"cannot parse {relative}:{exc.lineno}: {exc.msg}") from exc
            stem = relative[:-3].replace("/", ".")
            is_package_module = relative.endswith("__init__.py")
            if is_package_module:
                name = stem[: -len("__init__")].rstrip(".")
                package = tuple(name.split(".")) if name else ()
            else:
                name = stem
                package = tuple(name.split(".")[:-1])
            module = _Module(
                file=relative,
                name=name,
                package=package,
                tree=tree,
                module_key=f"{relative}:<module>",
            )
            module.aliases = _collect_imports(tree.body, package)
            self.modules.append(module)
            self.modules_by_file[relative] = module
            self.modules_by_name.setdefault(name, module)
            self._collect_defs(module, tree.body, "", None, False)

    def _collect_defs(
        self,
        module: _Module,
        body: Iterable[ast.stmt],
        prefix: str,
        enclosing_class: str | None,
        direct_in_class: bool,
    ) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualname = prefix + node.name
                key = f"{module.file}:{qualname}"
                is_method = direct_in_class and not _is_staticmethod(node)
                signature, ordered = _build_signature(node, drop_first=is_method)
                param_sources = tuple(
                    (
                        display,
                        _Source(
                            kind="parameter",
                            file=module.file,
                            function=key,
                            line=node.lineno,
                            detail=display,
                        ),
                    )
                    for display, _bare in ordered
                )
                info = _FuncInfo(
                    key=key,
                    name=qualname,
                    file=module.file,
                    line=node.lineno,
                    node=node,
                    is_method=is_method,
                    class_key=enclosing_class,
                    signature=signature,
                    param_sources=param_sources,
                )
                self.functions[key] = info
                if direct_in_class and enclosing_class is not None and prefix:
                    self.class_methods.setdefault(enclosing_class, {})[node.name] = key
                elif not prefix:
                    module.funcs[node.name] = key
                self._collect_defs(module, node.body, qualname + ".", enclosing_class, False)
            elif isinstance(node, ast.ClassDef):
                class_key = f"{module.file}:{prefix}{node.name}"
                self.class_methods.setdefault(class_key, {})
                if not prefix:
                    module.classes[node.name] = class_key
                self._collect_defs(module, node.body, f"{prefix}{node.name}.", class_key, True)
            else:
                for nested in _nested_bodies(node):
                    self._collect_defs(module, nested, prefix, enclosing_class, direct_in_class)

    # -- fixpoint --------------------------------------------------------

    def run(self) -> None:
        ordered_modules = sorted(self.modules, key=lambda module: module.file)
        for iteration in range(_MAX_FIXPOINT_PASSES):
            changed = False
            for module in ordered_modules:
                summary = self._analyze_module(module)
                changed = self._store(summary) or changed
            # Lambdas are discovered while expressions are evaluated; recompute
            # the key set every pass so new lambdas are picked up next pass.
            for key in sorted(self.functions):
                summary = self._analyze_function(self.functions[key])
                changed = self._store(summary) or changed
            if not changed and iteration > 0:
                break

    def _store(self, summary: _Summary) -> bool:
        previous = self.summaries.get(summary.key)
        self.summaries[summary.key] = summary
        if previous is None:
            return True
        return previous.sink_hits != summary.sink_hits or previous.returns != summary.returns

    def _analyze_module(self, module: _Module) -> _Summary:
        module.global_env = {}
        summary = _Summary(
            key=module.module_key,
            file=module.file,
            name="<module>",
            kind="module",
            signature=_Signature(),
            param_sources={},
        )
        ctx = _Ctx(
            key=summary.key,
            file=module.file,
            function="<module>",
            module=module,
            class_key=None,
            env=module.global_env,
            aliases=dict(module.aliases),
            local_funcs={},
            signature=summary.signature,
        )
        self._exec_block(module.tree.body, ctx)
        module.global_env = ctx.env
        return self._finish(summary, ctx)

    def _analyze_function(self, info: _FuncInfo) -> _Summary:
        module = self.modules_by_file[info.file]
        summary = _Summary(
            key=info.key,
            file=info.file,
            name=info.name,
            kind="method" if info.is_method else "function",
            signature=info.signature,
            param_sources=dict(info.param_sources),
        )
        if info.is_lambda:
            if not isinstance(info.node, ast.Lambda):
                raise DataflowError(
                    f"internal error: lambda info without a Lambda node: {info.key}"
                )
            aliases = dict(module.aliases)
            aliases.update(info.extra_aliases)
            ctx = _Ctx(
                key=summary.key,
                file=info.file,
                function=info.name,
                module=module,
                class_key=info.class_key,
                env={},
                aliases=aliases,
                local_funcs=dict(info.extra_local_funcs),
                signature=summary.signature,
            )
            for display, source in summary.param_sources.items():
                bare = display.lstrip("*")
                ctx.env[bare] = _Val(taint=frozenset({_Flow(source, ())}))
            value = self._eval_expr(info.node.body, ctx)
            for flow in value.taint:
                self._add_return(ctx, flow)
            return self._finish(summary, ctx)
        if not isinstance(info.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            raise DataflowError(f"internal error: function info without a def node: {info.key}")
        local_aliases = _collect_imports(info.node.body, module.package)
        aliases = dict(module.aliases)
        aliases.update(local_aliases)
        ctx = _Ctx(
            key=summary.key,
            file=info.file,
            function=info.name,
            module=module,
            class_key=info.class_key,
            env={},
            aliases=aliases,
            local_funcs={},
            signature=summary.signature,
        )
        for display, source in summary.param_sources.items():
            bare = display.lstrip("*")
            ctx.env[bare] = _Val(taint=frozenset({_Flow(source, ())}))
        self._exec_block(info.node.body, ctx)
        return self._finish(summary, ctx)

    def _finish(self, summary: _Summary, ctx: _Ctx) -> _Summary:
        summary.sink_hits = _prune_hits(ctx.sink_hits, _MAX_SINK_HITS)
        summary.returns = _prune_flows(ctx.returns, _MAX_RETURN_FLOWS)
        return summary

    # -- recording -------------------------------------------------------

    def _add_sink_hit(self, ctx: _Ctx, flow: _Flow, sink: _Sink) -> None:
        if len(ctx.sink_hits) >= _MAX_SINK_HITS * _MAX_COLLECT_MULTIPLIER:
            return
        ctx.sink_hits.add(_SinkHit(_Flow(flow.source, _cap_chain(flow.chain)), sink))

    def _add_return(self, ctx: _Ctx, flow: _Flow) -> None:
        if len(ctx.returns) >= _MAX_RETURN_FLOWS * _MAX_COLLECT_MULTIPLIER:
            return
        ctx.returns.add(_Flow(flow.source, _cap_chain(flow.chain)))

    def _record_sink_values(
        self,
        ctx: _Ctx,
        node: ast.AST,
        kind: str,
        name: str,
        values: Iterable[_Val | None],
    ) -> None:
        flows: set[_Flow] = set()
        for value in values:
            if value is not None:
                flows.update(value.taint)
        if not flows:
            return
        sink = _Sink(
            kind=kind,
            name=name,
            file=ctx.file,
            function=ctx.function,
            line=getattr(node, "lineno", 1),
            col=getattr(node, "col_offset", 0),
        )
        for flow in _prune_flows(flows, _MAX_TAINT_FLOWS):
            self._add_sink_hit(ctx, flow, sink)

    def _add_warning(self, ctx: _Ctx, node: ast.AST, message: str) -> None:
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        key = (ctx.file, line, col, message)
        if key in self.warnings:
            return
        self.warnings[key] = AuditFinding(
            "warning",
            "dynamic-code-execution",
            f"{message} in {ctx.file}:{line}",
            f"{ctx.file}:{line}",
        )

    def _record_edge(self, ctx: _Ctx, callee_key: str, node: ast.AST) -> None:
        self.edges.add(
            CallGraphEdge(
                caller=ctx.key,
                callee=callee_key,
                file=ctx.file,
                line=getattr(node, "lineno", 1),
            )
        )

    # -- name resolution -------------------------------------------------

    def _raw_dotted(self, node: ast.expr, ctx: _Ctx) -> str | None:
        if isinstance(node, ast.Name):
            if node.id in ctx.env:
                return ctx.env[node.id].ref
            if node.id in ctx.aliases:
                return ctx.aliases[node.id]
            global_value = ctx.module.global_env.get(node.id)
            if global_value is not None and global_value.ref is not None:
                return global_value.ref
            if node.id in ctx.module.classes:
                return node.id
            return None
        if isinstance(node, ast.Attribute):
            base = self._raw_dotted(node.value, ctx)
            return f"{base}.{node.attr}" if base else None
        return None

    def _resolve_class(self, target: str | None, ctx: _Ctx) -> str | None:
        if not target:
            return None
        if "." not in target:
            if target in ctx.module.classes:
                return ctx.module.classes[target]
            return None
        module_name, _, class_name = target.rpartition(".")
        module = self.modules_by_name.get(module_name)
        if module is not None:
            return module.classes.get(class_name)
        return None

    def _resolve_module_member(self, target: str) -> str | None:
        parts = target.split(".")
        for index in range(len(parts) - 1, 0, -1):
            module = self.modules_by_name.get(".".join(parts[:index]))
            if module is None:
                continue
            member = ".".join(parts[index:])
            return module.funcs.get(member)
        return None

    def _resolve_local_callee(
        self,
        node: ast.Call,
        ctx: _Ctx,
        recv: _Val | None,
        fval: _Val,
    ) -> tuple[str, str] | None:
        func = node.func
        if isinstance(func, ast.Attribute) and recv is not None:
            if recv.class_key is not None:
                method = self.class_methods.get(recv.class_key, {}).get(func.attr)
                if method is not None:
                    return ("function", method)
            base_name = self._raw_dotted(func.value, ctx)
            class_key = self._resolve_class(base_name, ctx)
            if class_key is not None:
                method = self.class_methods.get(class_key, {}).get(func.attr)
                if method is not None:
                    return ("function", method)
        if isinstance(func, ast.Name) and func.id not in ctx.env:
            name = func.id
            if name in ctx.local_funcs:
                return ("function", ctx.local_funcs[name])
            if name not in ctx.aliases:
                if name in ctx.module.funcs:
                    return ("function", ctx.module.funcs[name])
                class_key = ctx.module.classes.get(name)
                if class_key is not None:
                    return ("class", class_key)
        if fval.lambda_key is not None:
            return ("function", fval.lambda_key)
        target = fval.ref
        if target:
            class_key = self._resolve_class(target, ctx)
            if class_key is not None:
                return ("class", class_key)
            member = self._resolve_module_member(target)
            if member is not None:
                return ("function", member)
        return None

    # -- statements ------------------------------------------------------

    def _exec_block(self, statements: Iterable[ast.stmt], ctx: _Ctx) -> None:
        for statement in statements:
            self._exec_stmt(statement, ctx)

    def _exec_stmt(self, node: ast.stmt, ctx: _Ctx) -> None:
        if isinstance(node, ast.Expr):
            self._eval_expr(node.value, ctx)
        elif isinstance(node, ast.Assign):
            self._exec_assign(node, ctx)
        elif isinstance(node, ast.AnnAssign):
            if node.value is not None:
                self._exec_assign_value(node.target, node.value, ctx)
        elif isinstance(node, ast.AugAssign):
            value = self._eval_expr(node.value, ctx)
            if isinstance(node.target, ast.Name):
                previous = ctx.env.get(node.target.id)
                merged = _merge_vals(previous, value)
                ctx.env[node.target.id] = _Val(taint=merged.taint, const=None, ref=merged.ref)
            else:
                self._exec_expr_side_effects(node.target, ctx)
        elif isinstance(node, ast.Return):
            if node.value is not None:
                value = self._eval_expr(node.value, ctx)
                for flow in value.taint:
                    self._add_return(ctx, flow)
        elif isinstance(node, ast.If):
            self._exec_if(node, ctx)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self._exec_for(node, ctx)
        elif isinstance(node, ast.While):
            self._exec_while(node, ctx)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                value = self._eval_expr(item.context_expr, ctx)
                if item.optional_vars is not None:
                    self._bind_target(item.optional_vars, value, ctx)
            self._exec_block(node.body, ctx)
        elif isinstance(node, ast.Try) or (_TRY_STAR is not None and isinstance(node, _TRY_STAR)):
            self._exec_try(node, ctx)
        elif isinstance(node, ast.Match):
            self._eval_expr(node.subject, ctx)
            entry = dict(ctx.env)
            results: list[dict[str, _Val]] = []
            for case in node.cases:
                ctx.env = dict(entry)
                if case.guard is not None:
                    self._eval_expr(case.guard, ctx)
                self._exec_block(case.body, ctx)
                results.append(ctx.env)
            ctx.env = _merge_env_list(results) if results else entry
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._exec_nested_def(node, ctx)
        elif isinstance(node, ast.ClassDef):
            for decorator in node.decorator_list:
                self._eval_expr(decorator, ctx)
            for base in node.bases:
                self._eval_expr(base, ctx)
        elif isinstance(node, ast.Raise):
            if node.exc is not None:
                self._eval_expr(node.exc, ctx)
            if node.cause is not None:
                self._eval_expr(node.cause, ctx)
        elif isinstance(node, ast.Assert):
            self._eval_expr(node.test, ctx)
            if node.msg is not None:
                self._eval_expr(node.msg, ctx)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                self._exec_expr_side_effects(target, ctx)

    def _exec_expr_side_effects(self, node: ast.expr, ctx: _Ctx) -> None:
        if isinstance(node, ast.Name):
            return
        if isinstance(node, ast.Attribute):
            self._eval_expr(node.value, ctx)
            return
        if isinstance(node, ast.Subscript):
            self._eval_expr(node.value, ctx)
            self._eval_expr(node.slice, ctx)
            return
        self._eval_expr(node, ctx)

    def _exec_nested_def(self, node: ast.FunctionDef | ast.AsyncFunctionDef, ctx: _Ctx) -> None:
        for decorator in node.decorator_list:
            self._eval_expr(decorator, ctx)
        for default in (*node.args.defaults, *[d for d in node.args.kw_defaults if d is not None]):
            self._eval_expr(default, ctx)
        if ctx.key.endswith(":<module>"):
            return
        key = f"{ctx.file}:{ctx.function}.{node.name}"
        if key in self.functions:
            ctx.local_funcs[node.name] = key

    def _exec_assign(self, node: ast.Assign, ctx: _Ctx) -> None:
        if len(node.targets) == 1:
            self._exec_assign_value(node.targets[0], node.value, ctx)
            return
        value = self._eval_expr(node.value, ctx)
        for target in node.targets:
            self._bind_target(target, value, ctx)

    def _exec_assign_value(self, target: ast.expr, value_node: ast.expr, ctx: _Ctx) -> None:
        if (
            isinstance(target, (ast.Tuple, ast.List))
            and isinstance(value_node, (ast.Tuple, ast.List))
            and len(target.elts) == len(value_node.elts)
            and not any(isinstance(element, ast.Starred) for element in target.elts)
        ):
            for element, value_element in zip(target.elts, value_node.elts, strict=True):
                self._exec_assign_value(element, value_element, ctx)
            return
        value = self._eval_expr(value_node, ctx)
        self._bind_target(target, value, ctx)

    def _bind_target(self, target: ast.expr, value: _Val, ctx: _Ctx) -> None:
        if isinstance(target, ast.Name):
            ctx.env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._bind_target(element, value, ctx)
        elif isinstance(target, ast.Starred):
            self._bind_target(target.value, value, ctx)
        elif isinstance(target, ast.Attribute):
            self._eval_expr(target.value, ctx)
        elif isinstance(target, ast.Subscript):
            self._eval_expr(target.value, ctx)
            self._eval_expr(target.slice, ctx)

    def _exec_if(self, node: ast.If, ctx: _Ctx) -> None:
        self._eval_expr(node.test, ctx)
        entry = dict(ctx.env)
        ctx.env = dict(entry)
        self._exec_block(node.body, ctx)
        after_body = ctx.env
        ctx.env = dict(entry)
        self._exec_block(node.orelse, ctx)
        after_else = ctx.env
        ctx.env = _merge_envs(after_body, after_else)

    def _iterated_value(self, iterator: _Val, iter_node: ast.expr, ctx: _Ctx) -> _Val:
        if not iterator.file_handle:
            return iterator
        source = _Source(
            kind="file_read",
            file=ctx.file,
            function=ctx.key,
            line=getattr(iter_node, "lineno", 1),
            detail="open() iteration",
        )
        taint = _merge_taint(iterator.taint, frozenset({_Flow(source, ())}))
        return _Val(taint=taint)

    def _exec_for(self, node: ast.For | ast.AsyncFor, ctx: _Ctx) -> None:
        entry = dict(ctx.env)
        iterator = self._eval_expr(node.iter, ctx)
        item = self._iterated_value(iterator, node.iter, ctx)
        for _ in range(2):
            self._bind_target(node.target, item, ctx)
            self._exec_block(node.body, ctx)
        ctx.env = _merge_envs(entry, ctx.env)
        if node.orelse:
            self._exec_block(node.orelse, ctx)

    def _exec_while(self, node: ast.While, ctx: _Ctx) -> None:
        entry = dict(ctx.env)
        for _ in range(2):
            self._eval_expr(node.test, ctx)
            self._exec_block(node.body, ctx)
        ctx.env = _merge_envs(entry, ctx.env)
        if node.orelse:
            self._exec_block(node.orelse, ctx)

    def _exec_try(self, node: ast.AST, ctx: _Ctx) -> None:
        entry = dict(ctx.env)
        self._exec_block(node.body, ctx)  # type: ignore[attr-defined]
        results = [ctx.env]
        for handler in node.handlers:  # type: ignore[attr-defined]
            ctx.env = dict(entry)
            if handler.type is not None:
                self._eval_expr(handler.type, ctx)
            if handler.name:
                ctx.env[handler.name] = _Val()
            self._exec_block(handler.body, ctx)
            results.append(ctx.env)
        ctx.env = _merge_env_list(results)
        orelse = node.orelse  # type: ignore[attr-defined]
        if orelse:
            self._exec_block(orelse, ctx)
        finalbody = node.finalbody  # type: ignore[attr-defined]
        if finalbody:
            self._exec_block(finalbody, ctx)

    # -- expressions -----------------------------------------------------

    def _eval_expr(self, node: ast.expr, ctx: _Ctx) -> _Val:
        if isinstance(node, ast.Constant):
            return _Val(
                const=node.value if isinstance(node.value, str) else None,
                int_const=(
                    node.value
                    if isinstance(node.value, int) and not isinstance(node.value, bool)
                    else None
                ),
            )
        if isinstance(node, ast.Name):
            return self._eval_name(node, ctx)
        if isinstance(node, ast.Attribute):
            recv = self._eval_expr(node.value, ctx)
            return self._attribute_value(node.attr, recv, ctx, node)
        if isinstance(node, ast.Subscript):
            container = self._eval_expr(node.value, ctx)
            key_value = self._eval_expr(node.slice, ctx)
            resolved = self._resolve_subscript(container, key_value)
            if resolved is not None:
                return resolved
            return _Val(taint=container.taint)
        if isinstance(node, ast.Slice):
            slice_values: list[_Val] = []
            for part in (node.lower, node.upper, node.step):
                if part is not None:
                    slice_values.append(self._eval_expr(part, ctx))
            return _Val(taint=self._union_val_taint(slice_values))
        if isinstance(node, ast.BinOp):
            left = self._eval_expr(node.left, ctx)
            right = self._eval_expr(node.right, ctx)
            taint = self._union_val_taint([left, right])
            const = self._fold_binop(node.op, left.const, right.const)
            return _Val(taint=taint, const=const)
        if isinstance(node, ast.UnaryOp):
            operand = self._eval_expr(node.operand, ctx)
            int_const: int | None = None
            if isinstance(node.op, ast.USub) and operand.int_const is not None:
                int_const = -operand.int_const
            elif isinstance(node.op, ast.UAdd):
                int_const = operand.int_const
            return _Val(taint=operand.taint, int_const=int_const)
        if isinstance(node, ast.BoolOp):
            values = [self._eval_expr(value, ctx) for value in node.values]
            taint = self._union_val_taint(values)
            constants = [value.const for value in values]
            const = (
                constants[0] if constants and all(c == constants[0] for c in constants) else None
            )
            return _Val(taint=taint, const=const)
        if isinstance(node, ast.Compare):
            values = [self._eval_expr(node.left, ctx)]
            values.extend(self._eval_expr(comparator, ctx) for comparator in node.comparators)
            return _Val(taint=self._union_val_taint(values))
        if isinstance(node, ast.IfExp):
            self._eval_expr(node.test, ctx)
            body = self._eval_expr(node.body, ctx)
            orelse = self._eval_expr(node.orelse, ctx)
            return _Val(
                taint=self._union_val_taint([body, orelse]),
                const=body.const if body.const == orelse.const else None,
            )
        if isinstance(node, ast.JoinedStr):
            text_parts: list[str] = []
            taints: list[frozenset[_Flow]] = []
            const_ok = True
            for value in node.values:
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    text_parts.append(value.value)
                    continue
                if isinstance(value, ast.FormattedValue):
                    inner = self._eval_expr(value.value, ctx)
                    taints.append(inner.taint)
                    if (
                        value.format_spec is not None
                        or value.conversion not in (-1, 115)
                        or inner.const is None
                    ):
                        const_ok = False
                    else:
                        text_parts.append(inner.const)
                    continue
                const_ok = False
            return _Val(
                taint=self._union_val_taint_from(taints),
                const="".join(text_parts) if const_ok else None,
            )
        if isinstance(node, ast.Call):
            return self._eval_call(node, ctx)
        if isinstance(node, ast.Lambda):
            return self._eval_lambda(node, ctx)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            values = [self._eval_expr(element, ctx) for element in node.elts]
            sequence: tuple[_Val, ...] | None = None
            if isinstance(node, (ast.List, ast.Tuple)) and not any(
                isinstance(element, ast.Starred) for element in node.elts
            ):
                sequence = tuple(values)
            return _Val(taint=self._union_val_taint(values), sequence=sequence)
        if isinstance(node, ast.Dict):
            values = []
            lookup: list[tuple[str, _Val]] = []
            for key, value in zip(node.keys, node.values, strict=True):
                if key is not None:
                    key_value = self._eval_expr(key, ctx)
                    values.append(key_value)
                    value_value = self._eval_expr(value, ctx)
                    values.append(value_value)
                    if key_value.const is not None:
                        lookup.append((key_value.const, value_value))
                else:
                    values.append(self._eval_expr(value, ctx))
            return _Val(
                taint=self._union_val_taint(values),
                lookup=tuple(lookup) if lookup else None,
            )
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._eval_comprehension(node, ctx)
        if isinstance(node, ast.DictComp):
            return self._eval_comprehension(node, ctx)
        if isinstance(node, ast.Starred):
            return self._eval_expr(node.value, ctx)
        if isinstance(node, ast.Await):
            return self._eval_expr(node.value, ctx)
        if isinstance(node, ast.NamedExpr):
            named_value = self._eval_expr(node.value, ctx)
            self._bind_target(node.target, named_value, ctx)
            return named_value
        if isinstance(node, ast.Yield):
            item = self._eval_expr(node.value, ctx) if node.value is not None else _Val()
            # Conservative generator approximation: yielded values are merged
            # into this function's return summary (no separate generator-object
            # state). Callers therefore see taint from any yield of the callee.
            for flow in item.taint:
                self._add_return(ctx, flow)
            return item
        if isinstance(node, ast.YieldFrom):
            delegated = self._eval_expr(node.value, ctx)
            for flow in delegated.taint:
                self._add_return(ctx, flow)
            return delegated
        return _Val()

    def _eval_lambda(self, node: ast.Lambda, ctx: _Ctx) -> _Val:
        for default in (
            *node.args.defaults,
            *[item for item in node.args.kw_defaults if item is not None],
        ):
            self._eval_expr(default, ctx)
        name = f"{ctx.function}.<lambda>@L{node.lineno}:{node.col_offset}"
        key = f"{ctx.file}:{name}"
        if key not in self.functions:
            signature, ordered = _build_signature(node, drop_first=False)
            param_sources = tuple(
                (
                    display,
                    _Source(
                        kind="parameter",
                        file=ctx.file,
                        function=key,
                        line=node.lineno,
                        detail=display,
                    ),
                )
                for display, _bare in ordered
            )
            self.functions[key] = _FuncInfo(
                key=key,
                name=name,
                file=ctx.file,
                line=node.lineno,
                node=node,
                is_method=False,
                class_key=ctx.class_key,
                signature=signature,
                param_sources=param_sources,
                is_lambda=True,
                extra_aliases=dict(ctx.aliases),
                extra_local_funcs=dict(ctx.local_funcs),
            )
        return _Val(lambda_key=key)

    @staticmethod
    def _resolve_subscript(container: _Val, key_value: _Val) -> _Val | None:
        if container.lookup is not None and key_value.const is not None:
            for name, value in container.lookup:
                if name == key_value.const:
                    return replace(value, taint=_merge_taint(value.taint, container.taint))
            return None
        if container.sequence is not None and key_value.int_const is not None:
            index = key_value.int_const
            length = len(container.sequence)
            if -length <= index < length:
                element = container.sequence[index]
                return replace(element, taint=_merge_taint(element.taint, container.taint))
            return None
        return None

    def _union_val_taint(self, values: Iterable[_Val]) -> frozenset[_Flow]:
        combined: set[_Flow] = set()
        for value in values:
            combined.update(value.taint)
        return _prune_flows(combined, _MAX_TAINT_FLOWS)

    def _union_val_taint_from(self, values: Iterable[frozenset[_Flow]]) -> frozenset[_Flow]:
        combined: set[_Flow] = set()
        for value in values:
            combined.update(value)
        return _prune_flows(combined, _MAX_TAINT_FLOWS)

    def _fold_binop(self, op: ast.operator, left: str | None, right: str | None) -> str | None:
        if left is None or right is None:
            return None
        if isinstance(op, ast.Add):
            return left + right
        if isinstance(op, ast.Mod):
            try:
                folded = left % right
            except (TypeError, ValueError):
                return None
            return folded if isinstance(folded, str) else None
        return None

    def _eval_name(self, node: ast.Name, ctx: _Ctx) -> _Val:
        name = node.id
        if name in ctx.env:
            return ctx.env[name]
        if name in ("self", "cls") and ctx.class_key is not None:
            return _Val(class_key=ctx.class_key)
        if name in ctx.aliases:
            return self._with_ref_sources(ctx.aliases[name], ctx, node)
        global_value = ctx.module.global_env.get(name)
        if global_value is not None:
            return global_value
        if name in _BUILTIN_REFS:
            return _Val(ref=f"builtins.{name}")
        return _Val()

    def _with_ref_sources(self, ref: str, ctx: _Ctx, node: ast.AST) -> _Val:
        line = getattr(node, "lineno", 1)
        taint: set[_Flow] = set()
        if ref in {"os.environ", "os.environb"}:
            taint.add(_Flow(_Source("env", ctx.file, ctx.key, line, ref), ()))
        elif ref == "sys.stdin":
            taint.add(_Flow(_Source("stdin", ctx.file, ctx.key, line, "sys.stdin"), ()))
        return _Val(taint=_prune_flows(taint, _MAX_TAINT_FLOWS), ref=ref)

    def _attribute_value(self, attr: str, recv: _Val, ctx: _Ctx, node: ast.AST) -> _Val:
        ref = f"{recv.ref}.{attr}" if recv.ref else None
        taint: set[_Flow] = set(recv.taint)
        line = getattr(node, "lineno", 1)
        if ref in {"os.environ", "os.environb"}:
            taint.add(_Flow(_Source("env", ctx.file, ctx.key, line, ref), ()))
        elif ref == "sys.stdin":
            taint.add(_Flow(_Source("stdin", ctx.file, ctx.key, line, "sys.stdin"), ()))
        return _Val(taint=_prune_flows(taint, _MAX_TAINT_FLOWS), ref=ref)

    def _eval_comprehension(
        self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp, ctx: _Ctx
    ) -> _Val:
        saved = dict(ctx.env)
        for generator in node.generators:
            iterator = self._eval_expr(generator.iter, ctx)
            item = self._iterated_value(iterator, generator.iter, ctx)
            self._bind_target(generator.target, item, ctx)
            for condition in generator.ifs:
                self._eval_expr(condition, ctx)
        if isinstance(node, ast.DictComp):
            key_value = self._eval_expr(node.key, ctx)
            value = self._eval_expr(node.value, ctx)
            result = _Val(taint=self._union_val_taint([key_value, value]))
        else:
            element = self._eval_expr(node.elt, ctx)
            result = _Val(taint=element.taint)
        ctx.env = saved
        return result

    # -- calls -----------------------------------------------------------

    def _bind_args(
        self,
        signature: _Signature,
        args: list[_Val],
        kwargs: dict[str, _Val],
        star_args: list[_Val],
        star_kwargs: list[_Val],
    ) -> dict[str, frozenset[_Flow]]:
        bound: dict[str, set[_Flow]] = {}

        def add(name: str, flows: frozenset[_Flow]) -> None:
            bound.setdefault(name, set()).update(flows)

        for index, value in enumerate(args):
            if index < len(signature.positional):
                add(signature.positional[index], value.taint)
            elif signature.vararg is not None:
                add("*" + signature.vararg, value.taint)
        if star_args:
            targets: list[str]
            if signature.vararg is not None:
                targets = ["*" + signature.vararg]
            else:
                targets = list(signature.positional) + list(signature.kwonly)
            for value in star_args:
                for name in targets:
                    add(name, value.taint)
        known = set(signature.positional) | set(signature.kwonly)
        for name, value in kwargs.items():
            if name in known:
                add(name, value.taint)
            elif signature.kwarg is not None:
                add("**" + signature.kwarg, value.taint)
        if star_kwargs:
            if signature.kwarg is not None:
                for value in star_kwargs:
                    add("**" + signature.kwarg, value.taint)
            else:
                for value in star_kwargs:
                    for name in (*signature.positional, *signature.kwonly):
                        add(name, value.taint)
        return {name: _prune_flows(flows, _MAX_TAINT_FLOWS) for name, flows in bound.items()}

    @staticmethod
    def _param_name(summary: _Summary, source: _Source) -> str | None:
        if source.kind != "parameter" or source.function != summary.key:
            return None
        for name, candidate in summary.param_sources.items():
            if candidate == source:
                return name
        return None

    def _eval_call(self, node: ast.Call, ctx: _Ctx) -> _Val:
        func = node.func
        recv: _Val | None = None
        if isinstance(func, ast.Attribute):
            recv = self._eval_expr(func.value, ctx)
            fval = self._attribute_value(func.attr, recv, ctx, func)
        else:
            fval = self._eval_expr(func, ctx)
        args: list[_Val] = []
        star_args: list[_Val] = []
        for argument in node.args:
            if isinstance(argument, ast.Starred):
                star_args.append(self._eval_expr(argument.value, ctx))
            else:
                args.append(self._eval_expr(argument, ctx))
        kwargs: dict[str, _Val] = {}
        star_kwargs: list[_Val] = []
        for keyword in node.keywords:
            value = self._eval_expr(keyword.value, ctx)
            if keyword.arg is None:
                star_kwargs.append(value)
            else:
                kwargs[keyword.arg] = value
        all_values: list[_Val] = [fval]
        if recv is not None:
            all_values.append(recv)
        all_values.extend(args)
        all_values.extend(kwargs.values())
        all_values.extend(star_args)
        all_values.extend(star_kwargs)
        base_taint = self._union_val_taint(all_values)

        local = self._resolve_local_callee(node, ctx, recv, fval)
        if local is not None:
            kind, key = local
            if kind == "class":
                return _Val(class_key=key)
            self._record_edge(ctx, key, node)
            callee = self.summaries.get(key)
            if callee is None:
                return _Val()
            bindings = self._bind_args(callee.signature, args, kwargs, star_args, star_kwargs)
            returned: set[_Flow] = set()
            for hit in callee.sink_hits:
                param = self._param_name(callee, hit.flow.source)
                if param is None:
                    continue
                for argument_flow in bindings.get(param, frozenset()):
                    self._add_sink_hit(
                        ctx,
                        _Flow(
                            argument_flow.source,
                            (*argument_flow.chain, callee.key, *hit.flow.chain),
                        ),
                        hit.sink,
                    )
            for flow in callee.returns:
                param = self._param_name(callee, flow.source)
                if param is not None:
                    for argument_flow in bindings.get(param, frozenset()):
                        returned.add(
                            _Flow(
                                argument_flow.source,
                                (*argument_flow.chain, callee.key, *flow.chain),
                            )
                        )
                else:
                    returned.add(_Flow(flow.source, (*flow.chain, callee.key)))
            return _Val(taint=_prune_flows(returned, _MAX_TAINT_FLOWS))

        canon = _canon(fval.ref) if fval.ref is not None else None
        if canon == "getattr":
            return self._eval_getattr(node, args, kwargs, ctx)
        if canon in _IMPORT_SINKS:
            return self._eval_dynamic_import(node, canon, args, kwargs, base_taint, ctx)
        if fval.dynamic_base is not None:
            kind = fval.dynamic_kind or "dynamic-code"
            name = f"getattr({fval.dynamic_base}, <dynamic>)"
            values = [*args, *kwargs.values(), *star_args, *star_kwargs]
            self._record_sink_values(ctx, node, kind, name, values)
            return _Val(taint=base_taint)

        self._check_sinks(node, func, canon, recv, args, kwargs, star_args, star_kwargs, ctx)
        source = self._call_source(canon, node, func, recv, ctx)
        result_taint: set[_Flow] = set(base_taint)
        if source is not None:
            result_taint.add(_Flow(source, ()))
        ref: str | None = None
        client: str | None = None
        file_handle = False
        if canon is not None:
            client = _CLIENT_CONSTRUCTORS.get(canon)
            file_handle = canon in _FILE_HANDLE_CALLS
        if isinstance(func, ast.Attribute) and func.attr == "open":
            file_handle = True
        return _Val(
            taint=_prune_flows(result_taint, _MAX_TAINT_FLOWS),
            ref=ref,
            file_handle=file_handle,
            client=client,
        )

    def _eval_dynamic_import(
        self,
        node: ast.Call,
        canon: str,
        args: list[_Val],
        kwargs: dict[str, _Val],
        base_taint: frozenset[_Flow],
        ctx: _Ctx,
    ) -> _Val:
        name_value: _Val | None = args[0] if args else None
        if name_value is None:
            name_value = kwargs.get("name")
        if name_value is None:
            name_value = _Val()
        if name_value.const is not None:
            description = repr(name_value.const)
        else:
            description = "non-constant name"
        self._add_warning(
            ctx,
            node,
            f"dynamically constructed import target: {canon}({description})",
        )
        if name_value.taint:
            self._record_sink_values(ctx, node, "dynamic-code", canon, [name_value])
        ref: str | None = None
        if name_value.const is not None:
            ref = name_value.const.split(".")[0] if canon == "__import__" else name_value.const
        return _Val(taint=base_taint, ref=ref)

    def _eval_getattr(
        self,
        node: ast.Call,
        args: list[_Val],
        kwargs: dict[str, _Val],
        ctx: _Ctx,
    ) -> _Val:
        base_value = args[0] if args else kwargs.get("object", _Val())
        attr_value = args[1] if len(args) > 1 else kwargs.get("name", _Val())
        base_ref = _canon(base_value.ref) if base_value.ref is not None else None
        if base_ref is None:
            return _Val(taint=base_value.taint)
        if attr_value.const is not None:
            target = f"{base_ref}.{attr_value.const}"
            canon_target = _canon(target)
            line = getattr(node, "lineno", 1)
            if _is_sink_target(canon_target):
                self._add_warning(
                    ctx,
                    node,
                    f"dynamically resolved sink target: getattr({base_ref}, "
                    f"{attr_value.const!r}) -> {canon_target}",
                )
                return _Val(taint=base_value.taint, ref=canon_target)
            extra: set[_Flow] = set()
            if canon_target in {"os.environ", "os.environb"}:
                extra.add(_Flow(_Source("env", ctx.file, ctx.key, line, canon_target), ()))
            elif canon_target == "sys.stdin":
                extra.add(_Flow(_Source("stdin", ctx.file, ctx.key, line, "sys.stdin"), ()))
            return _Val(
                taint=_prune_flows(set(base_value.taint) | extra, _MAX_TAINT_FLOWS),
                ref=canon_target,
            )
        root = base_ref.split(".")[0]
        kind = _SENSITIVE_BASE_KINDS.get(root)
        if kind is None:
            return _Val(taint=base_value.taint)
        self._add_warning(
            ctx,
            node,
            f"dynamic attribute access on sensitive module: getattr({base_ref}, <non-constant>)",
        )
        if attr_value.taint:
            self._record_sink_values(
                ctx,
                node,
                kind,
                f"getattr({base_ref}, <dynamic>)",
                [attr_value],
            )
        return _Val(
            taint=base_value.taint,
            dynamic_base=base_ref,
            dynamic_kind=kind,
        )

    def _check_sinks(
        self,
        node: ast.Call,
        func: ast.expr,
        canon: str | None,
        recv: _Val | None,
        args: list[_Val],
        kwargs: dict[str, _Val],
        star_args: list[_Val],
        star_kwargs: list[_Val],
        ctx: _Ctx,
    ) -> None:
        specs: list[tuple[str, str, list[_Val | None]]] = []
        if canon is not None:
            if canon in _CODE_SINKS:
                specs.append(("dynamic-code", canon, [args[0] if args else None]))
            elif canon in _DESERIALIZATION_SINKS:
                if canon in _YAML_LOADERS and self._safe_yaml_loader(kwargs):
                    pass
                else:
                    specs.append(("deserialization", canon, [args[0] if args else None]))
            elif canon in _SHELL_SINKS:
                specs.append(("shell", canon, self._shell_values(canon, args, kwargs, star_kwargs)))
            elif canon in _FILE_WRITE_ARGS:
                indexes = _FILE_WRITE_ARGS[canon]
                specs.append(
                    (
                        "file-write",
                        canon,
                        [args[index] if index < len(args) else None for index in indexes],
                    )
                )
            elif canon in _OPEN_SINKS:
                mode = self._mode_value(args, kwargs, 1)
                if self._mode_is_write(mode):
                    specs.append(
                        (
                            "file-write",
                            f"open(mode={self._mode_text(mode)})",
                            [args[0] if args else kwargs.get("file")],
                        )
                    )
            elif canon in _NETWORK_STATIC_SINKS:
                specs.append(("network", canon, self._network_values(args, kwargs, star_kwargs)))
            elif _is_network_static_sink(canon):
                specs.append(
                    (
                        "network",
                        canon,
                        self._network_values(args, kwargs, star_kwargs, star_args),
                    )
                )
        if isinstance(func, ast.Attribute):
            attr = func.attr
            if attr == "open":
                mode = self._mode_value(args, kwargs, 0)
                if self._mode_is_write(mode) and recv is not None:
                    specs.append(("file-write", f"open(mode={self._mode_text(mode)})", [recv]))
            if attr in _PATH_WRITE_METHODS and recv is not None:
                specs.append(("file-write", attr, [recv]))
            if attr in _PATH_TWO_PATH_METHODS and recv is not None:
                specs.append(("file-write", attr, [recv, args[0] if args else None]))
            if attr in _NETWORK_ANY_METHODS:
                values: list[_Val | None] = [*args, *kwargs.values(), *star_args, *star_kwargs]
                specs.append(("network", attr, values))
            if (
                recv is not None
                and recv.client in {"requests", "httpx", "aiohttp"}
                and attr in _NETWORK_CLIENT_METHODS
            ):
                specs.append(
                    (
                        "network",
                        f"{recv.client} {attr}",
                        self._network_values(args, kwargs, star_kwargs),
                    )
                )
        for kind, name, values in specs:
            self._record_sink_values(ctx, node, kind, name, values)

    @staticmethod
    def _safe_yaml_loader(kwargs: dict[str, _Val]) -> bool:
        loader = kwargs.get("Loader")
        if loader is None or loader.ref is None:
            return False
        return _canon(loader.ref) in _SAFE_YAML_LOADERS

    @staticmethod
    def _shell_values(
        canon: str,
        args: list[_Val],
        kwargs: dict[str, _Val],
        star_kwargs: list[_Val],
    ) -> list[_Val | None]:
        if canon in _SHELL_ARG0:
            return [args[0] if args else None]
        if canon in _SUBPROCESS_SINKS:
            values: list[_Val | None] = [*args, *star_kwargs]
            values.extend(value for key, value in kwargs.items() if key in _SUBPROCESS_KEYWORDS)
            return values
        values = [*args, *kwargs.values(), *star_kwargs]
        return values

    @staticmethod
    def _mode_value(args: list[_Val], kwargs: dict[str, _Val], position: int) -> _Val | None:
        if "mode" in kwargs:
            return kwargs["mode"]
        if len(args) > position:
            return args[position]
        return None

    @staticmethod
    def _mode_is_write(mode: _Val | None) -> bool:
        if mode is None:
            return False
        if mode.const is None:
            return True
        return "+" in mode.const or any(character in mode.const for character in "wax")

    @staticmethod
    def _mode_text(mode: _Val | None) -> str:
        if mode is None:
            return "r"
        if mode.const is None:
            return "<dynamic>"
        return repr(mode.const)

    @staticmethod
    def _network_values(
        args: list[_Val],
        kwargs: dict[str, _Val],
        star_kwargs: list[_Val],
        star_args: list[_Val] | None = None,
    ) -> list[_Val | None]:
        values: list[_Val | None] = [*args]
        values.extend(value for key, value in kwargs.items() if key not in _NETWORK_CONFIG_KEYWORDS)
        values.extend(star_kwargs)
        if star_args:
            values.extend(star_args)
        return values

    def _call_source(
        self,
        canon: str | None,
        node: ast.Call,
        func: ast.expr,
        recv: _Val | None,
        ctx: _Ctx,
    ) -> _Source | None:
        target = canon or ""
        line = getattr(node, "lineno", 1)

        def make(kind: str, detail: str) -> _Source:
            return _Source(kind=kind, file=ctx.file, function=ctx.key, line=line, detail=detail)

        if target == "input":
            return make("input", "input()")
        if target == "os.getenv":
            return make("env", "os.getenv()")
        if target in {"json.load", "json.loads"}:
            return make("json", f"{target}()")
        root = target.split(".")[0]
        if target and root in _NETWORK_SOURCE_ROOTS and target not in _CLIENT_CONSTRUCTORS:
            return make("network", f"{target}()")
        if target in _NETWORK_SOURCE_CALLS:
            return make("network", f"{target}()")
        if isinstance(func, ast.Attribute):
            attr = func.attr
            if attr in {"read_text", "read_bytes"}:
                prefix = f"{recv.ref}." if recv is not None and recv.ref else ""
                return make("file_read", f"{prefix}{attr}()")
            if (
                attr in {"read", "readline", "readlines", "read1"}
                and recv is not None
                and recv.file_handle
            ):
                return make("file_read", f"open().{attr}()")
            if (
                recv is not None
                and recv.client in {"requests", "httpx", "aiohttp"}
                and attr not in {"close", "__enter__", "__exit__"}
            ):
                return make("network", f"{recv.client} session.{attr}()")
        return None

    # -- reporting -------------------------------------------------------

    def call_graph(self) -> CallGraph:
        callees: dict[str, set[str]] = {}
        for edge in self.edges:
            callees.setdefault(edge.caller, set()).add(edge.callee)
        nodes: list[CallGraphNode] = []
        for module in self.modules:
            nodes.append(
                CallGraphNode(
                    name=module.module_key,
                    file=module.file,
                    line=1,
                    kind="module",
                    callees=tuple(sorted(callees.get(module.module_key, ()))),
                )
            )
        for key in sorted(self.functions):
            info = self.functions[key]
            nodes.append(
                CallGraphNode(
                    name=key,
                    file=info.file,
                    line=info.line,
                    kind="method" if info.is_method else "function",
                    callees=tuple(sorted(callees.get(key, ()))),
                )
            )
        nodes.sort(key=lambda node: node.name)
        edges = tuple(
            sorted(
                self.edges,
                key=lambda edge: (edge.caller, edge.callee, edge.file, edge.line),
            )
        )
        return CallGraph(nodes=tuple(nodes), edges=edges)

    def findings(self) -> tuple[AuditFinding, ...]:
        collected: dict[tuple[Any, ...], AuditFinding] = {}
        for summary_key in sorted(self.summaries):
            summary = self.summaries[summary_key]
            for hit in sorted(summary.sink_hits, key=_SinkHit.sort_key):
                self._collect_flow_findings(hit, collected)
        for warning_key in sorted(self.warnings):
            warning = self.warnings[warning_key]
            collected.setdefault(("warning", warning.field, warning.message), warning)
        ordered = sorted(
            collected.values(),
            key=lambda item: (
                {"error": 0, "warning": 1, "info": 2}[item.severity],
                item.code,
                item.field,
                item.message,
            ),
        )
        return tuple(ordered[:_MAX_FINDINGS])

    def _collect_flow_findings(
        self, hit: _SinkHit, collected: dict[tuple[Any, ...], AuditFinding]
    ) -> None:
        flow = hit.flow
        sink = hit.sink
        code, severity, kind_label = _SINK_FINDINGS[sink.kind]
        source = flow.source
        chain_text = " -> ".join(flow.chain)
        base_message = (
            f"tainted data from {self._describe_source(source)} at "
            f"{source.file}:{source.line} reaches {kind_label} {sink.name} at "
            f"{sink.file}:{sink.line}"
        )
        if chain_text:
            base_message += f" via {chain_text}"
        field = f"{sink.file}:{sink.line}"
        key = ("flow", code, severity, field, source.sort_key(), flow.chain, sink.sort_key())
        collected.setdefault(key, AuditFinding(severity, code, base_message, field))
        files = {source.file, sink.file}
        for frame in flow.chain:
            files.add(frame.split(":", 1)[0])
        if len(files) > 1:
            prefix = source.file + ":"
            origin_qual = (
                source.function[len(prefix) :]
                if source.function.startswith(prefix)
                else source.function
            )
            origin = f"{source.file}:{origin_qual}"
            frames = [origin, *flow.chain, f"{sink.file}:{sink.function}"]
            collapsed: list[str] = []
            for frame in frames:
                if not collapsed or collapsed[-1] != frame:
                    collapsed.append(frame)
            chain_path = " -> ".join(collapsed)
            message = (
                f"cross-file tainted data flow from {source.file}:{source.line} to "
                f"{sink.file}:{sink.line} ({kind_label} {sink.name}); call chain: {chain_path}"
            )
            cross_key = ("cross", source.sort_key(), flow.chain, sink.sort_key())
            collected.setdefault(
                cross_key, AuditFinding("error", "cross-file-taint-flow", message, field)
            )

    @staticmethod
    def _describe_source(source: _Source) -> str:
        if source.kind == "parameter":
            return f"parameter '{source.detail}'"
        return source.detail


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def _analyze(path: str | Path) -> tuple[_Analyzer, tuple[str, ...]]:
    root = Path(path)
    if not root.is_dir():
        raise DataflowError(f"skill path is not a directory: {root}")
    analyzer = _Analyzer(root)
    analyzer.load()
    analyzer.run()
    files = tuple(sorted(module.file for module in analyzer.modules))
    return analyzer, files


def analyze_dataflow(path: str | Path) -> DataflowResult:
    """Run static taint/dataflow analysis over all Python files under ``path``.

    Raises :class:`DataflowError` for unreadable, oversized, non-UTF-8 or
    syntactically invalid sources.  Skill code is never imported or executed.
    """

    analyzer, files = _analyze(path)
    return DataflowResult(
        findings=analyzer.findings(),
        call_graph=analyzer.call_graph(),
        files=files,
    )


def build_call_graph(path: str | Path) -> CallGraph:
    """Return the deterministic local call graph for all Python files under ``path``."""

    analyzer, _files = _analyze(path)
    return analyzer.call_graph()


__all__ = [
    "MAX_FILES",
    "MAX_FILE_BYTES",
    "SKIP_DIRS",
    "CallGraph",
    "CallGraphEdge",
    "CallGraphNode",
    "DataflowError",
    "DataflowResult",
    "analyze_dataflow",
    "build_call_graph",
]

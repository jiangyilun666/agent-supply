"""Requirements.txt parsing, dependency risk auditing, and CycloneDX SBOM output."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, quote, urlsplit

from .models import AuditFinding, AuditReport, PayloadError
from .typosquat import (
    POPULAR_PACKAGES,
    TyposquattingError,
    detect_typosquats,
    is_known_package,
)
from .util import canonical_json
from .version import __version__

if TYPE_CHECKING:
    from .advisories import AdvisoryFeed

DEFAULT_PRIVATE_PREFIXES = (
    "internal-",
    "corp-",
    "private-",
    "company-",
    "enterprise-",
    "acme-",
)
_NAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\Z")
_EXTRAS_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_SPEC_RE = re.compile(r"(===|==|~=|!=|<=|>=|<|>)\s*([A-Za-z0-9][A-Za-z0-9.*+!_-]*)\Z")
_HASH_TOKEN_RE = re.compile(r"--hash(?:=|\s+)(\S+)")
_DIRECT_PREFIXES = (
    "http://",
    "https://",
    "git+",
    "git@",
    "ssh:",
    "file:",
    "./",
    "../",
    "/",
    "~/",
)
_WINDOWS_ABS_RE = re.compile(r"[A-Za-z]:[\\/]")
_IGNORED_OPTIONS = frozenset(
    {
        "--trusted-host",
        "--pre",
        "--prefer-binary",
        "--only-binary",
        "--no-binary",
        "--use-feature",
        "--config-settings",
        "--global-option",
        "--install-option",
        "--no-deps",
    }
)


class DependencyParseError(PayloadError):
    """Raised when requirements.txt cannot be parsed safely."""


@dataclass(frozen=True)
class Dependency:
    name: str
    normalized_name: str
    specifier: str
    version: str | None
    extras: tuple[str, ...]
    marker: str | None
    source: str | None
    direct_url: str | None
    editable: bool
    hashes: tuple[str, ...]
    private: bool
    raw: str

    @property
    def exactly_pinned(self) -> bool:
        return self.version is not None or self.direct_url is not None


@dataclass(frozen=True)
class RequirementSet:
    dependencies: tuple[Dependency, ...]
    index_url: str | None
    extra_index_urls: tuple[str, ...]
    no_index: bool
    require_hashes: bool
    source_files: tuple[str, ...]


@dataclass
class _State:
    dependencies: list[Dependency]
    index_url: str | None = None
    extra_index_urls: list[str] | None = None
    no_index: bool = False
    require_hashes: bool = False
    source_files: list[str] | None = None
    active_files: set[Path] | None = None

    def __post_init__(self) -> None:
        if self.extra_index_urls is None:
            self.extra_index_urls = []
        if self.source_files is None:
            self.source_files = []
        if self.active_files is None:
            self.active_files = set()


def _normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _strip_comment(line: str) -> str:
    quote_char: str | None = None
    for index, char in enumerate(line):
        if quote_char is not None:
            if char == quote_char:
                quote_char = None
            continue
        if char in {'"', "'"}:
            quote_char = char
            continue
        if char == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index].rstrip()
    return line.rstrip()


def _logical_lines(text: str) -> list[str]:
    result: list[str] = []
    buffer = ""
    for raw in text.splitlines():
        current = raw.rstrip()
        if current.endswith("\\"):
            buffer += current[:-1].strip() + " "
            continue
        buffer += current
        result.append(buffer)
        buffer = ""
    if buffer.strip():
        result.append(buffer)
    return result


def _split_option(line: str) -> tuple[str, str]:
    if line.startswith("--") and "=" in line:
        option, value = line.split("=", 1)
        return option, value.strip()
    parts = line.split(None, 1)
    return parts[0], parts[1].strip() if len(parts) > 1 else ""


def _parse_specifier(value: str) -> tuple[str, str | None]:
    if not value:
        return "", None
    parts = [part.strip() for part in value.split(",") if part.strip()]
    if not parts:
        raise DependencyParseError(f"invalid version specifier: {value!r}")
    normalized: list[str] = []
    exact: str | None = None
    for part in parts:
        match = _SPEC_RE.fullmatch(part)
        if not match:
            raise DependencyParseError(f"invalid version specifier: {part!r}")
        operator, version = match.group(1), match.group(2)
        normalized.append(operator + version)
        if operator == "==" and "*" not in version:
            exact = version
    if len(normalized) != 1:
        exact = None
    return ", ".join(normalized), exact


def _parse_extras(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    extras: list[str] = []
    for item in value.split(","):
        item = item.strip().lower()
        if not _EXTRAS_RE.fullmatch(item):
            raise DependencyParseError(f"invalid extra name: {item!r}")
        extras.append(item)
    return tuple(sorted(set(extras)))


def _direct_name(url: str) -> str | None:
    fragment = urlsplit(url).fragment
    egg = parse_qs(fragment).get("egg")
    if egg:
        candidate = egg[0]
        if _NAME_RE.fullmatch(candidate):
            return candidate
    path = urlsplit(url).path.rstrip("/")
    base = Path(path).name
    for suffix in (".tar.gz", ".tar.bz2", ".whl", ".zip"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    base = base.split("-")[0]
    return base if base and _NAME_RE.fullmatch(base) else None


def _is_direct_reference(value: str) -> bool:
    lowered = value.lower()
    return lowered.startswith(_DIRECT_PREFIXES) or bool(_WINDOWS_ABS_RE.match(value))


def _make_dependency(
    *,
    name: str,
    specifier: str,
    version: str | None,
    extras: tuple[str, ...],
    marker: str | None,
    direct_url: str | None,
    editable: bool,
    hashes: tuple[str, ...],
    raw: str,
    private_prefixes: tuple[str, ...],
) -> Dependency:
    if not _NAME_RE.fullmatch(name):
        raise DependencyParseError(f"invalid dependency name: {name!r}")
    normalized = _normalize_name(name)
    private = any(normalized.startswith(prefix) for prefix in private_prefixes)
    return Dependency(
        name=name,
        normalized_name=normalized,
        specifier=specifier,
        version=version,
        extras=extras,
        marker=marker,
        source=None,
        direct_url=direct_url,
        editable=editable,
        hashes=hashes,
        private=private,
        raw=raw,
    )


def _parse_requirement(
    line: str,
    *,
    location: str,
    private_prefixes: tuple[str, ...],
    hashes: tuple[str, ...],
) -> Dependency:
    marker: str | None = None
    if ";" in line:
        line, marker = line.split(";", 1)
        marker = marker.strip() or None
    line = line.strip()
    direct_match = re.fullmatch(
        r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?\s*@\s*(\S+)", line
    )
    if direct_match:
        name, extras_text, url = direct_match.groups()
        return _make_dependency(
            name=name,
            specifier="",
            version=None,
            extras=_parse_extras(extras_text),
            marker=marker,
            direct_url=url,
            editable=False,
            hashes=hashes,
            raw=line,
            private_prefixes=private_prefixes,
        )
    if _is_direct_reference(line):
        name = _direct_name(line)
        if name is None:
            raise DependencyParseError(
                "direct URL dependency must include a #egg=<name> or a usable filename"
            )
        return _make_dependency(
            name=name,
            specifier="",
            version=None,
            extras=(),
            marker=marker,
            direct_url=line,
            editable=False,
            hashes=hashes,
            raw=line,
            private_prefixes=private_prefixes,
        )
    match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?\s*(.*)", line)
    if not match:
        raise DependencyParseError(f"{location}: invalid requirement")
    name, extras_text, specifier_text = match.groups()
    specifier, version = _parse_specifier(specifier_text.strip())
    return _make_dependency(
        name=name,
        specifier=specifier,
        version=version,
        extras=_parse_extras(extras_text),
        marker=marker,
        direct_url=None,
        editable=False,
        hashes=hashes,
        raw=line,
        private_prefixes=private_prefixes,
    )


def _extract_hashes(line: str, source: str) -> tuple[str, tuple[str, ...]]:
    hashes: list[str] = []
    for match in _HASH_TOKEN_RE.finditer(line):
        token = match.group(1)
        if ":" not in token:
            raise DependencyParseError(f"{source}: invalid --hash value")
        algorithm, digest = token.split(":", 1)
        algorithm, digest = algorithm.lower(), digest.lower()
        expected = {"sha256": 64, "sha384": 96, "sha512": 128}.get(algorithm)
        if expected is None or len(digest) != expected:
            raise DependencyParseError(f"{source}: invalid --hash value")
        if any(character not in "0123456789abcdef" for character in digest):
            raise DependencyParseError(f"{source}: invalid --hash value")
        hashes.append(algorithm + ":" + digest)
    cleaned = _HASH_TOKEN_RE.sub(" ", line).strip()
    return cleaned, tuple(hashes)


class _Parser:
    def __init__(self, private_prefixes: tuple[str, ...]) -> None:
        self.private_prefixes = private_prefixes

    def parse_file(self, path: str | Path) -> RequirementSet:
        state = _State(dependencies=[])
        start = Path(path)
        self._parse_file(start, state)
        return self._finalize(state)

    def parse_text(
        self, text: str, *, source: str = "<memory>", base_dir: str | Path = "."
    ) -> RequirementSet:
        state = _State(dependencies=[])
        self._parse_text(text, source=source, base_dir=Path(base_dir), state=state)
        return self._finalize(state)

    def _parse_file(self, path: Path, state: _State) -> None:
        resolved = path.resolve()
        assert state.active_files is not None
        if resolved in state.active_files:
            raise DependencyParseError(f"recursive requirements include: {path}")
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise DependencyParseError(f"cannot read requirements {path}: {exc}") from exc
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise DependencyParseError(f"{path}: requirements file is not valid UTF-8") from exc
        assert state.source_files is not None
        state.source_files.append(str(path))
        state.active_files.add(resolved)
        try:
            self._parse_text(text, source=str(path), base_dir=path.parent, state=state)
        finally:
            state.active_files.remove(resolved)

    def _parse_text(self, text: str, *, source: str, base_dir: Path, state: _State) -> None:
        for number, logical in enumerate(_logical_lines(text), start=1):
            line = _strip_comment(logical).strip()
            if not line:
                continue
            cleaned, hashes = _extract_hashes(line, f"{source}:{number}")
            if not cleaned:
                if hashes and state.dependencies:
                    state.dependencies[-1] = replace(
                        state.dependencies[-1],
                        hashes=tuple(sorted(set(state.dependencies[-1].hashes + hashes))),
                    )
                    continue
                raise DependencyParseError(f"{source}:{number}: hash without a requirement")
            if cleaned.startswith("-"):
                self._parse_option(cleaned, source, number, base_dir, state)
                continue
            dependency = _parse_requirement(
                cleaned,
                location=f"{source}:{number}",
                private_prefixes=self.private_prefixes,
                hashes=hashes,
            )
            state.dependencies.append(dependency)

    def _parse_option(
        self, line: str, source: str, number: int, base_dir: Path, state: _State
    ) -> None:
        option, value = _split_option(line)
        if option in {"-r", "--requirement"}:
            if not value:
                raise DependencyParseError(f"{source}:{number}: {option} needs a path")
            include = Path(value)
            if not include.is_absolute():
                include = base_dir / include
            self._parse_file(include, state)
        elif option in {"-c", "--constraint"}:
            if not value:
                raise DependencyParseError(f"{source}:{number}: {option} needs a path")
            constraint = Path(value)
            if not constraint.is_absolute():
                constraint = base_dir / constraint
            try:
                constraint.read_bytes()
            except OSError as exc:
                raise DependencyParseError(
                    f"{source}:{number}: cannot read constraint {constraint}: {exc}"
                ) from exc
        elif option in {"-i", "--index-url"}:
            if not value:
                raise DependencyParseError(f"{source}:{number}: {option} needs a URL")
            state.index_url = value
        elif option == "--extra-index-url":
            if not value:
                raise DependencyParseError(f"{source}:{number}: option needs a URL")
            assert state.extra_index_urls is not None
            state.extra_index_urls.append(value)
        elif option == "--no-index":
            state.no_index = True
        elif option == "--require-hashes":
            state.require_hashes = True
        elif option in {"-e", "--editable"}:
            if not value:
                raise DependencyParseError(f"{source}:{number}: {option} needs a value")
            name = _direct_name(value)
            if name is None:
                raise DependencyParseError(
                    f"{source}:{number}: editable dependency needs #egg=<name>"
                )
            dependency = _make_dependency(
                name=name,
                specifier="",
                version=None,
                extras=(),
                marker=None,
                direct_url=value,
                editable=True,
                hashes=(),
                raw=value,
                private_prefixes=self.private_prefixes,
            )
            state.dependencies.append(dependency)
        elif option in {"-f", "--find-links"}:
            if not value:
                raise DependencyParseError(f"{source}:{number}: {option} needs a value")
        elif option in _IGNORED_OPTIONS:
            if not value and option not in {"--pre", "--prefer-binary", "--no-deps"}:
                raise DependencyParseError(f"{source}:{number}: {option} needs a value")
        else:
            raise DependencyParseError(
                f"{source}:{number}: unsupported requirements option: {option}"
            )

    def _finalize(self, state: _State) -> RequirementSet:
        assert state.extra_index_urls is not None
        assert state.source_files is not None
        resolved = [
            replace(
                dependency,
                source=(
                    None if dependency.direct_url is not None or state.no_index else state.index_url
                ),
            )
            for dependency in state.dependencies
        ]
        return RequirementSet(
            dependencies=tuple(resolved),
            index_url=state.index_url,
            extra_index_urls=tuple(state.extra_index_urls),
            no_index=state.no_index,
            require_hashes=state.require_hashes,
            source_files=tuple(state.source_files),
        )


class DependencyParser:
    def __init__(self, private_prefixes: tuple[str, ...] = DEFAULT_PRIVATE_PREFIXES) -> None:
        self.private_prefixes = tuple(_normalize_name(prefix) for prefix in private_prefixes)

    def parse_file(self, path: str | Path) -> RequirementSet:
        return _Parser(self.private_prefixes).parse_file(path)

    def parse_text(
        self, text: str, *, source: str = "<memory>", base_dir: str | Path = "."
    ) -> RequirementSet:
        return _Parser(self.private_prefixes).parse_text(text, source=source, base_dir=base_dir)


def is_public_index(url: str | None) -> bool:
    if url is None:
        return True
    host = (urlsplit(url).hostname or "").lower()
    if not host:
        return True
    return host == "pypi.org" or host.endswith(".pypi.org") or host == "files.pythonhosted.org"


def _confusion_risk(requirements: RequirementSet, dependency: Dependency) -> bool:
    if not dependency.private or dependency.direct_url is not None:
        return False
    if requirements.no_index:
        return False
    if dependency.source is None or is_public_index(dependency.source):
        return True
    return any(is_public_index(url) for url in requirements.extra_index_urls)


class DependencyAuditor:
    def __init__(self, *, whitelist: tuple[str, ...] = POPULAR_PACKAGES) -> None:
        self.whitelist = whitelist

    def audit(
        self,
        requirements: RequirementSet,
        *,
        source: str = "<requirements>",
        ignore_unknown: bool = False,
        fail_on_unknown: bool = False,
        advisories: AdvisoryFeed | None = None,
    ) -> AuditReport:
        findings: list[AuditFinding] = []
        seen: dict[tuple[str, str, str | None], int] = {}
        for index, dependency in enumerate(requirements.dependencies):
            field = f"dependencies[{index}]"
            key = (dependency.normalized_name, dependency.specifier, dependency.marker)
            if key in seen:
                findings.append(
                    AuditFinding(
                        "warning",
                        "duplicate-dependency",
                        f"duplicate dependency: {dependency.raw}",
                        field,
                    )
                )
            else:
                seen[key] = index
            if _confusion_risk(requirements, dependency):
                findings.append(
                    AuditFinding(
                        "error",
                        "dependency-confusion",
                        "private-looking package is resolvable from a public/default index",
                        field,
                    )
                )
            if requirements.no_index and dependency.direct_url is None:
                findings.append(
                    AuditFinding(
                        "error",
                        "no-index-without-url",
                        "no-index is set but the dependency is not a direct URL",
                        field,
                    )
                )
            if dependency.direct_url is not None:
                findings.append(
                    AuditFinding(
                        "warning",
                        "external-dependency",
                        f"dependency uses a direct URL/path: {dependency.direct_url}",
                        field,
                    )
                )
                if dependency.editable:
                    findings.append(
                        AuditFinding(
                            "warning",
                            "editable-dependency",
                            "editable installs bypass immutable build artifacts",
                            field,
                        )
                    )
            elif not dependency.exactly_pinned:
                findings.append(
                    AuditFinding(
                        "warning",
                        "unpinned-dependency",
                        f"dependency is not exactly pinned: {dependency.raw}",
                        field,
                    )
                )
            if requirements.require_hashes and not dependency.hashes:
                findings.append(
                    AuditFinding(
                        "error",
                        "missing-hashes",
                        "--require-hashes is set but this dependency has no --hash",
                        field,
                    )
                )
        matches = detect_typosquats(
            (dependency.name for dependency in requirements.dependencies),
            whitelist=self.whitelist,
        )
        if not ignore_unknown or fail_on_unknown:
            warned: set[str] = set()
            for index, dependency in enumerate(requirements.dependencies):
                if dependency.normalized_name in warned:
                    continue
                if not is_known_package(dependency.name, whitelist=self.whitelist):
                    warned.add(dependency.normalized_name)
                    severity = "error" if fail_on_unknown else "warning"
                    findings.append(
                        AuditFinding(
                            severity,
                            "unknown-package-baseline",
                            f"package '{dependency.name}' is not in the baseline, "
                            "typosquatting check skipped",
                            f"dependencies[{index}]",
                        )
                    )
        for match in matches:
            findings.append(
                AuditFinding(
                    "error",
                    "typosquatting",
                    f"probable typosquat of '{match.popular_package}' "
                    f"(Levenshtein distance {match.distance})",
                    f"dependencies[{match.dependency}]",
                )
            )
        if advisories is not None:
            from .advisories import advisory_findings

            findings.extend(advisory_findings(requirements, advisories))
        if not findings:
            findings.append(
                AuditFinding(
                    "info",
                    "dependency-policy-clean",
                    "no typosquatting, dependency-confusion, or pinning issues detected",
                )
            )
        severity_rank = {"error": 0, "warning": 1, "info": 2}
        findings.sort(key=lambda item: (severity_rank[item.severity], item.code, item.field))
        report = AuditReport(
            subject_type="requirements",
            name=source,
            version="",
            findings=tuple(findings),
        )
        if matches:
            raise TyposquattingError(matches, report)
        return report


def _purl(dependency: Dependency) -> str:
    if dependency.direct_url is not None and dependency.version is None:
        return f"pkg:generic/{quote(dependency.normalized_name, safe='')}"
    purl = f"pkg:pypi/{quote(dependency.normalized_name, safe='')}"
    if dependency.version is not None:
        purl += "@" + quote(dependency.version, safe="")
    return purl


def build_cyclonedx_sbom(requirements: RequirementSet, *, source_name: str) -> dict[str, Any]:
    """Create a deterministic CycloneDX 1.5-style direct-dependency SBOM."""

    components: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    refs: list[str] = []
    for dependency in requirements.dependencies:
        key = (
            dependency.normalized_name,
            dependency.version,
            dependency.specifier,
            dependency.direct_url,
            dependency.marker,
            dependency.source,
        )
        if key in seen:
            continue
        seen.add(key)
        purl = _purl(dependency)
        bom_ref = purl
        if dependency.specifier:
            bom_ref += "?specifier=" + quote(dependency.specifier, safe="")
        if dependency.marker:
            bom_ref += "&marker=" + quote(dependency.marker, safe="")
        suffix = 1
        original_ref = bom_ref
        while bom_ref in refs:
            suffix += 1
            bom_ref = f"{original_ref}&copy={suffix}"
        refs.append(bom_ref)
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": bom_ref,
            "name": dependency.name,
            "purl": purl,
            "scope": "required",
            "properties": [
                {"name": "agent-supply:normalized-name", "value": dependency.normalized_name}
            ],
        }
        if dependency.version is not None:
            component["version"] = dependency.version
        if dependency.specifier:
            component["properties"].append(
                {"name": "agent-supply:specifier", "value": dependency.specifier}
            )
        if dependency.source:
            component["properties"].append(
                {"name": "agent-supply:index-url", "value": dependency.source}
            )
        if dependency.direct_url:
            component["properties"].append(
                {"name": "agent-supply:direct-url", "value": dependency.direct_url}
            )
        if dependency.marker:
            component["properties"].append(
                {"name": "agent-supply:environment-marker", "value": dependency.marker}
            )
        if dependency.private:
            component["properties"].append({"name": "agent-supply:private-name", "value": "true"})
        if dependency.editable:
            component["properties"].append({"name": "agent-supply:editable", "value": "true"})
        hashes = []
        for value in dependency.hashes:
            algorithm, digest = value.split(":", 1)
            algorithm_name = {
                "sha256": "SHA-256",
                "sha384": "SHA-384",
                "sha512": "SHA-512",
            }.get(algorithm)
            if algorithm_name is not None:
                hashes.append({"alg": algorithm_name, "content": digest})
        if hashes:
            component["hashes"] = hashes
        components.append(component)
    components.sort(key=lambda item: item["bom-ref"])
    root_ref = "agent-supply:requirements"
    serial_seed = canonical_json(components)
    serial = str(uuid.uuid5(uuid.NAMESPACE_URL, serial_seed))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:" + serial,
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "agent-supply",
                        "version": __version__,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": Path(source_name).name or "requirements",
                "properties": [
                    {
                        "name": "agent-supply:requirements-files",
                        "value": ", ".join(requirements.source_files),
                    }
                ],
            },
        },
        "components": components,
        "dependencies": [{"ref": root_ref, "dependsOn": [item["bom-ref"] for item in components]}],
    }


def load_requirements(path: str | Path) -> RequirementSet:
    return DependencyParser().parse_file(path)


def audit_requirements_file(
    path: str | Path,
    *,
    ignore_unknown: bool = False,
    fail_on_unknown: bool = False,
    advisories: AdvisoryFeed | None = None,
) -> AuditReport:
    requirements = load_requirements(path)
    return DependencyAuditor().audit(
        requirements,
        source=str(path),
        ignore_unknown=ignore_unknown,
        fail_on_unknown=fail_on_unknown,
        advisories=advisories,
    )


def sbom_for_file(path: str | Path) -> dict[str, Any]:
    return build_cyclonedx_sbom(load_requirements(path), source_name=str(path))


__all__ = [
    "DEFAULT_PRIVATE_PREFIXES",
    "Dependency",
    "DependencyAuditor",
    "DependencyParseError",
    "DependencyParser",
    "RequirementSet",
    "audit_requirements_file",
    "build_cyclonedx_sbom",
    "is_public_index",
    "load_requirements",
    "sbom_for_file",
]

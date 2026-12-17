"""Offline, user-supplied advisory feed loading and version matching.

This module never contacts a network service.  It loads a local JSON file that
the user supplies (OSV-format records or a compact form) and matches it against
the versions pinned in a requirements file.  The feed is an **offline snapshot,
not live threat intelligence**: coverage, freshness and correctness are the
responsibility of whoever produced the file.

Version comparison implements a documented subset of PEP 440 (epoch, release
segments, a/b/rc pre-releases, post releases, dev releases; local version
segments are ignored, at most 16 release segments are compared).  Versions that
do not match that subset are reported as unverifiable instead of guessed.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .dependencies import RequirementSet
from .models import AuditFinding, PayloadError

_MAX_FEED_BYTES = 8 * 1024 * 1024
_MAX_ADVISORIES = 5000
_MAX_RELEASE_PARTS = 16
_MAX_SUMMARY_CHARS = 200
_ALLOWED_ECOSYSTEMS = frozenset({"pypi", "python"})
_RANGE_TYPES = frozenset({"ECOSYSTEM", "SEMVER", "GIT"})
_EVENT_ORDER = {"introduced": 0, "fixed": 1, "last_affected": 2, "limit": 3}
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_VERSION_RE = re.compile(
    r"^v?"
    r"(?:(?P<epoch>\d+)!)?"
    r"(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>\d*))?"
    r"(?:[-_.]?(?:post|rev|r)[-_.]?(?P<post_n>\d*))?"
    r"(?:[-_.]?dev[-_.]?(?P<dev_n>\d*))?"
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$",
    re.IGNORECASE,
)
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


class AdvisoryFeedError(PayloadError):
    """Raised when a user-supplied advisory feed is unreadable or malformed."""


def _normalize_package(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _is_pypi(ecosystem: str) -> bool:
    return ecosystem.strip().lower() in _ALLOWED_ECOSYSTEMS


def _sanitize_summary(value: str) -> str:
    cleaned = " ".join("".join(ch if ch >= " " else " " for ch in value).split())
    if len(cleaned) > _MAX_SUMMARY_CHARS:
        cleaned = cleaned[: _MAX_SUMMARY_CHARS - 3] + "..."
    return cleaned


_VersionKey = tuple[
    int,
    tuple[int, ...],
    tuple[int, ...],
    tuple[int, int],
    tuple[int, int],
]


def _version_key(value: str) -> _VersionKey | None:
    match = _VERSION_RE.match(value.strip())
    if match is None:
        return None
    release = [int(part) for part in match.group("release").split(".")]
    release = release[:_MAX_RELEASE_PARTS]
    padded = tuple(release + [0] * (_MAX_RELEASE_PARTS - len(release)))
    epoch = int(match.group("epoch") or 0)
    pre = match.group("pre")
    pre_number = match.group("pre_n")
    post_number = match.group("post_n")
    dev_number = match.group("dev_n")
    pre_key: tuple[int, ...]
    if pre is not None:
        pre_key = (0, _PRE_RANK[pre.lower()], int(pre_number or 0))
    elif post_number is None and dev_number is not None:
        pre_key = (-1, 0, 0)
    else:
        pre_key = (1, 0, 0)
    post_key = (1, int(post_number or 0)) if post_number is not None else (0, 0)
    dev_key = (0, int(dev_number or 0)) if dev_number is not None else (1, 0)
    return (epoch, padded, pre_key, post_key, dev_key)


def _event_key(kind: str, value: str) -> _VersionKey:
    if kind == "introduced" and value.strip() == "0":
        return (0, (0,) * _MAX_RELEASE_PARTS, (1, 0, 0), (0, 0), (1, 0))
    key = _version_key(value)
    # Callers validate versions before events reach this point.
    assert key is not None
    return key


@dataclass(frozen=True)
class AdvisoryRange:
    """One version range from an OSV ``affected[].ranges[]`` entry."""

    range_type: str
    events: tuple[tuple[str, str], ...]

    def affects(self, version_key: _VersionKey) -> bool:
        ordered = sorted(
            self.events,
            key=lambda event: (_event_key(event[0], event[1]), _EVENT_ORDER[event[0]]),
        )
        affected = False
        for kind, raw in ordered:
            if kind == "introduced":
                if raw.strip() == "0" or version_key >= _event_key(kind, raw):
                    affected = True
            else:
                bound = _event_key(kind, raw)
                still_in = version_key > bound if kind == "last_affected" else version_key >= bound
                if still_in:
                    affected = False
        return affected


@dataclass(frozen=True)
class Advisory:
    """One advisory affecting one package/ecosystem."""

    id: str
    package: str
    ecosystem: str
    summary: str
    ranges: tuple[AdvisoryRange, ...] = ()
    versions: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()

    @property
    def normalized_package(self) -> str:
        return _normalize_package(self.package)

    def affects(self, version: str) -> bool:
        key = _version_key(version)
        if key is None:
            return False
        if any(advisory_range.affects(key) for advisory_range in self.ranges):
            return True
        return any(_version_key(candidate) == key for candidate in self.versions)

    def fixed_for(self, version: str) -> str | None:
        key = _version_key(version)
        if key is None:
            return None
        candidates: list[tuple[_VersionKey, str]] = []
        for advisory_range in self.ranges:
            for kind, raw in advisory_range.events:
                if kind == "fixed":
                    fixed_key = _version_key(raw)
                    if fixed_key is not None and fixed_key > key:
                        candidates.append((fixed_key, raw))
        if not candidates:
            return None
        candidates.sort()
        return candidates[0][1]


@dataclass(frozen=True)
class AdvisoryFeed:
    """A validated, offline advisory snapshot plus its provenance."""

    advisories: tuple[Advisory, ...]
    source: str
    retrieved_at: str | None
    digest: str
    format: str = "osv"

    @property
    def advisory_count(self) -> int:
        return len({advisory.id for advisory in self.advisories})

    def to_provenance(self) -> dict[str, Any]:
        """Return provenance for reports: caller-supplied snapshot, never live data."""

        return {
            "source": self.source,
            "retrieved_at": self.retrieved_at,
            "digest": "sha256:" + self.digest,
            "format": self.format,
            "advisory_count": self.advisory_count,
            "offline_snapshot": True,
        }

    def advisories_for(self, package: str) -> tuple[Advisory, ...]:
        normalized = _normalize_package(package)
        return tuple(
            advisory
            for advisory in self.advisories
            if advisory.normalized_package == normalized and _is_pypi(advisory.ecosystem)
        )


def _validated_version(kind: str, value: Any, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AdvisoryFeedError(f"{context}: event '{kind}' must be a non-empty string")
    if kind == "introduced" and value.strip() == "0":
        return value
    if _version_key(value) is None:
        raise AdvisoryFeedError(
            f"{context}: event '{kind}' version {value!r} is not a supported PEP 440 version"
        )
    return value


def _parse_range(advisory_id: str, index: int, raw: Any) -> AdvisoryRange | None:
    context = f"advisory {advisory_id!r} range[{index}]"
    if not isinstance(raw, dict):
        raise AdvisoryFeedError(f"{context}: range must be an object")
    range_type = raw.get("type", "ECOSYSTEM")
    if not isinstance(range_type, str) or range_type.upper() not in _RANGE_TYPES:
        raise AdvisoryFeedError(f"{context}: unsupported range type {range_type!r}")
    range_type = range_type.upper()
    raw_events = raw.get("events")
    if not isinstance(raw_events, list) or not raw_events:
        raise AdvisoryFeedError(f"{context}: 'events' must be a non-empty list")
    events: list[tuple[str, str]] = []
    for event_index, raw_event in enumerate(raw_events):
        event_context = f"{context}.events[{event_index}]"
        if not isinstance(raw_event, dict) or len(raw_event) != 1:
            raise AdvisoryFeedError(f"{event_context}: event must be an object with one key")
        kind, value = next(iter(raw_event.items()))
        if kind not in _EVENT_ORDER:
            raise AdvisoryFeedError(f"{event_context}: unknown event type {kind!r}")
        if not isinstance(value, str):
            raise AdvisoryFeedError(f"{event_context}: '{kind}' must be a string")
        if range_type == "ECOSYSTEM":
            value = _validated_version(kind, value, event_context)
        events.append((kind, value))
    if range_type != "ECOSYSTEM":
        # Commit/SEMVER ranges cannot be compared with Python versions; keep them
        # out of matching but accept the record after structural validation.
        return None
    return AdvisoryRange(range_type=range_type, events=tuple(events))


def _parse_versions(advisory_id: str, raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise AdvisoryFeedError(f"advisory {advisory_id!r}: 'versions' must be a list")
    versions: list[str] = []
    for index, value in enumerate(raw):
        if not isinstance(value, str) or not value.strip():
            raise AdvisoryFeedError(
                f"advisory {advisory_id!r}: versions[{index}] must be a non-empty string"
            )
        if _version_key(value) is None:
            raise AdvisoryFeedError(
                f"advisory {advisory_id!r}: versions[{index}] {value!r} is not a supported "
                "PEP 440 version"
            )
        versions.append(value)
    return tuple(versions)


def _parse_aliases(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise AdvisoryFeedError("advisory 'aliases' must be a list of strings")
    return tuple(raw)


def _parse_osv(
    entry: dict[str, Any],
    advisory_id: str,
    summary: str,
    aliases: tuple[str, ...],
) -> list[Advisory]:
    raw_affected = entry.get("affected")
    if not isinstance(raw_affected, list) or not raw_affected:
        raise AdvisoryFeedError(f"advisory {advisory_id!r}: 'affected' must be a non-empty list")
    parsed: list[Advisory] = []
    for affected_index, affected in enumerate(raw_affected):
        context = f"advisory {advisory_id!r} affected[{affected_index}]"
        if not isinstance(affected, dict):
            raise AdvisoryFeedError(f"{context}: affected entry must be an object")
        raw_package = affected.get("package")
        if not isinstance(raw_package, dict):
            raise AdvisoryFeedError(f"{context}: 'package' must be an object")
        package_name = raw_package.get("name")
        if not isinstance(package_name, str) or not package_name.strip():
            raise AdvisoryFeedError(f"{context}: package 'name' must be a non-empty string")
        ecosystem = raw_package.get("ecosystem", "PyPI")
        if not isinstance(ecosystem, str) or not ecosystem.strip():
            raise AdvisoryFeedError(f"{context}: package 'ecosystem' must be a non-empty string")
        raw_ranges = affected.get("ranges", [])
        if not isinstance(raw_ranges, list):
            raise AdvisoryFeedError(f"{context}: 'ranges' must be a list")
        ranges: list[AdvisoryRange] = []
        for range_index, raw_range in enumerate(raw_ranges):
            parsed_range = _parse_range(advisory_id, range_index, raw_range)
            if parsed_range is not None:
                ranges.append(parsed_range)
        versions = _parse_versions(advisory_id, affected.get("versions"))
        if not raw_ranges and not versions:
            raise AdvisoryFeedError(f"{context}: affected entry has neither ranges nor versions")
        parsed.append(
            Advisory(
                id=advisory_id,
                package=package_name.strip(),
                ecosystem=ecosystem.strip(),
                summary=summary,
                ranges=tuple(ranges),
                versions=versions,
                aliases=aliases,
            )
        )
    return parsed


def _parse_compact(
    entry: dict[str, Any],
    advisory_id: str,
    summary: str,
    aliases: tuple[str, ...],
) -> list[Advisory]:
    context = f"advisory {advisory_id!r}"
    raw_package = entry.get("package")
    if isinstance(raw_package, dict):
        package_name = raw_package.get("name")
        ecosystem = raw_package.get("ecosystem", entry.get("ecosystem", "PyPI"))
    else:
        package_name = raw_package
        ecosystem = entry.get("ecosystem", "PyPI")
    if not isinstance(package_name, str) or not package_name.strip():
        raise AdvisoryFeedError(f"{context}: 'package' must be a non-empty string")
    if not isinstance(ecosystem, str) or not ecosystem.strip():
        raise AdvisoryFeedError(f"{context}: 'ecosystem' must be a non-empty string")
    introduced = entry.get("introduced", "0")
    events: list[tuple[str, str]] = [
        ("introduced", _validated_version("introduced", introduced, context))
    ]
    for kind in ("fixed", "last_affected", "limit"):
        if kind in entry:
            events.append((kind, _validated_version(kind, entry[kind], context)))
    if len(events) == 1:
        raise AdvisoryFeedError(
            f"{context}: compact advisory needs 'fixed', 'last_affected' or 'limit'"
        )
    versions = _parse_versions(advisory_id, entry.get("versions"))
    return [
        Advisory(
            id=advisory_id,
            package=package_name.strip(),
            ecosystem=ecosystem.strip(),
            summary=summary,
            ranges=(AdvisoryRange(range_type="ECOSYSTEM", events=tuple(events)),),
            versions=versions,
            aliases=aliases,
        )
    ]


def _parse_entry(index: int, entry: Any) -> list[Advisory]:
    if not isinstance(entry, dict):
        raise AdvisoryFeedError(f"advisory[{index}]: entry must be an object")
    raw_id = entry.get("id")
    if not isinstance(raw_id, str) or _ID_RE.fullmatch(raw_id) is None:
        raise AdvisoryFeedError(
            f"advisory[{index}]: 'id' must match [A-Za-z0-9][A-Za-z0-9._:-]{{0,127}}"
        )
    raw_summary = entry.get("summary", entry.get("details", ""))
    if raw_summary is None:
        raw_summary = ""
    if not isinstance(raw_summary, str):
        raise AdvisoryFeedError(f"advisory {raw_id!r}: 'summary' must be a string")
    summary = _sanitize_summary(raw_summary)
    aliases = _parse_aliases(entry.get("aliases"))
    if "affected" in entry:
        return _parse_osv(entry, raw_id, summary, aliases)
    if "package" in entry:
        return _parse_compact(entry, raw_id, summary, aliases)
    raise AdvisoryFeedError(
        f"advisory {raw_id!r}: expected an OSV 'affected' list or a compact 'package'"
    )


def parse_advisory_feed(
    data: Any,
    *,
    source: str = "<advisory-feed>",
    digest: str | None = None,
) -> AdvisoryFeed:
    """Validate an already-parsed advisory document and return an :class:`AdvisoryFeed`.

    Accepted shapes: a JSON array of entries, a single advisory object, or an
    object with an ``advisories`` list and optional ``source``/``retrieved_at``
    metadata.  Each entry is either OSV-style (``affected``) or compact
    (``package``/``introduced``/``fixed``).
    """

    meta_source = source
    retrieved_at: str | None = None
    if isinstance(data, list):
        entries: list[Any] = data
    elif isinstance(data, dict) and "advisories" in data:
        raw_entries = data.get("advisories")
        if not isinstance(raw_entries, list):
            raise AdvisoryFeedError("advisory feed 'advisories' must be a list")
        entries = raw_entries
        raw_source = data.get("source")
        if raw_source is not None:
            if not isinstance(raw_source, str) or not raw_source.strip():
                raise AdvisoryFeedError("advisory feed 'source' must be a non-empty string")
            meta_source = raw_source.strip()
        if "retrieved_at" in data:
            raw_retrieved = data.get("retrieved_at")
            if raw_retrieved is not None and not isinstance(raw_retrieved, str):
                raise AdvisoryFeedError("advisory feed 'retrieved_at' must be a string")
            retrieved_at = raw_retrieved.strip() if isinstance(raw_retrieved, str) else None
            if retrieved_at == "":
                retrieved_at = None
    elif isinstance(data, dict) and "id" in data:
        entries = [data]
    else:
        raise AdvisoryFeedError(
            "advisory feed must be a JSON array, a single advisory object, or an "
            "object with an 'advisories' list"
        )
    if len(entries) > _MAX_ADVISORIES:
        raise AdvisoryFeedError(f"advisory feed has too many entries (max {_MAX_ADVISORIES})")
    advisories: list[Advisory] = []
    has_osv = False
    has_compact = False
    for index, entry in enumerate(entries):
        parsed = _parse_entry(index, entry)
        if isinstance(entry, dict) and "affected" in entry:
            has_osv = True
        else:
            has_compact = True
        advisories.extend(parsed)
    if has_osv and has_compact:
        feed_format = "mixed"
    elif has_compact:
        feed_format = "compact"
    else:
        feed_format = "osv"
    if digest is None:
        canonical = json.dumps(
            data, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
    return AdvisoryFeed(
        advisories=tuple(advisories),
        source=meta_source,
        retrieved_at=retrieved_at,
        digest=digest,
        format=feed_format,
    )


def load_advisory_feed(path: str | Path) -> AdvisoryFeed:
    """Load and validate a local advisory feed file.

    The provenance digest is the SHA-256 of the raw file bytes.
    """

    feed_path = Path(path)
    try:
        raw = feed_path.read_bytes()
    except OSError as exc:
        raise AdvisoryFeedError(f"cannot read advisory feed {feed_path}: {exc}") from exc
    if len(raw) > _MAX_FEED_BYTES:
        raise AdvisoryFeedError(
            f"advisory feed is too large (max {_MAX_FEED_BYTES} bytes): {feed_path}"
        )
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except UnicodeDecodeError as exc:
        raise AdvisoryFeedError(f"advisory feed is not valid UTF-8: {feed_path}") from exc
    except json.JSONDecodeError as exc:
        raise AdvisoryFeedError(
            f"advisory feed is not valid JSON: {feed_path}: {exc.msg} (line {exc.lineno})"
        ) from exc
    return parse_advisory_feed(
        data,
        source=str(feed_path),
        digest=hashlib.sha256(raw).hexdigest(),
    )


def advisory_findings(requirements: RequirementSet, feed: AdvisoryFeed) -> list[AuditFinding]:
    """Match a requirements set against a user-supplied advisory snapshot."""

    findings: list[AuditFinding] = []
    for index, dependency in enumerate(requirements.dependencies):
        matching = feed.advisories_for(dependency.normalized_name)
        if not matching:
            continue
        field = f"dependencies[{index}]"
        if dependency.version is None:
            findings.append(
                AuditFinding(
                    "warning",
                    "advisory-unverifiable",
                    f"package '{dependency.name}' appears in {len(matching)} advisory "
                    "record(s) but the requirement is not pinned to an exact version; "
                    "affectedness cannot be determined",
                    field,
                )
            )
            continue
        version = dependency.version
        if _version_key(version) is None:
            findings.append(
                AuditFinding(
                    "warning",
                    "advisory-unverifiable",
                    f"package '{dependency.name}' version {version!r} is not a supported "
                    "PEP 440 version; advisory affectedness cannot be determined",
                    field,
                )
            )
            continue
        reported: set[str] = set()
        for advisory in matching:
            if advisory.id in reported or not advisory.affects(version):
                continue
            reported.add(advisory.id)
            message = f"package '{dependency.name}' {version} is affected by advisory {advisory.id}"
            if advisory.summary:
                message += f": {advisory.summary}"
            fixed = advisory.fixed_for(version)
            if fixed is not None:
                message += f" (fixed in {fixed})"
            findings.append(AuditFinding("error", f"advisory:{advisory.id}", message, field))
    return findings


__all__ = [
    "Advisory",
    "AdvisoryFeed",
    "AdvisoryFeedError",
    "AdvisoryRange",
    "advisory_findings",
    "load_advisory_feed",
    "parse_advisory_feed",
]

"""Levenshtein-based typosquatting detection over a curated popularity baseline."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from .models import AuditReport
from .popular_packages import POPULAR_PACKAGES

MAX_DISTANCE_SHORT = 1
MAX_DISTANCE_LONG = 2
LONG_NAME_LENGTH = 6
_DECEPTIVE_SUFFIXES = (
    "-mcp",
    "-ai",
    "-sdk",
    "-server",
    "-client",
    "-tools",
    "-tool",
    "-official",
    "-secure",
    "-pro",
    "-py",
)
_DECEPTIVE_PREFIXES = ("mcp-",)


def normalize_package_name(name: str) -> str:
    return name.strip().lower().replace("_", "-").replace(".", "-")


def levenshtein_distance(left: str, right: str, *, cutoff: int | None = None) -> int:
    """Classic dynamic-programming Levenshtein distance.

    ``cutoff`` lets the caller stop early when distances are already too large
    to matter for typosquatting.  It returns ``cutoff + 1`` in that case.
    """

    left = normalize_package_name(left)
    right = normalize_package_name(right)
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    if abs(len(left) - len(right)) > (cutoff if cutoff is not None else 10**9):
        return (cutoff if cutoff is not None else 10**9) + 1
    previous = list(range(len(right) + 1))
    for row, left_char in enumerate(left, start=1):
        current = [row]
        row_min = current[0]
        for column, right_char in enumerate(right, start=1):
            insertion = current[column - 1] + 1
            deletion = previous[column] + 1
            substitution = previous[column - 1] + (left_char != right_char)
            value = min(insertion, deletion, substitution)
            current.append(value)
            row_min = min(row_min, value)
        if cutoff is not None and row_min > cutoff:
            return cutoff + 1
        previous = current
    return previous[-1]


@dataclass(frozen=True)
class TyposquatMatch:
    dependency: str
    popular_package: str
    distance: int

    def to_dict(self) -> dict[str, object]:
        return {
            "dependency": self.dependency,
            "popular_package": self.popular_package,
            "distance": self.distance,
        }


class TyposquattingError(ValueError):
    """Raised when a dependency is one or two edits from a popular package."""

    def __init__(self, matches: tuple[TyposquatMatch, ...], report: AuditReport) -> None:
        self.matches = matches
        self.report = report
        details = "; ".join(
            f"{match.dependency} ~ {match.popular_package} (distance {match.distance})"
            for match in matches
        )
        super().__init__(f"probable typosquatting: {details}")


def _max_distance(name: str) -> int:
    return MAX_DISTANCE_LONG if len(name) >= LONG_NAME_LENGTH else MAX_DISTANCE_SHORT


def is_known_package(name: str, *, whitelist: Iterable[str] = POPULAR_PACKAGES) -> bool:
    normalized = normalize_package_name(name)
    return normalized in {normalize_package_name(item) for item in whitelist}


def _affix_squat(normalized: str, known: set[str]) -> tuple[str, int] | None:
    for suffix in _DECEPTIVE_SUFFIXES:
        if normalized.endswith(suffix):
            base = normalized[: -len(suffix)]
            if base in known:
                return base, len(suffix)
    for prefix in _DECEPTIVE_PREFIXES:
        if normalized.startswith(prefix):
            base = normalized[len(prefix) :]
            if base in known:
                return base, len(prefix)
    return None


def find_typosquat(
    name: str,
    *,
    whitelist: Iterable[str] = POPULAR_PACKAGES,
) -> TyposquatMatch | None:
    normalized = normalize_package_name(name)
    known = {normalize_package_name(item) for item in whitelist}
    if normalized in known or len(normalized) < 3:
        return None
    affix = _affix_squat(normalized, known)
    if affix is not None:
        return TyposquatMatch(
            dependency=name,
            popular_package=affix[0],
            distance=affix[1],
        )
    best: tuple[int, str] | None = None
    limit = _max_distance(normalized)
    for candidate in known:
        if abs(len(candidate) - len(normalized)) > limit:
            continue
        distance = levenshtein_distance(normalized, candidate, cutoff=limit)
        if distance == 0:
            return None
        if distance <= limit and (best is None or distance < best[0]):
            best = (distance, candidate)
    if best is None:
        return None
    return TyposquatMatch(
        dependency=name,
        popular_package=best[1],
        distance=best[0],
    )


def detect_typosquats(
    dependencies: Iterable[str],
    *,
    whitelist: Iterable[str] = POPULAR_PACKAGES,
) -> tuple[TyposquatMatch, ...]:
    known = tuple(whitelist)
    matches: list[TyposquatMatch] = []
    seen: set[str] = set()
    for dependency in dependencies:
        normalized = normalize_package_name(dependency)
        if normalized in seen:
            continue
        seen.add(normalized)
        match = find_typosquat(dependency, whitelist=known)
        if match is not None:
            matches.append(match)
    return tuple(matches)


__all__ = [
    "POPULAR_PACKAGES",
    "TyposquatMatch",
    "TyposquattingError",
    "detect_typosquats",
    "find_typosquat",
    "is_known_package",
    "levenshtein_distance",
    "normalize_package_name",
]

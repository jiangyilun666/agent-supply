from __future__ import annotations

import pytest

from agent_supply.models import AuditFinding, AuditReport
from agent_supply.popular_packages import POPULAR_PACKAGES
from agent_supply.typosquat import (
    TyposquatMatch,
    TyposquattingError,
    detect_typosquats,
    find_typosquat,
    is_known_package,
    levenshtein_distance,
    normalize_package_name,
)


def test_popular_package_baseline_is_extended_for_ai_and_mcp() -> None:
    assert len(POPULAR_PACKAGES) >= 500
    assert len(set(POPULAR_PACKAGES)) == len(POPULAR_PACKAGES)
    for package in (
        "requests",
        "flask",
        "numpy",
        "mcp",
        "fastmcp",
        "anthropic",
        "openai",
        "langchain",
        "langchain-core",
        "llama-index",
        "crewai",
        "mcp-server-git",
        "mcp-server-filesystem",
    ):
        assert package in POPULAR_PACKAGES


def test_normalize_package_name() -> None:
    assert normalize_package_name("Requests") == "requests"
    assert normalize_package_name("zope.interface_test") == "zope-interface-test"


@pytest.mark.parametrize(
    ("left", "right", "distance"),
    [
        ("", "", 0),
        ("", "abc", 3),
        ("abc", "", 3),
        ("abc", "abc", 0),
        ("kitten", "sitting", 3),
        ("reqeusts", "requests", 2),
        ("colourama", "colorama", 1),
        ("requests", "requests", 0),
    ],
)
def test_levenshtein_distance(left: str, right: str, distance: int) -> None:
    assert levenshtein_distance(left, right) == distance
    assert levenshtein_distance(right, left) == distance


def test_levenshtein_cutoff() -> None:
    assert levenshtein_distance("abcdef", "uvwxyz", cutoff=1) == 2
    assert levenshtein_distance("abc", "abcdefghij", cutoff=2) == 3


def test_find_typosquat_matches_popular_packages() -> None:
    requests_match = find_typosquat("reqeusts")
    assert requests_match is not None
    assert requests_match.popular_package == "requests"
    assert requests_match.distance == 2
    assert requests_match.to_dict()["dependency"] == "reqeusts"

    colorama_match = find_typosquat("colourama")
    assert colorama_match is not None
    assert colorama_match.popular_package == "colorama"
    assert colorama_match.distance == 1

    mcp_match = find_typosquat("langchain-core-mcp")
    assert mcp_match is not None
    assert mcp_match.popular_package == "langchain-core"
    assert mcp_match.distance == 4

    assert is_known_package("langchain-core")
    assert not is_known_package("langchain-core-mcp")
    assert find_typosquat("requests") is None
    assert find_typosquat("flask") is None
    assert find_typosquat("totally-unrelated-package-name") is None
    assert find_typosquat("a") is None


def test_find_typosquat_with_custom_whitelist() -> None:
    match = find_typosquat("my-packag", whitelist=("my-package",))
    assert match is not None and match.popular_package == "my-package"
    assert find_typosquat("my-packag", whitelist=("unrelated",)) is None


def test_detect_typosquats_deduplicates() -> None:
    matches = detect_typosquats(["reqeusts", "reqeusts", "requests", "colourama"])
    assert [match.dependency for match in matches] == ["reqeusts", "colourama"]


def test_typosquatting_error_carries_report() -> None:
    report = AuditReport(
        "requirements",
        "requirements.txt",
        "",
        (AuditFinding("error", "typosquatting", "bad"),),
    )
    match = TyposquatMatch("reqeusts", "requests", 2)
    error = TyposquattingError((match,), report)
    assert "reqeusts" in str(error)
    assert error.report is report
    assert error.matches == (match,)

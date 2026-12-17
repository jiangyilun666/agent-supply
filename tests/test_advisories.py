from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

import agent_supply.advisories as advisories_module
from agent_supply.advisories import (
    Advisory,
    AdvisoryFeed,
    AdvisoryFeedError,
    AdvisoryRange,
    advisory_findings,
    load_advisory_feed,
    parse_advisory_feed,
)
from agent_supply.dependencies import (
    DependencyAuditor,
    audit_requirements_file,
    load_requirements,
)


def osv_record(
    advisory_id: str = "GHSA-aaaa-bbbb-cccc",
    *,
    package: str = "requests",
    ecosystem: str = "PyPI",
    events: list[dict[str, str]] | None = None,
    versions: list[str] | None = None,
    summary: str = "demo advisory",
    ranges: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if events is None:
        events = [{"introduced": "0"}, {"fixed": "2.32.4"}]
    affected: dict[str, Any] = {
        "package": {"ecosystem": ecosystem, "name": package},
        "ranges": ranges if ranges is not None else [{"type": "ECOSYSTEM", "events": events}],
    }
    if versions is not None:
        affected["versions"] = versions
    return {
        "schema_version": "1.6.0",
        "id": advisory_id,
        "summary": summary,
        "affected": [affected],
    }


def write_feed(tmp_path: Path, data: Any, name: str = "feed.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def requirements_file(tmp_path: Path, lines: list[str], name: str = "requirements.txt") -> Path:
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def feed_for(tmp_path: Path, records: list[dict[str, Any]]) -> AdvisoryFeed:
    return load_advisory_feed(write_feed(tmp_path, records))


def audit_codes(tmp_path: Path, requirement: str, records: list[dict[str, Any]]) -> list[str]:
    feed = feed_for(tmp_path, records)
    requirements = load_requirements(requirements_file(tmp_path, [requirement]))
    report = DependencyAuditor().audit(requirements, advisories=feed, ignore_unknown=True)
    return [finding.code for finding in report.findings]


# ---------------------------------------------------------------------------
# Feed shapes and provenance
# ---------------------------------------------------------------------------


def test_osv_feed_round_trip_and_provenance(tmp_path: Path) -> None:
    path = write_feed(tmp_path, [osv_record()])
    raw = path.read_bytes()
    feed = load_advisory_feed(path)
    assert feed.format == "osv"
    assert feed.advisory_count == 1
    assert feed.source == str(path)
    assert feed.retrieved_at is None
    assert feed.digest == hashlib.sha256(raw).hexdigest()
    provenance = feed.to_provenance()
    assert provenance["digest"] == "sha256:" + hashlib.sha256(raw).hexdigest()
    assert provenance["offline_snapshot"] is True
    assert provenance["format"] == "osv"
    assert provenance["advisory_count"] == 1
    assert provenance["retrieved_at"] is None
    assert provenance["source"] == str(path)


def test_wrapper_feed_with_metadata(tmp_path: Path) -> None:
    data = {
        "source": "internal-snapshot-2026-12",
        "retrieved_at": "2026-12-01T00:00:00Z",
        "advisories": [
            {
                "id": "INT-2026-001",
                "package": "requests",
                "summary": "compact advisory",
                "introduced": "0",
                "fixed": "2.32.4",
            }
        ],
    }
    feed = load_advisory_feed(write_feed(tmp_path, data))
    assert feed.format == "compact"
    assert feed.source == "internal-snapshot-2026-12"
    assert feed.retrieved_at == "2026-12-01T00:00:00Z"
    provenance = feed.to_provenance()
    assert provenance["source"] == "internal-snapshot-2026-12"
    assert provenance["retrieved_at"] == "2026-12-01T00:00:00Z"
    assert provenance["offline_snapshot"] is True


def test_single_object_and_mixed_shapes() -> None:
    single = parse_advisory_feed(osv_record())
    assert single.format == "osv"
    assert single.source == "<advisory-feed>"
    assert single.advisory_count == 1
    assert len(single.digest) == 64

    mixed = parse_advisory_feed(
        [
            osv_record("GHSA-mixed-1"),
            {"id": "COMPACT-1", "package": "flask", "fixed": "3.1.0"},
        ]
    )
    assert mixed.format == "mixed"
    assert mixed.advisory_count == 2

    compact_only = parse_advisory_feed([{"id": "COMPACT-2", "package": "flask", "fixed": "3.1.0"}])
    assert compact_only.format == "compact"

    wrapper_osv = parse_advisory_feed(
        {"source": "mirror", "advisories": [osv_record("GHSA-wrap-1")]}
    )
    assert wrapper_osv.format == "osv"
    assert wrapper_osv.source == "mirror"


def test_retrieved_at_empty_and_none(tmp_path: Path) -> None:
    for value, expected in (("", None), (None, None), ("  2026-12-01  ", "2026-12-01")):
        feed = parse_advisory_feed(
            {"retrieved_at": value, "advisories": [{"id": "A-1", "package": "x", "fixed": "1.0"}]}
        )
        assert feed.retrieved_at == expected


def test_summary_fallback_aliases_and_empty_summary() -> None:
    feed = parse_advisory_feed(
        [
            {
                "id": "A-details",
                "package": "requests",
                "fixed": "1.0",
                "details": "details fallback text",
                "aliases": ["CVE-2026-0001", "GHSA-0000"],
            },
            {
                "id": "A-nosummary",
                "package": "flask",
                "fixed": "1.0",
                "summary": None,
            },
        ]
    )
    first = feed.advisories_for("requests")[0]
    assert first.summary == "details fallback text"
    assert first.aliases == ("CVE-2026-0001", "GHSA-0000")
    second = feed.advisories_for("flask")[0]
    assert second.summary == ""
    assert second.aliases == ()


def test_compact_package_as_object() -> None:
    feed = parse_advisory_feed(
        {
            "advisories": [
                {
                    "id": "OBJ-1",
                    "package": {"name": "requests", "ecosystem": "PyPI"},
                    "fixed": "2.32.4",
                    "summary": "object package form",
                }
            ]
        }
    )
    advisories = feed.advisories_for("requests")
    assert len(advisories) == 1
    assert advisories[0].affects("2.32.3")
    assert not advisories[0].affects("2.32.4")
    assert advisories[0].fixed_for("2.32.3") == "2.32.4"


# ---------------------------------------------------------------------------
# Version matching
# ---------------------------------------------------------------------------


def test_introduced_fixed_matching(tmp_path: Path) -> None:
    records = [osv_record("GHSA-range-1", events=[{"introduced": "0"}, {"fixed": "2.32.4"}])]
    assert audit_codes(tmp_path, "requests==2.32.3", records) == ["advisory:GHSA-range-1"]
    assert audit_codes(tmp_path, "requests==2.32.4", records) == ["dependency-policy-clean"]
    assert audit_codes(tmp_path, "requests==2.32.5", records) == ["dependency-policy-clean"]
    assert audit_codes(tmp_path, "requests==2.0.0", records) == ["advisory:GHSA-range-1"]


def test_multiple_ranges_and_last_affected_limit(tmp_path: Path) -> None:
    events = [
        {"introduced": "1.0"},
        {"fixed": "1.5"},
        {"introduced": "2.0"},
        {"fixed": "2.1"},
    ]
    records = [osv_record("GHSA-multi-1", package="demo", events=events)]
    assert audit_codes(tmp_path, "demo==0.9", records) == ["dependency-policy-clean"]
    assert audit_codes(tmp_path, "demo==1.2", records) == ["advisory:GHSA-multi-1"]
    assert audit_codes(tmp_path, "demo==1.5", records) == ["dependency-policy-clean"]
    assert audit_codes(tmp_path, "demo==1.9", records) == ["dependency-policy-clean"]
    assert audit_codes(tmp_path, "demo==2.0", records) == ["advisory:GHSA-multi-1"]
    assert audit_codes(tmp_path, "demo==2.1", records) == ["dependency-policy-clean"]

    last_affected = [
        osv_record(
            "GHSA-last-1", package="demo", events=[{"introduced": "1.0"}, {"last_affected": "1.4"}]
        )
    ]
    assert audit_codes(tmp_path, "demo==1.4", last_affected) == ["advisory:GHSA-last-1"]
    assert audit_codes(tmp_path, "demo==1.5", last_affected) == ["dependency-policy-clean"]

    limit = [
        osv_record("GHSA-limit-1", package="demo", events=[{"introduced": "1.0"}, {"limit": "1.5"}])
    ]
    assert audit_codes(tmp_path, "demo==1.4", limit) == ["advisory:GHSA-limit-1"]
    assert audit_codes(tmp_path, "demo==1.5", limit) == ["dependency-policy-clean"]


def test_explicit_versions_list(tmp_path: Path) -> None:
    record = osv_record(
        "GHSA-versions-1",
        package="demo",
        ranges=[],
        versions=["1.0.0", "1.0.1"],
    )
    records = [record]
    assert audit_codes(tmp_path, "demo==1.0.0", records) == ["advisory:GHSA-versions-1"]
    assert audit_codes(tmp_path, "demo==1.0.1", records) == ["advisory:GHSA-versions-1"]
    assert audit_codes(tmp_path, "demo==1.0.2", records) == ["dependency-policy-clean"]


def test_version_ordering_for_pre_post_dev_epoch_and_local(tmp_path: Path) -> None:
    records = [
        osv_record("GHSA-order-1", package="demo", events=[{"introduced": "0"}, {"fixed": "1.0.0"}])
    ]
    # Pre-releases sort before the final release and are therefore affected.
    assert audit_codes(tmp_path, "demo==1.0.0rc1", records) == ["advisory:GHSA-order-1"]
    assert audit_codes(tmp_path, "demo==1.0.0a2", records) == ["advisory:GHSA-order-1"]
    assert audit_codes(tmp_path, "demo==1.0.0.dev3", records) == ["advisory:GHSA-order-1"]
    # Final, post and local releases sort at/after the fix.
    assert audit_codes(tmp_path, "demo==1.0.0", records) == ["dependency-policy-clean"]
    assert audit_codes(tmp_path, "demo==1.0.0.post1", records) == ["dependency-policy-clean"]
    assert audit_codes(tmp_path, "demo==1.0.0+local", records) == ["dependency-policy-clean"]
    assert audit_codes(tmp_path, "demo==1.1.0", records) == ["dependency-policy-clean"]
    # A "v" prefix is accepted.
    assert audit_codes(tmp_path, "demo==v0.9.0", records) == ["advisory:GHSA-order-1"]

    epoch_record = [
        osv_record("GHSA-epoch-1", package="demo", events=[{"introduced": "0"}, {"fixed": "2!1.0"}])
    ]
    assert audit_codes(tmp_path, "demo==1!9.0", epoch_record) == ["advisory:GHSA-epoch-1"]
    assert audit_codes(tmp_path, "demo==2!1.0", epoch_record) == ["dependency-policy-clean"]


def test_versions_list_with_unordered_events() -> None:
    advisory = Advisory(
        id="A-1",
        package="demo",
        ecosystem="PyPI",
        summary="",
        ranges=(
            AdvisoryRange(
                "ECOSYSTEM",
                (("fixed", "1.5"), ("introduced", "1.0"), ("fixed", "2.0"), ("introduced", "1.8")),
            ),
        ),
    )
    assert advisory.affects("1.2")
    assert not advisory.affects("1.5")
    assert advisory.affects("1.9")
    assert not advisory.affects("2.0")
    assert advisory.fixed_for("1.2") == "1.5"
    assert advisory.fixed_for("1.9") == "2.0"
    assert advisory.fixed_for("2.5") is None
    assert not advisory.affects("not-a-version")
    assert advisory.fixed_for("not-a-version") is None


def test_ecosystem_filter_and_name_normalization(tmp_path: Path) -> None:
    records = [
        osv_record("GHSA-npm-1", package="requests", ecosystem="npm"),
        osv_record("GHSA-name-1", package="My_Pkg.Name"),
    ]
    feed = feed_for(tmp_path, records)
    assert feed.advisories_for("my-pkg-name") == (feed.advisories[1],)
    requirements = load_requirements(requirements_file(tmp_path, ["my-pkg-name==1.0.0"]))
    findings = advisory_findings(requirements, feed)
    assert [finding.code for finding in findings] == ["advisory:GHSA-name-1"]
    requirements = load_requirements(requirements_file(tmp_path, ["requests==1.0.0"], "r2.txt"))
    assert advisory_findings(requirements, feed) == []


def test_other_range_types_are_accepted_but_not_matched() -> None:
    record = osv_record(
        "GHSA-git-1",
        package="demo",
        ranges=[{"type": "GIT", "events": [{"introduced": "abc123"}, {"fixed": "def456"}]}],
        versions=["1.0.0"],
    )
    feed = parse_advisory_feed([record])
    advisory = feed.advisories[0]
    assert advisory.ranges == ()
    assert advisory.affects("1.0.0")
    assert not advisory.affects("2.0.0")


# ---------------------------------------------------------------------------
# Findings and reports
# ---------------------------------------------------------------------------


def test_advisory_finding_message_and_report(tmp_path: Path) -> None:
    record = osv_record(
        "GHSA-msg-1",
        events=[{"introduced": "0"}, {"fixed": "2.32.4"}],
        summary="request smuggling in demo client\nsecond line",
    )
    feed = load_advisory_feed(write_feed(tmp_path, [record]))
    requirements = requirements_file(tmp_path, ["requests==2.32.3"])
    report = DependencyAuditor().audit(
        load_requirements(requirements), source=str(requirements), advisories=feed
    )
    assert report.exit_code == 1
    finding = report.findings[0]
    assert finding.severity == "error"
    assert finding.code == "advisory:GHSA-msg-1"
    assert finding.field == "dependencies[0]"
    assert "requests" in finding.message
    assert "2.32.3" in finding.message
    assert "request smuggling in demo client second line" in finding.message
    assert "fixed in 2.32.4" in finding.message
    assert report.to_dict()["summary"]["errors"] == 1


def test_long_summary_is_truncated_and_sanitized() -> None:
    feed = parse_advisory_feed(
        [
            {
                "id": "A-LONG",
                "package": "demo",
                "fixed": "2.0",
                "summary": "x" * 500 + "\x00\x01",
            }
        ]
    )
    assert len(feed.advisories[0].summary) == 200
    assert feed.advisories[0].summary.endswith("...")
    assert all(character >= " " for character in feed.advisories[0].summary)


def test_clean_requirements_remain_ok(tmp_path: Path) -> None:
    feed = feed_for(tmp_path, [osv_record("GHSA-clean-1")])
    requirements = requirements_file(tmp_path, ["requests==2.32.4"])
    report = audit_requirements_file(requirements, advisories=feed)
    assert report.ok
    assert [finding.code for finding in report.findings] == ["dependency-policy-clean"]


def test_unpinned_and_unverifiable_versions(tmp_path: Path) -> None:
    records = [osv_record("GHSA-unpinned-1", package="requests")]
    feed = feed_for(tmp_path, records)
    requirements = load_requirements(requirements_file(tmp_path, ["requests>=2.0"]))
    findings = advisory_findings(requirements, feed)
    assert [finding.code for finding in findings] == ["advisory-unverifiable"]
    assert findings[0].severity == "warning"
    assert "not pinned" in findings[0].message

    weird = load_requirements(requirements_file(tmp_path, ["requests==2.32.3-custom"], "r2.txt"))
    findings = advisory_findings(weird, feed)
    assert [finding.code for finding in findings] == ["advisory-unverifiable"]
    assert findings[0].severity == "warning"
    assert "PEP 440" in findings[0].message

    # No advisory for the package -> no warning at all.
    unrelated = load_requirements(requirements_file(tmp_path, ["flask>=3.0"], "r3.txt"))
    assert advisory_findings(unrelated, feed) == []


def test_direct_url_dependency_is_unverifiable(tmp_path: Path) -> None:
    feed = feed_for(tmp_path, [osv_record("GHSA-url-1", package="requests")])
    requirements = load_requirements(
        requirements_file(tmp_path, ["requests @ https://example.invalid/requests.whl"])
    )
    findings = advisory_findings(requirements, feed)
    assert all(finding.code == "advisory-unverifiable" for finding in findings)
    assert any("not pinned" in finding.message for finding in findings)


def test_multiple_affected_entries_and_deduplication(tmp_path: Path) -> None:
    record = {
        "id": "GHSA-dup-1",
        "summary": "duplicate affected entries",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "requests"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.4"}]}
                ],
            },
            {
                "package": {"ecosystem": "PyPI", "name": "Requests"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.32.4"}]}
                ],
            },
        ],
    }
    feed = parse_advisory_feed([record])
    assert len(feed.advisories) == 2
    assert feed.advisory_count == 1
    requirements = load_requirements(requirements_file(tmp_path, ["requests==2.32.3"]))
    findings = advisory_findings(requirements, feed)
    assert [finding.code for finding in findings] == ["advisory:GHSA-dup-1"]


def test_multi_package_osv_record(tmp_path: Path) -> None:
    record = {
        "id": "GHSA-multi-pkg-1",
        "summary": "affects two packages",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "requests"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.4"}]}
                ],
            },
            {
                "package": {"ecosystem": "PyPI", "name": "urllib3"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.2.2"}]}
                ],
            },
        ],
    }
    feed = parse_advisory_feed([record])
    requirements = load_requirements(
        requirements_file(tmp_path, ["requests==2.32.3", "urllib3==2.2.1"])
    )
    findings = advisory_findings(requirements, feed)
    assert [finding.code for finding in findings] == ["advisory:GHSA-multi-pkg-1"] * 2
    assert {finding.field for finding in findings} == {"dependencies[0]", "dependencies[1]"}


# ---------------------------------------------------------------------------
# Malformed feeds
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        "not a feed",
        42,
        None,
        {},
        {"advisories": "nope"},
        {"advisories": [{"summary": "missing id"}]},
        {"advisories": [{"id": "bad id", "package": "requests", "fixed": "1.0"}]},
        {"advisories": [{"id": "", "package": "requests", "fixed": "1.0"}]},
        {"advisories": [{"id": "A-1", "summary": 5, "package": "requests", "fixed": "1.0"}]},
        {"advisories": [{"id": "A-1", "summary": "neither affected nor package"}]},
        {"advisories": ["not-an-object"]},
        {"advisories": [{"id": "A-1", "affected": []}]},
        {"advisories": [{"id": "A-1", "affected": "nope"}]},
        {"advisories": [{"id": "A-1", "affected": ["nope"]}]},
        {"advisories": [{"id": "A-1", "affected": [{"package": "requests"}]}]},
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": [{"type": "ECOSYSTEM", "events": []}],
                        }
                    ],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [{"package": {"ecosystem": "PyPI", "name": "requests"}}],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": "nope",
                        }
                    ],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": ["nope"],
                        }
                    ],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": [{"type": "BOGUS", "events": [{"introduced": "0"}]}],
                        }
                    ],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": [{"type": "ECOSYSTEM", "events": ["nope"]}],
                        }
                    ],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": [
                                {"type": "ECOSYSTEM", "events": [{"introduced": "0", "fixed": "1"}]}
                            ],
                        }
                    ],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"bogus": "1.0"}]}],
                        }
                    ],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": 1}]}],
                        }
                    ],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": [
                                {"type": "ECOSYSTEM", "events": [{"fixed": "not-a-version"}]}
                            ],
                        }
                    ],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": [
                                {"type": "ECOSYSTEM", "events": [{"introduced": "not-a-version"}]}
                            ],
                        }
                    ],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "", "name": "requests"},
                            "versions": ["1.0"],
                        }
                    ],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "versions": "1.0",
                        }
                    ],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "versions": ["not-a-version"],
                        }
                    ],
                }
            ]
        },
        {"advisories": [{"id": "A-1", "package": "requests"}]},
        {"advisories": [{"id": "A-1", "package": "", "fixed": "1.0"}]},
        {"advisories": [{"id": "A-1", "package": "requests", "ecosystem": 5, "fixed": "1.0"}]},
        {"advisories": [{"id": "A-1", "package": "requests", "fixed": "not-a-version"}]},
        {"advisories": [{"id": "A-1", "package": "requests", "introduced": "bad", "fixed": "1.0"}]},
        {"advisories": [{"id": "A-1", "package": "requests", "fixed": "1.0", "aliases": "x"}]},
        {"advisories": [{"id": "A-1", "package": "requests", "fixed": 1}]},
        {"advisories": [{"id": "A-1", "package": "requests", "introduced": 5, "fixed": "1.0"}]},
        {"advisories": [{"id": "A-1", "package": "requests", "fixed": "1.0", "versions": [""]}]},
        {"advisories": [], "source": ""},
        {"advisories": [], "source": 5},
        {"advisories": [], "retrieved_at": 5},
    ],
)
def test_malformed_feeds_are_rejected(data: Any) -> None:
    with pytest.raises(AdvisoryFeedError):
        parse_advisory_feed(data)


def test_too_many_advisories_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(advisories_module, "_MAX_ADVISORIES", 1)
    data = [
        {"id": "A-1", "package": "requests", "fixed": "1.0"},
        {"id": "A-2", "package": "flask", "fixed": "2.0"},
    ]
    with pytest.raises(AdvisoryFeedError, match="too many entries"):
        parse_advisory_feed(data)


def test_load_feed_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(AdvisoryFeedError, match="cannot read advisory feed"):
        load_advisory_feed(tmp_path / "missing.json")

    invalid = tmp_path / "invalid.json"
    invalid.write_text("{not json", encoding="utf-8")
    with pytest.raises(AdvisoryFeedError, match="not valid JSON"):
        load_advisory_feed(invalid)

    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(AdvisoryFeedError, match="not valid UTF-8"):
        load_advisory_feed(binary)

    valid = write_feed(tmp_path, [osv_record("GHSA-size-1")], name="valid.json")
    monkeypatch.setattr(advisories_module, "_MAX_FEED_BYTES", 10)
    with pytest.raises(AdvisoryFeedError, match="too large"):
        load_advisory_feed(valid)


def test_advisory_range_validation_helpers() -> None:
    with pytest.raises(AdvisoryFeedError, match=r"affected\[0\]: 'package' must be an object"):
        parse_advisory_feed(
            [{"id": "A-1", "affected": [{"package": "requests", "versions": ["1.0"]}]}]
        )
    with pytest.raises(AdvisoryFeedError, match="package 'name' must be a non-empty string"):
        parse_advisory_feed(
            [{"id": "A-1", "affected": [{"package": {"ecosystem": "PyPI"}, "versions": ["1.0"]}]}]
        )
    with pytest.raises(AdvisoryFeedError, match="'ranges' must be a list"):
        parse_advisory_feed(
            [
                {
                    "id": "A-1",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": {"type": "ECOSYSTEM"},
                        }
                    ],
                }
            ]
        )
    with pytest.raises(AdvisoryFeedError, match="'affected' must be a non-empty list"):
        parse_advisory_feed([{"id": "A-1", "affected": {}}])


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_audit_deps_with_advisories(tmp_path: Path, capsys) -> None:
    from agent_supply.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main

    feed_path = write_feed(tmp_path, [osv_record("GHSA-cli-1", summary="cli advisory")])
    vulnerable = requirements_file(tmp_path, ["requests==2.32.3"], "vulnerable.txt")
    assert main(["audit-deps", str(vulnerable), "--advisories", str(feed_path)]) == EXIT_FINDINGS
    output = capsys.readouterr().out
    assert "advisory:GHSA-cli-1" in output
    assert "Advisory feed: source=" in output
    assert "offline user-supplied snapshot" in output
    assert "digest=sha256:" in output

    assert (
        main(
            [
                "audit-deps",
                str(vulnerable),
                "--advisories",
                str(feed_path),
                "--json",
            ]
        )
        == EXIT_FINDINGS
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["exit_code"] == 1
    assert payload["advisory_feed"]["source"] == str(feed_path)
    assert (
        payload["advisory_feed"]["digest"]
        == "sha256:" + hashlib.sha256(feed_path.read_bytes()).hexdigest()
    )
    assert payload["advisory_feed"]["offline_snapshot"] is True
    codes = [finding["code"] for finding in payload["findings"]]
    assert "advisory:GHSA-cli-1" in codes

    clean = requirements_file(tmp_path, ["requests==2.32.4"], "clean.txt")
    assert main(["audit-deps", str(clean), "--advisories", str(feed_path)]) == EXIT_OK
    assert "dependency-policy-clean" in capsys.readouterr().out

    bad_feed = tmp_path / "bad.json"
    bad_feed.write_text("[]", encoding="utf-8")
    assert main(["audit-deps", str(clean), "--advisories", str(bad_feed)]) == EXIT_OK
    assert "dependency-policy-clean" in capsys.readouterr().out
    # A feed with a malformed entry is an input error, not a finding.
    bad_feed.write_text('[{"id": "A-1"}]', encoding="utf-8")
    assert main(["audit-deps", str(clean), "--advisories", str(bad_feed), "--json"]) == EXIT_ERROR
    error_payload = json.loads(capsys.readouterr().out)
    assert error_payload["error"]["type"] == "AdvisoryFeedError"

    assert main(["audit-deps", str(clean), "--advisories", str(tmp_path / "no.json")]) == EXIT_ERROR
    assert "cannot read advisory feed" in capsys.readouterr().err

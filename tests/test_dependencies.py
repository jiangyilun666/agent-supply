from __future__ import annotations

from pathlib import Path

import pytest

from agent_supply.dependencies import (
    DependencyAuditor,
    DependencyParseError,
    DependencyParser,
    audit_requirements_file,
    build_cyclonedx_sbom,
    is_public_index,
    load_requirements,
    sbom_for_file,
)
from agent_supply.typosquat import (
    TyposquattingError,
    find_typosquat,
    levenshtein_distance,
)


def test_parse_basic_requirements(requirements_text: str) -> None:
    requirements = DependencyParser().parse_text(requirements_text)
    assert requirements.index_url == "https://pypi.org/simple"
    names = [dependency.normalized_name for dependency in requirements.dependencies]
    assert names == [
        "acme-internal-billing",
        "requests",
        "reqeusts",
        "flask",
        "agent-tool",
    ]
    billing = requirements.dependencies[0]
    assert billing.private is True
    assert billing.specifier == ">=1.0"
    assert billing.version is None
    assert requirements.dependencies[1].version == "2.32.3"
    assert requirements.dependencies[4].direct_url is not None


def test_parse_extras_markers_and_direct_references(tmp_path: Path) -> None:
    text = """
# comment
requests[security, socks]==2.32.3 ; python_version >= "3.9"
flask>=2.0,<4
pkg @ https://example.test/pkg.whl
https://example.test/tool.whl#egg=tool
-e git+https://example.test/repo.git#egg=editable_pkg
"""
    requirements = DependencyParser().parse_text(text, source="requirements.txt")
    requests = requirements.dependencies[0]
    assert requests.extras == ("security", "socks")
    assert requests.marker == 'python_version >= "3.9"'
    assert requirements.dependencies[1].version is None
    assert requirements.dependencies[1].specifier == ">=2.0, <4"
    assert requirements.dependencies[2].direct_url == "https://example.test/pkg.whl"
    assert requirements.dependencies[3].normalized_name == "tool"
    assert requirements.dependencies[4].editable is True


def test_parse_index_options_apply_globally() -> None:
    text = """
pkg==1.0
--index-url https://internal.example/simple
--extra-index-url https://pypi.org/simple
other==2.0
"""
    requirements = DependencyParser().parse_text(text)
    assert requirements.index_url == "https://internal.example/simple"
    assert requirements.extra_index_urls == ("https://pypi.org/simple",)
    assert all(
        dependency.source == "https://internal.example/simple"
        for dependency in requirements.dependencies
    )


def test_parse_no_index_and_direct_url() -> None:
    requirements = DependencyParser().parse_text(
        "--no-index\nhttps://example.test/pkg.whl#egg=pkg\n"
    )
    assert requirements.no_index is True
    assert requirements.dependencies[0].source is None
    assert requirements.dependencies[0].direct_url is not None


def test_parse_include_and_cycle(tmp_path: Path) -> None:
    base = tmp_path / "requirements.txt"
    included = tmp_path / "included.txt"
    included.write_text("flask==3.0.0\n", encoding="utf-8")
    base.write_text("-r included.txt\nrequests==2.32.3\n", encoding="utf-8")
    requirements = DependencyParser().parse_file(base)
    assert [d.normalized_name for d in requirements.dependencies] == ["flask", "requests"]
    assert len(requirements.source_files) == 2

    included.write_text("-r requirements.txt\n", encoding="utf-8")
    with pytest.raises(DependencyParseError, match="recursive"):
        DependencyParser().parse_file(base)


def test_parse_constraints_file(tmp_path: Path) -> None:
    constraints = tmp_path / "constraints.txt"
    constraints.write_text("requests==2.32.3\n", encoding="utf-8")
    path = tmp_path / "requirements.txt"
    path.write_text("-c constraints.txt\nrequests==2.32.3\n", encoding="utf-8")
    assert DependencyParser().parse_file(path).dependencies[0].version == "2.32.3"
    path.write_text("-c missing.txt\n", encoding="utf-8")
    with pytest.raises(DependencyParseError, match="constraint"):
        DependencyParser().parse_file(path)


def test_parse_hashes_and_require_hashes() -> None:
    digest = "a" * 64
    text = (
        "--require-hashes\n"
        "pkg==1.0 \\\n"
        f"    --hash=sha256:{digest} \\\n"
        f"    --hash=sha512:{'b' * 128}\n"
    )
    requirements = DependencyParser().parse_text(text)
    assert requirements.require_hashes is True
    dependency = requirements.dependencies[0]
    assert dependency.hashes == ("sha256:" + digest, "sha512:" + "b" * 128)
    report = DependencyAuditor().audit(requirements)
    assert not any(f.code == "missing-hashes" for f in report.findings)


def test_parse_hash_on_following_line() -> None:
    digest = "c" * 64
    requirements = DependencyParser().parse_text(f"pkg==1.0\n--hash=sha256:{digest}\n")
    assert requirements.dependencies[0].hashes == ("sha256:" + digest,)


def test_parse_hash_without_requirement_is_error() -> None:
    with pytest.raises(DependencyParseError, match="hash without"):
        DependencyParser().parse_text("--hash=sha256:" + "a" * 64 + "\n")


def test_parse_ignored_and_find_links_options() -> None:
    requirements = DependencyParser().parse_text(
        "--find-links https://example.test/wheels\n--trusted-host example.test\n--pre\npkg==1.0\n"
    )
    assert requirements.dependencies[0].version == "1.0"
    with pytest.raises(DependencyParseError, match="needs a value"):
        DependencyParser().parse_text("--find-links\n")
    with pytest.raises(DependencyParseError, match="needs a value"):
        DependencyParser().parse_text("--trusted-host\n")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("@@@\n", "invalid requirement"),
        ("pkg=>1.0\n", "invalid version"),
        ("pkg[bad extra]==1.0\n", "invalid extra"),
        (".bad==1.0\n", "invalid requirement"),
        ("https://example.test/\n", "egg"),
        ("--unknown-option\n", "unsupported"),
        ("--index-url\n", "needs a URL"),
        ("--extra-index-url\n", "needs a URL"),
        ("--hash=sha256:short\n", "invalid --hash"),
    ],
)
def test_parse_errors(text: str, message: str) -> None:
    with pytest.raises(DependencyParseError, match=message):
        DependencyParser().parse_text(text)


def test_parse_option_equals_form_and_trailing_continuation() -> None:
    requirements = DependencyParser().parse_text(
        "--index-url=https://internal.example/simple\npkg==1.0 \\\n"
    )
    assert requirements.index_url == "https://internal.example/simple"
    assert requirements.dependencies[0].name == "pkg"
    with pytest.raises(DependencyParseError, match="invalid version"):
        DependencyParser().parse_text("pkg==,\n")
    with pytest.raises(DependencyParseError, match="needs a path"):
        DependencyParser().parse_text("-r\n")
    with pytest.raises(DependencyParseError, match="needs a value"):
        DependencyParser().parse_text("-e\n")
    with pytest.raises(DependencyParseError, match="#egg"):
        DependencyParser().parse_text("-e ./\n")
    with pytest.raises(DependencyParseError, match="invalid --hash"):
        DependencyParser().parse_text("pkg==1.0 --hash=sha256:" + "z" * 64 + "\n")


def test_direct_name_suffixes() -> None:
    requirements = DependencyParser().parse_text(
        "https://example.test/files/demo-1.0-py3-none-any.whl\n"
        "https://example.test/files/source-1.0.zip\n"
    )
    assert [d.name for d in requirements.dependencies] == ["demo", "source"]


def test_sbom_duplicate_refs_and_markers() -> None:
    from dataclasses import replace

    from agent_supply.dependencies import RequirementSet

    requirements = DependencyParser().parse_text('pkg==1.0 ; python_version >= "3.9"\n')
    first = requirements.dependencies[0]
    second = replace(first, source="https://other.example/simple")
    combined = RequirementSet(
        dependencies=(first, second),
        index_url=None,
        extra_index_urls=(),
        no_index=False,
        require_hashes=False,
        source_files=("requirements.txt",),
    )
    sbom = build_cyclonedx_sbom(combined, source_name="requirements.txt")
    refs = [component["bom-ref"] for component in sbom["components"]]
    assert len(refs) == 2
    assert len(set(refs)) == 2
    assert any("&copy=2" in ref for ref in refs)
    assert any(
        item["name"] == "agent-supply:environment-marker"
        for component in sbom["components"]
        for item in component["properties"]
    )


def test_parse_missing_and_invalid_utf8_files(tmp_path: Path) -> None:
    with pytest.raises(DependencyParseError, match="cannot read"):
        DependencyParser().parse_file(tmp_path / "missing.txt")
    path = tmp_path / "bad.txt"
    path.write_bytes(b"\xff")
    with pytest.raises(DependencyParseError, match="UTF-8"):
        DependencyParser().parse_file(path)


def test_custom_private_prefixes() -> None:
    parser = DependencyParser(private_prefixes=("custom-",))
    requirements = parser.parse_text("custom-pkg==1.0\nother-pkg==1.0\n")
    assert requirements.dependencies[0].private is True
    assert requirements.dependencies[1].private is False


def test_public_index_detection() -> None:
    assert is_public_index(None) is True
    assert is_public_index("https://pypi.org/simple") is True
    assert is_public_index("https://files.pythonhosted.org/packages/x") is True
    assert is_public_index("https://internal.example/simple") is False
    assert is_public_index("not a url") is True


def test_dependency_audit_findings(requirements_text: str) -> None:
    requirements = DependencyParser().parse_text(requirements_text)
    with pytest.raises(TyposquattingError) as excinfo:
        DependencyAuditor().audit(requirements, source="requirements.txt")
    report = excinfo.value.report
    codes = {finding.code for finding in report.findings}
    assert report.exit_code == 1
    assert "dependency-confusion" in codes
    assert "typosquatting" in codes
    assert "external-dependency" in codes
    assert "unpinned-dependency" in codes
    assert report.to_dict()["subject"]["type"] == "requirements"
    assert excinfo.value.matches[0].dependency == "reqeusts"


def test_dependency_audit_private_internal_index_is_clean() -> None:
    requirements = DependencyParser().parse_text(
        "--index-url https://internal.example/simple\nacme-billing==1.2.3\n"
    )
    report = DependencyAuditor().audit(requirements)
    assert report.ok is True
    assert all(f.code != "dependency-confusion" for f in report.findings)


def test_dependency_confusion_with_public_extra_index() -> None:
    requirements = DependencyParser().parse_text(
        "--index-url https://internal.example/simple\n"
        "--extra-index-url https://pypi.org/simple\n"
        "acme-billing==1.2.3\n"
    )
    report = DependencyAuditor().audit(requirements)
    assert any(f.code == "dependency-confusion" for f in report.findings)


def test_dependency_no_index_without_url() -> None:
    requirements = DependencyParser().parse_text("--no-index\nacme-billing==1.2.3\n")
    report = DependencyAuditor().audit(requirements)
    assert any(f.code == "no-index-without-url" for f in report.findings)


def test_typosquat_detection() -> None:
    assert levenshtein_distance("reqeusts", "requests") == 2
    assert find_typosquat("reqeusts") is not None
    assert find_typosquat("reqeusts").popular_package == "requests"  # type: ignore[union-attr]
    assert find_typosquat("colourama").popular_package == "colorama"  # type: ignore[union-attr]
    assert find_typosquat("requests") is None
    assert find_typosquat("totally-unrelated-package-name") is None
    requirements = DependencyParser().parse_text("reqeusts==1.0.0\n")
    with pytest.raises(TyposquattingError) as excinfo:
        DependencyAuditor().audit(requirements)
    assert any(f.code == "typosquatting" for f in excinfo.value.report.findings)

    mcp_imitation = DependencyParser().parse_text("langchain-core-mcp==1.0.0\n")
    with pytest.raises(TyposquattingError) as mcp_excinfo:
        DependencyAuditor().audit(mcp_imitation)
    assert mcp_excinfo.value.matches[0].popular_package == "langchain-core"


def test_dependency_duplicate_and_editable_and_hashes() -> None:
    requirements = DependencyParser().parse_text(
        "--require-hashes\n"
        "-e git+https://example.test/repo.git#egg=editable\n"
        "requests==2.32.3\n"
        "requests==2.32.3\n"
    )
    report = DependencyAuditor().audit(requirements)
    codes = {f.code for f in report.findings}
    assert "duplicate-dependency" in codes
    assert "external-dependency" in codes
    assert "editable-dependency" in codes
    assert "missing-hashes" in codes


def test_unknown_package_baseline_warning() -> None:
    requirements = DependencyParser().parse_text("totally-unrelated-package-name==1.0\n")
    report = DependencyAuditor().audit(requirements)
    codes = {finding.code for finding in report.findings}
    assert "unknown-package-baseline" in codes
    assert report.exit_code == 0
    message = next(
        finding.message for finding in report.findings if finding.code == "unknown-package-baseline"
    )
    assert "not in the baseline" in message
    assert "typosquatting check skipped" in message

    quiet = DependencyAuditor().audit(requirements, ignore_unknown=True)
    assert "unknown-package-baseline" not in {finding.code for finding in quiet.findings}


def test_dependency_analysis_clean_info() -> None:
    requirements = DependencyParser().parse_text(
        "--index-url https://internal.example/simple\nrequests==2.32.3\n"
    )
    report = DependencyAuditor().audit(requirements)
    assert report.ok is True
    assert report.findings[0].code == "dependency-policy-clean"


def test_sbom_generation_is_deterministic(requirements_text: str) -> None:
    requirements = DependencyParser().parse_text(requirements_text)
    first = build_cyclonedx_sbom(requirements, source_name="requirements.txt")
    second = build_cyclonedx_sbom(requirements, source_name="requirements.txt")
    assert first == second
    assert first["bomFormat"] == "CycloneDX"
    assert first["specVersion"] == "1.5"
    assert first["metadata"]["tools"]["components"][0]["name"] == "agent-supply"
    assert len(first["components"]) == 5
    refs = [component["bom-ref"] for component in first["components"]]
    assert refs == sorted(refs)
    assert first["dependencies"][0]["dependsOn"] == refs


def test_sbom_component_details_and_hashes() -> None:
    digest = "d" * 64
    requirements = DependencyParser().parse_text(
        f"pkg==1.0 --hash=sha256:{digest} --hash=sha512:{'e' * 128}\n"
    )
    sbom = build_cyclonedx_sbom(requirements, source_name="requirements.txt")
    component = sbom["components"][0]
    assert component["version"] == "1.0"
    assert component["purl"] == "pkg:pypi/pkg@1.0"
    assert {item["alg"] for item in component["hashes"]} == {"SHA-256", "SHA-512"}
    assert any(item["name"] == "agent-supply:specifier" for item in component["properties"])


def test_sbom_direct_and_private_components() -> None:
    requirements = DependencyParser().parse_text(
        "-e git+https://example.test/local.git#egg=local\nacme-billing==1.2.3\n"
    )
    sbom = build_cyclonedx_sbom(requirements, source_name="requirements.txt")
    components = {component["name"]: component for component in sbom["components"]}
    assert components["acme-billing"]["properties"]
    assert requirements.dependencies[0].editable is True


def test_file_helpers(tmp_path: Path) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text(
        "--index-url https://internal.example/simple\nrequests==2.32.3\n",
        encoding="utf-8",
    )
    assert load_requirements(path).dependencies
    assert audit_requirements_file(path).subject_type == "requirements"
    assert sbom_for_file(path)["bomFormat"] == "CycloneDX"


def test_unknown_package_fails_in_strict_mode() -> None:
    requirements = DependencyParser().parse_text("totally-unrelated-package-name==1.0\n")
    report = DependencyAuditor().audit(requirements, fail_on_unknown=True)
    finding = next(
        item for item in report.findings if item.code == "unknown-package-baseline"
    )
    assert finding.severity == "error"
    assert report.exit_code == 1

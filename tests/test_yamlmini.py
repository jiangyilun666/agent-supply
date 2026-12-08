from __future__ import annotations

import pytest

from agent_supply.yamlmini import YamlSubsetError, load_yaml


def test_empty_and_comment_only_documents() -> None:
    assert load_yaml("") == {}
    assert load_yaml("   \n# a comment\n\n") == {}
    assert load_yaml("---\n# only a comment\n...") == {}


def test_nested_block_mapping_and_sequence() -> None:
    document = load_yaml(
        """
---
name: demo
permissions:
  file_read:
    - config/*.json
    - docs/readme.md
  file_write: []
  network_access: false
  shell_execution: true
metadata:
  nested:
    value: yes
"""
    )
    assert document["name"] == "demo"
    assert document["permissions"]["file_read"] == ["config/*.json", "docs/readme.md"]
    assert document["permissions"]["file_write"] == []
    assert document["permissions"]["network_access"] is False
    assert document["permissions"]["shell_execution"] is True
    assert document["metadata"] == {"nested": {"value": "yes"}}


def test_root_sequence_and_nested_sequence() -> None:
    assert load_yaml("- a\n- b\n") == ["a", "b"]
    assert load_yaml("-\n  - a\n  - b\n-\n") == [["a", "b"], None]


def test_flow_sequences() -> None:
    assert load_yaml("items: []\n")["items"] == []
    assert load_yaml('items: [a, "b,c", [d, e],]\n')["items"] == [
        "a",
        "b,c",
        ["d", "e"],
    ]
    assert load_yaml("items: [true, false, null, 1.0]\n")["items"] == [
        True,
        False,
        None,
        "1.0",
    ]


def test_quoted_scalars_and_comments() -> None:
    document = load_yaml(
        'a: "x\\"y # z"\n'
        "b: 'it''s'\n"
        'c: "q" # trailing comment\n'
        "url: http://example.test/#fragment\n"
        "empty: ''\n"
    )
    assert document["a"] == 'x"y # z'
    assert document["b"] == "it's"
    assert document["c"] == "q"
    assert document["url"] == "http://example.test/#fragment"
    assert document["empty"] == ""


def test_quoted_mapping_key() -> None:
    assert load_yaml('"a:b": one\n') == {"a:b": "one"}
    assert load_yaml("'x''y': two\n") == {"x'y": "two"}
    assert load_yaml('"a\\"b": value\n') == {'a"b': "value"}


def test_flow_sequence_quote_escapes() -> None:
    assert load_yaml("items: [\"a\\\"b,c\", 'it''s, ok']\n") == {"items": ['a"b,c', "it's, ok"]}


def test_scalar_literals_and_numeric_strings() -> None:
    document = load_yaml("a: TRUE\nb: False\nc: null\nd: ~\ne: 1.0\nf: 42\n")
    assert document == {
        "a": True,
        "b": False,
        "c": None,
        "d": None,
        "e": "1.0",
        "f": "42",
    }


def test_missing_value_becomes_null() -> None:
    assert load_yaml("a:\nb: 1\n") == {"a": None, "b": "1"}


@pytest.mark.parametrize(
    ("source", "message"),
    [
        ("top:\n\tbad: 1\n", "tabs are not allowed"),
        ("---\na: 1\n---\nb: 2\n", "multiple YAML documents"),
        ("  a: 1\n", "root must not be indented"),
        ("a:\n  b: 1\n c: 2\n", "unexpected indentation"),
        ("a: 1\na: 2\n", "duplicate key"),
        ("a:\n  - x\n  y: 2\n", "cannot mix"),
        ("a: 1\n- b\n", "cannot mix"),
        ("-\n    - a\n  - b\n", "unexpected indentation"),
        ("- a: b\n", "mapping entries inside block sequences"),
        ("a: 1\n  b: 2\n", "unexpected indentation after inline value"),
        ("- a\n    b: 2\n", "unexpected indentation after sequence item"),
        ("hello\n", "expected 'key: value'"),
        (": value\n", "mapping key must not be empty"),
        ("true: value\n", "mapping keys must be non-empty strings"),
        ('a: "unterminated\n', "unterminated double-quoted string"),
        ('a: "bad\\q"\n', "invalid double-quoted string"),
        ("a: 'unterminated\n", "unterminated single-quoted string"),
        ("a: 'bad'quote'\n", "unescaped single quote"),
        ("a: [1\n", "unterminated flow sequence"),
        ("a: [1,,2]\n", "empty item in flow sequence"),
        ("a: [1, [2]\n", "unbalanced brackets"),
        ("a: [1]]\n", "unexpected ']'"),
        ("a: {b: 1}\n", "not supported"),
        ("a: |\n  text\n", "not supported"),
        ("a: &anchor x\n", "not supported"),
        ("a: !tag x\n", "not supported"),
        ("a: *alias\n", "not supported"),
        ("a: %directive\n", "not supported"),
    ],
)
def test_yaml_subset_errors(source: str, message: str) -> None:
    with pytest.raises(YamlSubsetError, match=message):
        load_yaml(source)


def test_document_end_marker_allows_trailing_comments_only() -> None:
    assert load_yaml("a: 1\n...\n# ignored comment\n\n") == {"a": "1"}
    with pytest.raises(YamlSubsetError, match="content after document end marker"):
        load_yaml("a: 1\n...\nignored: true\n")


def test_yaml_error_has_line_information() -> None:
    with pytest.raises(YamlSubsetError) as excinfo:
        load_yaml("a: 1\nb: 2\nb: 3\n")
    assert "line 3" in str(excinfo.value)
    assert excinfo.value.line == 3
    assert excinfo.value.message == "duplicate key: 'b'"


def test_private_parse_block_rejects_inconsistent_indent() -> None:
    from agent_supply.yamlmini import _Line, _Parser

    parser = _Parser([_Line(indent=2, text="a: 1", number=1)])
    with pytest.raises(YamlSubsetError, match="inconsistent indentation"):
        parser._parse_block(0)


def test_private_parse_scalar_empty_returns_none() -> None:
    from agent_supply.yamlmini import _parse_scalar

    assert _parse_scalar("   ", 1) is None

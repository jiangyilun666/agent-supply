"""A deliberately small, zero-dependency YAML subset parser.

This is **not** a general YAML implementation.  It exists so skill manifests
can be authored as YAML without pulling PyYAML into the runtime dependency
tree.  The supported grammar is:

* block mappings and block sequences, indented with spaces;
* flow sequences of scalars (``[a, b, "c"]``) and empty lists (``[]``);
* double-quoted strings with JSON escapes and single-quoted YAML strings;
* ``true`` / ``false`` / ``null`` / ``~`` literals;
* comments (full-line and trailing) and ``---`` / ``...`` document markers.

Everything else is rejected with :class:`YamlSubsetError` instead of being
silently misparsed: flow mappings, anchors/aliases, tags, block scalars, and
multi-line strings are not supported.  Plain scalars that look numeric remain
strings, which keeps versions such as ``1.0`` unambiguous.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

_UNSUPPORTED_PREFIXES = ("{", "|", ">", "&", "*", "!", "%")


class YamlSubsetError(ValueError):
    """Raised when input falls outside the supported YAML subset."""

    def __init__(self, message: str, line: int | None = None) -> None:
        self.message = message
        self.line = line
        prefix = f"line {line}: " if line is not None else ""
        super().__init__(prefix + message)


@dataclass(frozen=True)
class _Line:
    indent: int
    text: str
    number: int


def _strip_comment(text: str) -> str:
    """Remove a YAML comment while respecting quoted strings."""

    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote == '"':
            if char == "\\":
                index += 2
                continue
            if char == '"':
                quote = None
        elif quote == "'":
            if char == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    index += 2
                    continue
                quote = None
        elif char in ('"', "'"):
            quote = char
        elif char == "#" and (index == 0 or text[index - 1].isspace()):
            return text[:index].rstrip()
        index += 1
    return text.rstrip()


def _tokenize(text: str) -> list[_Line]:
    lines: list[_Line] = []
    ended = False
    for number, raw in enumerate(text.splitlines(), start=1):
        leading = raw[: len(raw) - len(raw.lstrip(" \t"))]
        if "\t" in leading:
            raise YamlSubsetError("tabs are not allowed for indentation", number)
        stripped = raw[len(leading) :]
        content = _strip_comment(stripped)
        if not content:
            continue
        if ended:
            raise YamlSubsetError("content after document end marker", number)
        indent = len(leading)
        if indent == 0 and content == "---":
            if lines:
                raise YamlSubsetError("multiple YAML documents are not supported", number)
            continue
        if indent == 0 and content == "...":
            ended = True
            continue
        lines.append(_Line(indent=indent, text=content, number=number))
    return lines


class _Parser:
    def __init__(self, lines: list[_Line]) -> None:
        self._lines = lines
        self._pos = 0

    def parse(self) -> Any:
        if not self._lines:
            return {}
        if self._lines[0].indent != 0:
            raise YamlSubsetError("the document root must not be indented", self._lines[0].number)
        value = self._parse_block(0)
        if self._pos != len(self._lines):
            line = self._lines[self._pos]
            raise YamlSubsetError("unexpected content", line.number)
        return value

    def _current(self) -> _Line:
        return self._lines[self._pos]

    def _parse_block(self, indent: int) -> Any:
        line = self._current()
        if line.indent != indent:
            raise YamlSubsetError("inconsistent indentation", line.number)
        if line.text == "-" or line.text.startswith("- "):
            return self._parse_sequence(indent)
        return self._parse_mapping(indent)

    def _parse_mapping(self, indent: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        while self._pos < len(self._lines):
            line = self._current()
            if line.indent < indent:
                break
            if line.indent > indent:
                raise YamlSubsetError("unexpected indentation", line.number)
            if line.text == "-" or line.text.startswith("- "):
                raise YamlSubsetError(
                    "cannot mix mapping keys and sequence items at one level",
                    line.number,
                )
            key, rest = self._split_mapping(line.text, line.number)
            if key in result:
                raise YamlSubsetError(f"duplicate key: {key!r}", line.number)
            self._pos += 1
            if rest:
                result[key] = _parse_scalar(rest, line.number)
                if self._pos < len(self._lines):
                    following = self._current()
                    if following.indent > indent:
                        raise YamlSubsetError(
                            "unexpected indentation after inline value",
                            following.number,
                        )
            elif self._pos < len(self._lines) and self._current().indent > indent:
                result[key] = self._parse_block(self._current().indent)
            else:
                result[key] = None
        return result

    def _parse_sequence(self, indent: int) -> list[Any]:
        result: list[Any] = []
        while self._pos < len(self._lines):
            line = self._current()
            if line.indent < indent:
                break
            if line.indent > indent:
                raise YamlSubsetError("unexpected indentation", line.number)
            if line.text != "-" and not line.text.startswith("- "):
                raise YamlSubsetError(
                    "cannot mix mapping keys and sequence items at one level",
                    line.number,
                )
            rest = line.text[1:].lstrip(" ")
            self._pos += 1
            if not rest:
                if self._pos < len(self._lines) and self._current().indent > indent:
                    result.append(self._parse_block(self._current().indent))
                else:
                    result.append(None)
                continue
            if _find_mapping_colon(rest) is not None:
                raise YamlSubsetError(
                    "mapping entries inside block sequences are not supported; "
                    "use a list of scalars",
                    line.number,
                )
            result.append(_parse_scalar(rest, line.number))
            if self._pos < len(self._lines):
                following = self._current()
                if following.indent > indent:
                    raise YamlSubsetError(
                        "unexpected indentation after sequence item",
                        following.number,
                    )
        return result

    @staticmethod
    def _split_mapping(text: str, number: int) -> tuple[str, str]:
        colon = _find_mapping_colon(text)
        if colon is None:
            raise YamlSubsetError("expected 'key: value'", number)
        key_text = text[:colon].strip()
        if not key_text:
            raise YamlSubsetError("mapping key must not be empty", number)
        key = _parse_scalar(key_text, number)
        if not isinstance(key, str) or not key:
            raise YamlSubsetError("mapping keys must be non-empty strings", number)
        return key, text[colon + 1 :].strip()


def _find_mapping_colon(text: str) -> int | None:
    """Find the first YAML mapping colon outside quotes.

    A mapping colon must be followed by whitespace or end-of-line; this keeps
    URLs and other plain scalars containing ``:`` unambiguous.
    """

    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote == '"':
            if char == "\\":
                index += 2
                continue
            if char == '"':
                quote = None
        elif quote == "'":
            if char == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    index += 2
                    continue
                quote = None
        elif char in ('"', "'"):
            quote = char
        elif char == ":" and (index + 1 == len(text) or text[index + 1].isspace()):
            return index
        index += 1
    return None


def _parse_scalar(text: str, number: int) -> Any:
    value = text.strip()
    if not value:
        return None
    if value[0] == '"':
        if len(value) < 2 or not value.endswith('"'):
            raise YamlSubsetError("unterminated double-quoted string", number)
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as exc:
            raise YamlSubsetError(f"invalid double-quoted string: {exc.msg}", number) from exc
        if not isinstance(parsed, str):
            raise YamlSubsetError("expected a string scalar", number)
        return parsed
    if value[0] == "'":
        return _parse_single_quoted(value, number)
    if value[0] == "[":
        return _parse_flow_sequence(value, number)
    for prefix in _UNSUPPORTED_PREFIXES:
        if value.startswith(prefix):
            raise YamlSubsetError(f"YAML feature starting with {prefix!r} is not supported", number)
    lowered = value.lower()
    if lowered in ("true", "false"):
        return lowered == "true"
    if lowered in ("null", "~"):
        return None
    return value


def _parse_single_quoted(value: str, number: int) -> str:
    if len(value) < 2 or not value.endswith("'"):
        raise YamlSubsetError("unterminated single-quoted string", number)
    inner = value[1:-1]
    result: list[str] = []
    index = 0
    while index < len(inner):
        char = inner[index]
        if char != "'":
            result.append(char)
            index += 1
            continue
        if index + 1 < len(inner) and inner[index + 1] == "'":
            result.append("'")
            index += 2
            continue
        raise YamlSubsetError("unescaped single quote in string", number)
    return "".join(result)


def _parse_flow_sequence(value: str, number: int) -> list[Any]:
    if not value.endswith("]"):
        raise YamlSubsetError("unterminated flow sequence", number)
    inner = value[1:-1].strip()
    if not inner:
        return []
    items = _split_flow_items(inner, number)
    return [_parse_scalar(item, number) for item in items]


def _split_flow_items(inner: str, number: int) -> list[str]:
    items: list[str] = []
    start = 0
    depth = 0
    quote: str | None = None
    index = 0
    while index < len(inner):
        char = inner[index]
        if quote == '"':
            if char == "\\":
                index += 2
                continue
            if char == '"':
                quote = None
        elif quote == "'":
            if char == "'":
                if index + 1 < len(inner) and inner[index + 1] == "'":
                    index += 2
                    continue
                quote = None
        elif char in ('"', "'"):
            quote = char
        elif char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth < 0:
                raise YamlSubsetError("unexpected ']' in flow sequence", number)
        elif char == "," and depth == 0:
            items.append(inner[start:index].strip())
            start = index + 1
        index += 1
    if depth != 0:
        raise YamlSubsetError("unbalanced brackets in flow sequence", number)
    items.append(inner[start:].strip())
    if items and items[-1] == "" and len(items) > 1:
        items.pop()
    if any(item == "" for item in items):
        raise YamlSubsetError("empty item in flow sequence", number)
    return items


def load_yaml(text: str) -> Any:
    """Parse a string containing the supported YAML subset."""

    return _Parser(_tokenize(text)).parse()

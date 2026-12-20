"""A small JSON parser that records where every value and key sits in the source.

The standard library ``json`` module does not expose positions, and linter
findings are only useful when they point at a line. This parser also accepts
the JSON-with-comments dialect used by VS Code and Cursor configuration files:
``//`` and ``/* */`` comments and trailing commas.

Paths are tuples of object keys (str) and array indexes (int), starting from
the document root ``()``.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from typing import Any

Path = tuple


@dataclass(frozen=True)
class Span:
    """A 1-based, inclusive start and exclusive end position in a text file."""

    line: int
    col: int
    end_line: int
    end_col: int


@dataclass
class DuplicateKey:
    path: Path  # path of the object that contains the key twice
    key: str
    first: Span
    second: Span


@dataclass
class Document:
    value: Any
    spans: dict = field(default_factory=dict)  # Path -> Span of the value
    key_spans: dict = field(default_factory=dict)  # Path -> Span of the key
    duplicates: list = field(default_factory=list)

    def span(self, path: Path) -> Span:
        """Return the span of ``path`` or of its nearest known ancestor."""
        path = tuple(path)
        while path:
            if path in self.spans:
                return self.spans[path]
            path = path[:-1]
        return self.spans.get((), Span(1, 1, 1, 1))

    def key_span(self, path: Path) -> Span:
        path = tuple(path)
        if path in self.key_spans:
            return self.key_spans[path]
        return self.span(path)


class JSONParseError(ValueError):
    def __init__(self, message: str, line: int, col: int):
        super().__init__(f"{message} at line {line}, column {col}")
        self.message = message
        self.line = line
        self.col = col


_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}

_NUMBER_CHARS = set("+-0123456789.eE")
_MAX_DEPTH = 200


class _Parser:
    def __init__(self, text: str):
        if text.startswith("﻿"):
            text = text[1:]
        self.text = text
        self.pos = 0
        self.line_starts = [0]
        for i, ch in enumerate(text):
            if ch == "\n":
                self.line_starts.append(i + 1)
        self.doc = Document(value=None)

    # -- positions -------------------------------------------------------
    def _lc(self, offset: int) -> tuple:
        idx = bisect.bisect_right(self.line_starts, offset) - 1
        return idx + 1, offset - self.line_starts[idx] + 1

    def _span(self, start: int, end: int) -> Span:
        line, col = self._lc(start)
        end_line, end_col = self._lc(end)
        return Span(line, col, end_line, end_col)

    def _error(self, message: str, offset: int | None = None) -> JSONParseError:
        line, col = self._lc(self.pos if offset is None else offset)
        return JSONParseError(message, line, col)

    # -- lexing ----------------------------------------------------------
    def _skip(self) -> None:
        text = self.text
        n = len(text)
        while self.pos < n:
            ch = text[self.pos]
            if ch in " \t\r\n":
                self.pos += 1
            elif text.startswith("//", self.pos):
                end = text.find("\n", self.pos)
                self.pos = n if end < 0 else end + 1
            elif text.startswith("/*", self.pos):
                end = text.find("*/", self.pos + 2)
                if end < 0:
                    raise self._error("unterminated comment")
                self.pos = end + 2
            else:
                break

    def _peek(self) -> str:
        self._skip()
        return self.text[self.pos] if self.pos < len(self.text) else ""

    # -- grammar ---------------------------------------------------------
    def parse(self) -> Document:
        if not self._peek():
            raise self._error("empty document")
        self.doc.value = self._value((), 0)
        if self._peek():
            raise self._error("unexpected content after the JSON value")
        return self.doc

    def _value(self, path: Path, depth: int) -> Any:
        if depth > _MAX_DEPTH:
            raise self._error("nesting too deep")
        ch = self._peek()
        start = self.pos
        if ch == "{":
            value = self._object(path, depth)
        elif ch == "[":
            value = self._array(path, depth)
        elif ch == '"':
            value = self._string()
        elif ch in _NUMBER_CHARS:
            value = self._number()
        elif self.text.startswith("true", self.pos):
            self.pos += 4
            value = True
        elif self.text.startswith("false", self.pos):
            self.pos += 5
            value = False
        elif self.text.startswith("null", self.pos):
            self.pos += 4
            value = None
        elif not ch:
            raise self._error("unexpected end of document")
        else:
            raise self._error(f"unexpected character {ch!r}")
        self.doc.spans[path] = self._span(start, self.pos)
        return value

    def _object(self, path: Path, depth: int) -> dict:
        self.pos += 1  # {
        result: dict = {}
        seen: dict = {}
        while True:
            ch = self._peek()
            if ch == "}":
                self.pos += 1
                return result
            if ch != '"':
                raise self._error("expected a string key or '}'")
            key_start = self.pos
            key = self._string()
            key_span = self._span(key_start, self.pos)
            if self._peek() != ":":
                raise self._error("expected ':' after object key")
            self.pos += 1
            child = path + (key,)
            if key in seen:
                self.doc.duplicates.append(DuplicateKey(path, key, seen[key], key_span))
            seen[key] = key_span
            self.doc.key_spans[child] = key_span
            result[key] = self._value(child, depth + 1)
            ch = self._peek()
            if ch == ",":
                self.pos += 1
                continue
            if ch == "}":
                continue
            raise self._error("expected ',' or '}' in object")

    def _array(self, path: Path, depth: int) -> list:
        self.pos += 1  # [
        result: list = []
        while True:
            ch = self._peek()
            if ch == "]":
                self.pos += 1
                return result
            result.append(self._value(path + (len(result),), depth + 1))
            ch = self._peek()
            if ch == ",":
                self.pos += 1
                continue
            if ch == "]":
                continue
            raise self._error("expected ',' or ']' in array")

    def _string(self) -> str:
        text = self.text
        self.pos += 1  # opening quote
        parts = []
        chunk_start = self.pos
        n = len(text)
        while True:
            if self.pos >= n:
                raise self._error("unterminated string")
            ch = text[self.pos]
            if ch == '"':
                parts.append(text[chunk_start:self.pos])
                self.pos += 1
                return "".join(parts)
            if ch == "\\":
                parts.append(text[chunk_start:self.pos])
                self.pos += 1
                if self.pos >= n:
                    raise self._error("unterminated escape")
                esc = text[self.pos]
                if esc == "u":
                    code = self._hex4(self.pos + 1)
                    self.pos += 5
                    if 0xD800 <= code <= 0xDBFF and text.startswith("\\u", self.pos):
                        low = self._hex4(self.pos + 2)
                        if 0xDC00 <= low <= 0xDFFF:
                            code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                            self.pos += 6
                    parts.append(chr(code))
                elif esc in _ESCAPES:
                    parts.append(_ESCAPES[esc])
                    self.pos += 1
                else:
                    raise self._error(f"invalid escape '\\{esc}'")
                chunk_start = self.pos
                continue
            if ch == "\n":
                raise self._error("newline inside string")
            self.pos += 1

    def _hex4(self, offset: int) -> int:
        digits = self.text[offset:offset + 4]
        if len(digits) != 4 or any(c not in "0123456789abcdefABCDEF" for c in digits):
            raise self._error("invalid \\u escape", offset)
        return int(digits, 16)

    def _number(self) -> Any:
        start = self.pos
        n = len(self.text)
        while self.pos < n and self.text[self.pos] in _NUMBER_CHARS:
            self.pos += 1
        raw = self.text[start:self.pos]
        try:
            if any(c in raw for c in ".eE"):
                return float(raw)
            return int(raw)
        except ValueError:
            raise self._error(f"invalid number {raw!r}", start) from None


def parse(text: str) -> Document:
    """Parse JSON (with optional comments and trailing commas) and keep positions."""
    return _Parser(text).parse()

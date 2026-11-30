"""A small YAML reader for Claude Approvals policy files, standard library only.

It reads the YAML that policy files use: block mappings and sequences, flow `[...]` and `{...}` collections
(also across lines), double- and single-quoted strings, plain scalars, comments, and `|` / `>` block scalars,
in one document. Approvals refuses anchors, aliases, tags and unquoted `!` items, so this reader refuses them
too, with a message that says why. A key written twice is an error, as it is for Approvals.

Plain scalars follow YAML 1.2's core schema: `true`/`false`, `null`/`~`, integers and floats. Everything else
is a string.
"""
from __future__ import annotations

import re

__all__ = ["YAMLError", "load"]


class YAMLError(ValueError):
    def __init__(self, message: str, line: int | None = None):
        self.line = line
        super().__init__(f"line {line}: {message}" if line else message)


_INT = re.compile(r"[-+]?(0|[1-9][0-9]*)$")
_FLOAT = re.compile(r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$")
_ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n", "v": "\v", "f": "\f",
            "r": "\r", "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", "N": "\x85", "_": "\xa0",
            "L": " ", "P": " "}


def _plain(text: str, line: int):
    s = text.strip()
    if s == "" or s in ("~", "null", "Null", "NULL"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if s[0] in "&*":
        raise YAMLError(f"anchors and aliases aren't allowed (found {s[:20]!r}); quote the value", line)
    if s[0] == "!":
        raise YAMLError(f"an unquoted ! item is a YAML tag (found {s[:20]!r}); write it in double quotes", line)
    if s[0] in "%|>":
        raise YAMLError(f"unexpected {s[0]!r} in a plain value", line)
    if _INT.match(s):
        return int(s)
    if _FLOAT.match(s) and any(c.isdigit() for c in s):
        return float(s)
    return s


def _strip_comment(line: str) -> str:
    """Drop a trailing comment: a '#' at the start or after whitespace, outside quotes."""
    out, quote, i = [], None, 0
    while i < len(line):
        c = line[i]
        if quote:
            out.append(c)
            if quote == '"' and c == "\\" and i + 1 < len(line):
                out.append(line[i + 1]); i += 2; continue
            if c == quote:
                if quote == "'" and i + 1 < len(line) and line[i + 1] == "'":
                    out.append("'"); i += 2; continue
                quote = None
        elif c in "\"'":
            # a quote opens a string only at a value position (after space, [, {, :, ',', or at the start)
            prev = "".join(out).rstrip()
            if not prev or prev[-1] in "[{:,-?" or out[-1].isspace():
                quote = c
            out.append(c)
        elif c == "#" and (i == 0 or line[i - 1].isspace()):
            break
        else:
            out.append(c)
        i += 1
    return "".join(out).rstrip()


class _Flow:
    """Recursive-descent reader for one flow value, which may hold nested collections."""

    def __init__(self, text: str, line: int):
        self.s, self.i, self.line = text, 0, line

    def ws(self):
        while self.i < len(self.s) and self.s[self.i] in " \t\n\r":
            self.i += 1

    def peek(self) -> str:
        self.ws()
        return self.s[self.i] if self.i < len(self.s) else ""

    def value(self, in_flow: bool):
        c = self.peek()
        if c == "[":
            return self.seq()
        if c == "{":
            return self.mapping()
        if c == '"':
            return self.dq()
        if c == "'":
            return self.sq()
        return self.plain(in_flow)

    def plain(self, in_flow: bool, key: bool = False):
        start = self.i
        while self.i < len(self.s):
            c = self.s[self.i]
            if in_flow and c in ",[]{}":
                break
            if c == ":" and (self.i + 1 == len(self.s) or self.s[self.i + 1] in " \t\n,[]{}") and (key or in_flow):
                break
            if c == "#" and self.i > start and self.s[self.i - 1].isspace():
                break
            self.i += 1
        raw = " ".join(self.s[start:self.i].split())
        return _plain(raw, self.line)

    def dq(self) -> str:
        self.i += 1
        out = []
        while True:
            if self.i >= len(self.s):
                raise YAMLError("a double-quoted string isn't closed", self.line)
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                return "".join(out)
            if c == "\\":
                n = self.s[self.i + 1:self.i + 2]
                if n in _ESCAPES:
                    out.append(_ESCAPES[n]); self.i += 2; continue
                width = {"x": 2, "u": 4, "U": 8}.get(n)
                if width:
                    hexs = self.s[self.i + 2:self.i + 2 + width]
                    if len(hexs) != width or not all(h in "0123456789abcdefABCDEF" for h in hexs):
                        raise YAMLError(f"bad \\{n} escape", self.line)
                    out.append(chr(int(hexs, 16))); self.i += 2 + width; continue
                if n == "\n":  # escaped line break: join lines
                    self.i += 2
                    while self.i < len(self.s) and self.s[self.i] in " \t":
                        self.i += 1
                    continue
                raise YAMLError(f"unknown escape \\{n}", self.line)
            if c == "\n":  # a line break inside quotes folds to a space
                while out and out[-1] in " \t":
                    out.pop()
                self.i += 1
                while self.i < len(self.s) and self.s[self.i] in " \t":
                    self.i += 1
                out.append(" ")
                continue
            out.append(c)
            self.i += 1

    def sq(self) -> str:
        self.i += 1
        out = []
        while True:
            if self.i >= len(self.s):
                raise YAMLError("a single-quoted string isn't closed", self.line)
            c = self.s[self.i]
            if c == "'":
                if self.s[self.i + 1:self.i + 2] == "'":
                    out.append("'"); self.i += 2; continue
                self.i += 1
                return "".join(out)
            if c == "\n":
                while out and out[-1] in " \t":
                    out.pop()
                self.i += 1
                while self.i < len(self.s) and self.s[self.i] in " \t":
                    self.i += 1
                out.append(" ")
                continue
            out.append(c)
            self.i += 1

    def seq(self) -> list:
        self.i += 1
        items = []
        while True:
            c = self.peek()
            if c == "]":
                self.i += 1
                return items
            if c == "":
                raise YAMLError("a [ list isn't closed", self.line)
            if c == ",":
                raise YAMLError("an empty item in a [ ] list", self.line)
            item = self.value(True)
            if self.peek() == ":":  # a single-pair map inside a list: [a: b]
                self.i += 1
                item = {item: self.value(True)}
            items.append(item)
            c = self.peek()
            if c == ",":
                self.i += 1
            elif c != "]":
                raise YAMLError(f"expected , or ] in a list, found {c!r}", self.line)

    def mapping(self) -> dict:
        self.i += 1
        out: dict = {}
        while True:
            c = self.peek()
            if c == "}":
                self.i += 1
                return out
            if c == "":
                raise YAMLError("a { map isn't closed", self.line)
            if c == '"':
                key = self.dq()
            elif c == "'":
                key = self.sq()
            else:
                key = self.plain(True, key=True)
            if self.peek() == ":":
                self.i += 1
                val = self.value(True) if self.peek() not in (",", "}") else None
            else:
                val = None
            if key in out:
                raise YAMLError(f"the key {key!r} is written twice", self.line)
            out[key] = val
            c = self.peek()
            if c == ",":
                self.i += 1
            elif c != "}":
                raise YAMLError(f"expected , or }} in a map, found {c!r}", self.line)


def _parse_inline(text: str, line: int):
    f = _Flow(text, line)
    val = f.value(False)
    rest = f.s[f.i:].strip()
    if rest:
        raise YAMLError(f"unexpected text after a value: {rest[:30]!r}", line)
    return val


def _balanced(text: str) -> bool:
    depth, quote, i = 0, None, 0
    while i < len(text):
        c = text[i]
        if quote:
            if quote == '"' and c == "\\":
                i += 2; continue
            if c == quote:
                if quote == "'" and text[i + 1:i + 2] == "'":
                    i += 2; continue
                quote = None
        elif c in "\"'":
            quote = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        i += 1
    return depth <= 0 and quote is None


def _key_split(content: str):
    """Return (key, rest) if the line is a `key: value` entry, else None."""
    if content[:1] in "[{":
        return None
    if content[:1] in "\"'":
        f = _Flow(content, 0)
        try:
            key = f.dq() if content[0] == '"' else f.sq()
        except YAMLError:
            return None
        rest = content[f.i:]
        if rest.startswith(":") and (len(rest) == 1 or rest[1] in " \t"):
            return key, rest[1:].strip()
        return None
    m = re.match(r"([^\s#:][^:#]*?|[^\s#][^\s]*?)\s*:(?:\s+|$)(.*)$", content)
    if not m:
        return None
    key = m.group(1).strip()
    if key.startswith("- ") or key == "-":
        return None
    return _plain(key, 0) if key not in ("?",) else None, m.group(2)


class _Block:
    def __init__(self, text: str):
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.raw = lines
        self.lines = []  # (lineno, indent, content-without-comment)
        seen_doc = False
        for n, line in enumerate(lines, 1):
            if "\t" in line[: len(line) - len(line.lstrip(" \t"))]:
                raise YAMLError("indent with spaces, not tabs", n)
            stripped = _strip_comment(line)
            body = stripped.strip()
            if not body:
                self.lines.append((n, -1, ""))
                continue
            if body == "---" or body.startswith("--- "):
                if seen_doc or any(c for _, _, c in self.lines if c):
                    raise YAMLError("keep the file to one YAML document", n)
                seen_doc = True
                if body != "---":
                    raise YAMLError("put content on the line after ---", n)
                self.lines.append((n, -1, ""))
                continue
            if body == "...":
                self.lines.append((n, -1, ""))
                continue
            if body.startswith("%"):
                raise YAMLError("YAML directives aren't allowed", n)
            indent = len(stripped) - len(stripped.lstrip(" "))
            self.lines.append((n, indent, stripped.strip()))
        self.i = 0

    def skip_blank(self):
        while self.i < len(self.lines) and self.lines[self.i][1] < 0:
            self.i += 1

    def at(self):
        self.skip_blank()
        return self.lines[self.i] if self.i < len(self.lines) else None

    def node(self, indent: int):
        cur = self.at()
        if cur is None or cur[1] < indent:
            return None
        n, ind, content = cur
        if content == "-" or content.startswith("- "):
            return self.seq(ind)
        if _key_split(content) is not None:
            return self.mapping(ind)
        self.i += 1
        return self.scalar_or_flow(content, n, ind)

    def scalar_or_flow(self, content: str, n: int, ind: int):
        text = content
        if content[:1] in "[{" and not _balanced(content):
            parts = [content]
            while True:
                nxt = self.at()
                if nxt is None:
                    raise YAMLError("a [ or { isn't closed before the end of the file", n)
                parts.append(nxt[2])
                self.i += 1
                if _balanced("\n".join(parts)):
                    break
            text = "\n".join(parts)
        elif content[:1] in "\"'":
            parts = [content]
            while not _balanced("\n".join(parts)):
                nxt = self.at()
                if nxt is None:
                    raise YAMLError("a quoted string isn't closed before the end of the file", n)
                parts.append(nxt[2])
                self.i += 1
            text = "\n".join(parts)
        elif content[:1] not in "[{|>":
            # a plain scalar can continue on more-indented lines
            parts = [content]
            while True:
                nxt = self.at()
                if nxt is None or nxt[1] <= ind or _key_split(nxt[2]) is not None or nxt[2].startswith("- "):
                    break
                parts.append(nxt[2])
                self.i += 1
            text = " ".join(parts)
        return _parse_inline(text, n)

    def block_scalar(self, header: str, n: int, ind: int) -> str:
        m = re.match(r"([|>])([-+]?)([1-9]?)([-+]?)$", header)
        if not m:
            raise YAMLError(f"bad block scalar header {header!r}", n)
        style, chomp = m.group(1), (m.group(2) or m.group(4))
        body, block_indent = [], None
        j = self.i
        while j < len(self.lines):
            ln, li, _ = self.lines[j]
            raw = self.raw[ln - 1]
            if not raw.strip():
                body.append("")
                j += 1
                continue
            lead = len(raw) - len(raw.lstrip(" "))
            if lead <= ind:
                break
            if block_indent is None:
                block_indent = int(m.group(3)) + ind if m.group(3) else lead
            if lead < block_indent:
                break
            body.append(raw[block_indent:])
            j += 1
        self.i = j
        while body and body[-1] == "":
            body.pop()
        if style == "|":
            text = "\n".join(body)
        else:
            text, prev_blank = "", False
            for k, line in enumerate(body):
                if line == "":
                    text += "\n"; prev_blank = True; continue
                if k and not prev_blank and not text.endswith("\n"):
                    text += " "
                text += line
                prev_blank = False
        if chomp == "-":
            return text
        return text + "\n" if text else text

    def mapping(self, indent: int) -> dict:
        out: dict = {}
        while True:
            cur = self.at()
            if cur is None or cur[1] < indent:
                return out
            n, ind, content = cur
            if ind > indent:
                raise YAMLError("this line is indented further than the key above it expects", n)
            split = _key_split(content)
            if split is None:
                if content.startswith("- "):
                    return out
                raise YAMLError(f"expected `key: value`, found {content[:40]!r}", n)
            key, rest = split
            if key in out:
                raise YAMLError(f"the key {key!r} is written twice", n)
            self.i += 1
            if rest == "":
                nxt = self.at()
                if nxt is not None and nxt[1] == indent and (nxt[2] == "-" or nxt[2].startswith("- ")):
                    out[key] = self.seq(indent)
                elif nxt is not None and nxt[1] > indent:
                    out[key] = self.node(nxt[1])
                else:
                    out[key] = None
            elif rest[:1] in "|>":
                out[key] = self.block_scalar(rest, n, indent)
            elif rest[:1] in "&*!" and not rest.startswith("!="):
                _plain(rest, n)  # raises the right message
            else:
                out[key] = self.scalar_or_flow(rest, n, indent)

    def seq(self, indent: int) -> list:
        items = []
        while True:
            cur = self.at()
            if cur is None or cur[1] < indent:
                return items
            n, ind, content = cur
            if ind != indent or not (content == "-" or content.startswith("- ")):
                if ind > indent:
                    raise YAMLError("this line is indented further than the list above it expects", n)
                return items
            rest = content[1:].lstrip(" ")
            offset = ind + (len(content) - len(rest))
            if rest == "":
                self.i += 1
                nxt = self.at()
                items.append(self.node(nxt[1]) if nxt is not None and nxt[1] > indent else None)
            elif rest.startswith("- ") or rest == "-":
                self.lines[self.i] = (n, offset, rest)
                items.append(self.seq(offset))
            elif _key_split(rest) is not None:
                self.lines[self.i] = (n, offset, rest)  # the item is a map whose first key sits on this line
                items.append(self.mapping(offset))
            else:
                self.i += 1
                items.append(self.scalar_or_flow(rest, n, ind))


def load(text: str):
    """Parse one YAML document from `text` and return Python values (dict, list, str, int, float, bool, None)."""
    if text.startswith("﻿"):
        text = text[1:]
    b = _Block(text)
    cur = b.at()
    if cur is None:
        return None
    val = b.node(cur[1])
    rest = b.at()
    if rest is not None:
        raise YAMLError(f"unexpected content: {rest[2][:40]!r}", rest[0])
    return val

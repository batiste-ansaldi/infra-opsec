"""Tiny, safe YAML subset parser (standard library only).

Supported: block mappings, block lists of scalars (indented with spaces),
plain / 'single' / "double" quoted scalars, '#' comments, one optional leading
'---'. Every scalar is returned as a string (no type coercion), and nothing is
ever evaluated.

Rejected with a YamlError carrying the line number: anchors, aliases, merge
keys, tags, flow style ({} and []), block scalars (| and >), multiple
documents, tab indentation, complex keys, mappings inside lists, duplicate
keys, escapes other than \\" and \\\\, and nesting deeper than MAX_DEPTH.
"""
import re

MAX_DEPTH = 32
_QUOTES = "'\""
_BAD_START = "&*!|>{[%@`"
_KEY = re.compile(r"(.+?):(?:\s+(.*))?$")


class YamlError(ValueError):
    pass


def _fail(n, msg):
    raise YamlError(f"line {n}: {msg}")


def _strip_comment(s):
    quote, i = None, 0
    while i < len(s):
        c = s[i]
        if quote:
            if c == quote and s[i + 1 : i + 2] == quote == "'":
                i += 1  # '' is an escaped quote inside a single-quoted scalar
            elif c == quote:
                quote = None
        elif c in _QUOTES and (i == 0 or s[i - 1] == " "):
            quote = c
        elif c == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i]
        i += 1
    return s


def _lines(text):
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        body = _strip_comment(raw).rstrip()
        txt = body.lstrip()
        if not txt:
            continue
        if "\t" in body[: len(body) - len(txt)]:
            _fail(n, "tab indentation is not supported")
        if txt == "---" and not out:
            continue
        if txt in ("---", "...") or txt.startswith(("--- ", "? ", "<<")):
            _fail(n, "multi-document, complex keys and merge keys are not supported")
        out.append((n, len(body) - len(txt), txt))
    return out


def _scalar(s, n):
    s = s.strip()
    if s and s[0] in _BAD_START:
        _fail(n, f"unsupported syntax {s[0]!r} (anchor, alias, tag, flow or block scalar)")
    if s[:1] == "'":
        if len(s) < 2 or not s.endswith("'"):
            _fail(n, "unterminated single-quoted scalar")
        return s[1:-1].replace("''", "'")
    if s[:1] == '"':
        if len(s) < 2 or not s.endswith('"'):
            _fail(n, "unterminated double-quoted scalar")
        inner = s[1:-1]
        if re.search(r'\\[^"\\]', inner):
            _fail(n, "only \\\" and \\\\ escapes are supported")
        return re.sub(r'\\(["\\])', r"\1", inner)
    return s


def _split_kv(txt, n):
    if txt[0] in _QUOTES:
        end = txt.find(txt[0], 1)
        if end < 0 or txt[end + 1 : end + 2] != ":" or txt[end + 2 : end + 3] not in ("", " "):
            _fail(n, "expected 'key: value'")
        return txt[1:end], txt[end + 2 :].strip()
    m = _KEY.match(txt)
    if not m:
        _fail(n, "expected 'key: value'")
    return m.group(1).strip(), (m.group(2) or "").strip()


def _is_item(txt):
    return txt == "-" or txt.startswith("- ")


def _check_indent(lines, i, ind):
    if i < len(lines) and lines[i][1] > ind:
        _fail(lines[i][0], "unexpected indentation")

def _block(lines, i, ind, depth):
    if depth > MAX_DEPTH:
        _fail(lines[i][0], "nesting too deep")
    return (_seq if _is_item(lines[i][2]) else _map)(lines, i, ind, depth)


def _map(lines, i, ind, depth):
    out = {}
    while i < len(lines) and lines[i][1] == ind:
        n, _, txt = lines[i]
        if _is_item(txt):
            _fail(n, "list item inside a mapping")
        key, rest = _split_kv(txt, n)
        if key in out:
            _fail(n, "duplicate key")
        i += 1
        if rest:
            out[key] = _scalar(rest, n)
        elif i < len(lines) and (lines[i][1] > ind or (lines[i][1] == ind and _is_item(lines[i][2]))):
            out[key], i = _block(lines, i, lines[i][1], depth + 1)
        else:
            out[key] = None
    _check_indent(lines, i, ind)
    return out, i


def _seq(lines, i, ind, depth):
    out = []
    while i < len(lines) and lines[i][1] == ind and _is_item(lines[i][2]):
        n, _, txt = lines[i]
        rest = txt[1:].strip()
        i += 1
        if not rest:
            if i < len(lines) and lines[i][1] > ind:
                item, i = _block(lines, i, lines[i][1], depth + 1)
                out.append(item)
            else:
                out.append(None)
        elif rest[0] not in _QUOTES and re.search(r":(\s|$)", rest):
            _fail(n, "mappings inside lists are not supported")
        else:
            out.append(_scalar(rest, n))
    _check_indent(lines, i, ind)
    return out, i


def parse(text):
    lines = _lines(text)
    if not lines:
        return {}
    node, i = _block(lines, 0, lines[0][1], 0)
    if i < len(lines):
        _fail(lines[i][0], "unexpected indentation")
    return node

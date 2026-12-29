"""Just enough JavaScript/TypeScript reading to pull MCP definitions out of server source.

Not a parser. `tokens` splits source into strings, template literals, numbers, names and
punctuation, dropping comments and regex literals; `read_value` reads one literal value
(strings and their `+` concatenation, numbers, booleans, null, objects, arrays) from a token
position, and anything else (a call, a variable, an arrow function) comes back as `Expr`, the
token span it covers, so a caller can look inside it (a zod chain, say).

The source is never run. Every loop moves forward through the text, so a hostile file costs
time in proportion to its size; nesting deeper than MAX_DEPTH is skipped, not recursed into.
"""

from dataclasses import dataclass
from typing import Any

MAX_DEPTH = 64
HOLE = "{…}"  # stands for a ${...} in a template literal, like the Python extractor's f-strings

# After these, "/" starts a regex literal; after anything else it divides.
REGEX_AFTER_NAMES = {
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case",
    "do", "else", "yield", "await",
}  # fmt: skip
PUNCT3 = {"===", "!==", "...", "**=", "<<=", ">>=", "&&=", "||=", "??="}
PUNCT2 = {
    "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=",
    "%=", "&=", "|=", "^=", "**", "<<", ">>",
}  # fmt: skip
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


class TooDeep(ValueError):
    """Template literals nested past MAX_DEPTH: no real file does that."""


@dataclass(frozen=True)
class Token:
    kind: str  # "str", "template", "num", "name", "punct"
    value: str
    pos: int


def _is_name_char(c: str) -> bool:
    return c.isalnum() or c in "_$"


def _escape(src: str, i: int) -> tuple[str, int]:
    """The character an escape at src[i] (just after the backslash) stands for, and where the
    escape ends. Bad escapes stand for themselves: this reads text, it doesn't validate it."""
    if i >= len(src):
        return "", i
    c = src[i]
    if c in ESCAPES:
        return ESCAPES[c], i + 1
    if c == "\r" and src.startswith("\r\n", i):
        return "", i + 2  # line continuation
    if c in "\n  \r":
        return "", i + 1
    if c == "x" and i + 3 <= len(src):
        try:
            return chr(int(src[i + 1 : i + 3], 16)), i + 3
        except ValueError:
            return c, i + 1
    if c == "u":
        if src.startswith("{", i + 1):
            end = src.find("}", i + 2, i + 10)
            if end != -1:
                try:
                    return chr(int(src[i + 2 : end], 16)), end + 1
                except (ValueError, OverflowError):
                    pass
            return c, i + 1
        try:
            return chr(int(src[i + 1 : i + 5], 16)), i + 5
        except ValueError:
            return c, i + 1
    return c, i + 1


def _string(src: str, i: int, quote: str) -> tuple[str, int]:
    """A quoted string from just after the opening quote. An unterminated one ends at the line
    break, as a JS engine would refuse it there."""
    out = []
    n = len(src)
    while i < n:
        c = src[i]
        if c == quote:
            return "".join(out), i + 1
        if c == "\n":
            return "".join(out), i
        if c == "\\":
            text, i = _escape(src, i + 1)
            out.append(text)
            continue
        out.append(c)
        i += 1
    return "".join(out), i


def _skip_hole(src: str, i: int, depth: int) -> int:
    """Past the `}` that closes a template's ${ ... } (i is just after the `${`). Strings,
    templates and comments inside it are skipped whole, so their braces don't count."""
    braces = 1
    n = len(src)
    while i < n:
        c = src[i]
        if c in "'\"":
            i = _string(src, i + 1, c)[1]
        elif c == "`":
            i = _template(src, i + 1, depth + 1)[1]
        elif src.startswith("//", i):
            end = src.find("\n", i)
            i = n if end == -1 else end
        elif src.startswith("/*", i):
            end = src.find("*/", i + 2)
            i = n if end == -1 else end + 2
        elif c == "{":
            braces += 1
            i += 1
        elif c == "}":
            braces -= 1
            i += 1
            if braces == 0:
                return i
        else:
            i += 1
    return i


def _template(src: str, i: int, depth: int = 0) -> tuple[str, int]:
    """A template literal from just after the backtick; each ${...} becomes HOLE. A template
    inside a hole is read one level deeper, up to MAX_DEPTH."""
    if depth > MAX_DEPTH:
        raise TooDeep(f"template literals nested more than {MAX_DEPTH} deep")
    out = []
    n = len(src)
    while i < n:
        c = src[i]
        if c == "`":
            return "".join(out), i + 1
        if c == "\\":
            text, i = _escape(src, i + 1)
            out.append(text)
            continue
        if src.startswith("${", i):
            out.append(HOLE)
            i = _skip_hole(src, i + 2, depth)
            continue
        out.append(c)
        i += 1
    return "".join(out), i


def _regex_end(src: str, i: int) -> int:
    """Past a regex literal (i is just after the opening slash) and its flags."""
    n = len(src)
    in_class = False
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == "\n":
            return i  # not a regex after all; give up at the line end
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            i += 1
            while i < n and _is_name_char(src[i]):
                i += 1
            return i
        i += 1
    return i


def _starts_regex(previous: Token | None) -> bool:
    if previous is None:
        return True
    if previous.kind == "name":
        return previous.value in REGEX_AFTER_NAMES
    if previous.kind == "punct":
        return previous.value not in {")", "]", "}"}
    return False


def tokens(src: str) -> list[Token]:
    out: list[Token] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c.isspace():
            i += 1
        elif src.startswith("//", i) or (i == 0 and src.startswith("#!")):
            end = src.find("\n", i)
            i = n if end == -1 else end
        elif src.startswith("/*", i):
            end = src.find("*/", i + 2)
            i = n if end == -1 else end + 2
        elif c in "'\"":
            value, end = _string(src, i + 1, c)
            out.append(Token("str", value, i))
            i = end
        elif c == "`":
            value, end = _template(src, i + 1)
            out.append(Token("template", value, i))
            i = end
        elif c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            j = i + 1
            while j < n and (_is_name_char(src[j]) or src[j] == "."):
                j += 1
            out.append(Token("num", src[i:j], i))
            i = j
        elif _is_name_char(c):
            j = i + 1
            while j < n and _is_name_char(src[j]):
                j += 1
            out.append(Token("name", src[i:j], i))
            i = j
        elif c == "/" and _starts_regex(out[-1] if out else None):
            i = _regex_end(src, i + 1)
        else:
            for size, group in ((3, PUNCT3), (2, PUNCT2)):
                if src[i : i + size] in group:
                    out.append(Token("punct", src[i : i + size], i))
                    i += size
                    break
            else:
                out.append(Token("punct", c, i))
                i += 1
    return out


@dataclass(frozen=True)
class Expr:
    """Something that isn't a literal: tokens[start:end]."""

    start: int
    end: int


OPEN = {"(": ")", "[": "]", "{": "}"}
CLOSE = {")", "]", "}"}


def skip_expression(toks: list[Token], i: int) -> int:
    """The index of the `,` or closing bracket that ends the expression starting at i, at its
    own nesting level. Brackets are counted, not matched: a stray one ends the expression."""
    depth = 0
    n = len(toks)
    while i < n:
        t = toks[i]
        if t.kind == "punct":
            if t.value in OPEN:
                depth += 1
            elif t.value in CLOSE:
                if depth == 0:
                    return i
                depth -= 1
            elif t.value in (",", ";") and depth == 0:
                return i
        i += 1
    return i


def _number(text: str) -> int | float | None:
    clean = text.replace("_", "")
    try:
        return int(clean, 0) if clean[:2].lower() in {"0x", "0o", "0b"} else int(clean)
    except ValueError:
        try:
            return float(clean)
        except ValueError:
            return None


def _is(toks: list[Token], i: int, value: str) -> bool:
    return i < len(toks) and toks[i].kind == "punct" and toks[i].value == value


def _literal(toks: list[Token], i: int, depth: int) -> tuple[Any, int]:
    """One literal at i, or (None, i) with nothing consumed if there isn't one."""
    t = toks[i]
    if t.kind in ("str", "template"):
        return t.value, i + 1
    if t.kind == "num":
        number = _number(t.value)
        return (number, i + 1) if number is not None else (None, i)
    if t.kind == "name" and t.value in ("true", "false", "null"):
        return {"true": True, "false": False, "null": None}[t.value], i + 1
    if t.kind == "punct" and t.value == "-" and i + 1 < len(toks) and toks[i + 1].kind == "num":
        number = _number(toks[i + 1].value)
        return (-number, i + 2) if number is not None else (None, i)
    if t.kind == "punct" and t.value == "{" and depth < MAX_DEPTH:
        return _object(toks, i + 1, depth + 1)
    if t.kind == "punct" and t.value == "[" and depth < MAX_DEPTH:
        return _array(toks, i + 1, depth + 1)
    return None, i


NOTHING = object()


def read_value(toks: list[Token], i: int, depth: int = 0) -> tuple[Any, int]:
    """The value starting at toks[i] and the index just past it (at the `,` or closing bracket
    that follows). Strings joined with `+` are joined; `x as const` and `x satisfies T` keep x;
    anything else is an Expr covering the whole expression."""
    start = i
    if i >= len(toks):
        return Expr(i, i), i
    value, j = _literal(toks, i, depth)
    if j == i:
        end = skip_expression(toks, i)
        return Expr(start, end), end
    while isinstance(value, str) and _is(toks, j, "+") and j + 1 < len(toks):
        more = toks[j + 1]
        if more.kind not in ("str", "template"):
            break
        value, j = value + more.value, j + 2
    if j < len(toks) and toks[j].kind == "name" and toks[j].value in ("as", "satisfies"):
        return value, skip_expression(toks, j)
    end = skip_expression(toks, j)
    if end != j:  # more follows: `"a" + name`, `[1].map(f)`. Not a literal after all.
        return Expr(start, end), end
    return value, j


def _key(toks: list[Token], i: int) -> tuple[str | None, int]:
    t = toks[i]
    if t.kind in ("name", "str", "num"):
        return t.value, i + 1
    if t.kind == "template" and HOLE not in t.value:
        return t.value, i + 1
    return None, i


def _object(toks: list[Token], i: int, depth: int) -> tuple[Any, int]:
    """From just after `{`. Spreads, computed keys and methods are skipped; shorthand `{a}`
    gives a: Expr."""
    out: dict[str, Any] = {}
    n = len(toks)
    while i < n:
        if _is(toks, i, "}"):
            return out, i + 1
        if _is(toks, i, ",") or _is(toks, i, ";"):  # ; in an interface or a block of code
            i += 1
            continue
        key, j = _key(toks, i)
        if key is not None and _is(toks, j, ":"):
            value, i = read_value(toks, j + 1, depth)
            out[key] = value
        elif key is not None and (_is(toks, j, ",") or _is(toks, j, "}")):
            out[key] = Expr(i, j)
            i = j
        else:  # ...spread, [computed]: value, method() {}, get x() {}
            i = skip_expression(toks, i)
        if i < n and toks[i].kind == "punct" and toks[i].value in (")", "]"):
            return Expr(i, i), skip_expression(toks, i)  # brackets don't pair up: not a literal
    return out, i


def _array(toks: list[Token], i: int, depth: int) -> tuple[Any, int]:
    out: list[Any] = []
    n = len(toks)
    while i < n:
        if _is(toks, i, "]"):
            return out, i + 1
        if _is(toks, i, ",") or _is(toks, i, ";"):
            i += 1
            continue
        value, i = read_value(toks, i, depth)
        out.append(value)
        if i < n and toks[i].kind == "punct" and toks[i].value in (")", "}"):
            return Expr(i, i), skip_expression(toks, i)
    return out, i


def call_args(toks: list[Token], i: int) -> tuple[list[Any], int]:
    """The arguments of a call whose `(` is at toks[i], and the index just past its `)`."""
    args: list[Any] = []
    i += 1
    n = len(toks)
    while i < n:
        if _is(toks, i, ")"):
            return args, i + 1
        if _is(toks, i, ","):
            i += 1
            continue
        value, j = read_value(toks, i)
        args.append(value)
        if j == i or (j < n and toks[j].kind == "punct" and toks[j].value in ("]", "}")):
            return args, j + 1  # stray bracket: stop here
        i = j
    return args, i

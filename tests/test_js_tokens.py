import time

import pytest

from mcpscan.js_tokens import HOLE, MAX_DEPTH, Expr, TooDeep, call_args, read_value, tokens


def kinds(src):
    return [(t.kind, t.value) for t in tokens(src)]


def value(src):
    toks = tokens(src)
    got, end = read_value(toks, 0)
    return got, end, toks


def test_comments_are_dropped():
    src = "#!/usr/bin/env node\n// a\nx /* b\n c */ = 1 // d"
    assert kinds(src) == [("name", "x"), ("punct", "="), ("num", "1")]


@pytest.mark.parametrize(
    ("src", "text"),
    [
        ('"plain"', "plain"),
        ("'single'", "single"),
        (r'"tab\there \"q\""', 'tab\there "q"'),
        (r"'\x41B\u{1F600}'", "AB\U0001f600"),
        ("'line \\\ncontinued'", "line continued"),
        (r"'\q stays'", "q stays"),
        (r"'\u{110000}'", "u{110000}"),
    ],
)
def test_strings_are_decoded(src, text):
    assert kinds(src) == [("str", text)]


def test_an_unterminated_string_stops_at_the_line_end():
    assert kinds('x = "oops\ny = 2') == [
        ("name", "x"), ("punct", "="), ("str", "oops"),
        ("name", "y"), ("punct", "="), ("num", "2"),
    ]  # fmt: skip


def test_templates_keep_text_and_mark_holes():
    src = "`Read ${path} and ${`nested ${deep}`} {not a hole} \\` end`"
    assert kinds(src) == [("template", f"Read {HOLE} and {HOLE} {{not a hole}} ` end")]


def test_braces_and_quotes_inside_a_hole_dont_end_it():
    src = "`a ${ {k: '}'}[\"k\"] /* } */ } b` + 1"
    assert kinds(src)[0] == ("template", f"a {HOLE} b")
    assert kinds(src)[1:] == [("punct", "+"), ("num", "1")]


@pytest.mark.parametrize(
    "src",
    [
        "x = /ab+c\\/[/]d/gi; y",
        "return /x/.test(s); y",
        "f(/\\d+/); y",
    ],
)
def test_regex_literals_are_skipped(src):
    names = [v for k, v in kinds(src) if k == "name"]
    assert names[-1] == "y" and "ab" not in names and "d" not in names[:-1]


def test_a_slash_after_a_value_divides():
    assert ("punct", "/") in kinds("a = b / c / d")
    assert [v for k, v in kinds("(a) / 2 / (b)") if k == "name"] == ["a", "b"]


def test_multi_character_punctuation():
    assert [v for k, v in kinds("a?.b ?? c => d === e ...f") if k == "punct"] == [
        "?.", "??", "=>", "===", "...",
    ]  # fmt: skip


@pytest.mark.parametrize(
    ("src", "expected"),
    [
        ('"a" + "b" + `c`', "abc"),
        ("42", 42),
        ("-1.5", -1.5),
        ("0x1F", 31),
        ("1_000", 1000),
        ("true", True),
        ("null", None),
        ("[1, 'two', [true],]", [1, "two", [True]]),
        ('{a: 1, "b c": "d", 3: [], `e`: null,}', {"a": 1, "b c": "d", "3": [], "e": None}),
        ('"read only" as const', "read only"),
        ("{type: 'object'} satisfies Schema", {"type": "object"}),
    ],
)
def test_literals_are_read(src, expected):
    got, end, toks = value(src)
    assert got == expected and end == len(toks)


@pytest.mark.parametrize(
    "src",
    ['"a" + name', "name", "f(1, 2)", "z.string().describe('x')", "[1].map(f)", "(a) => a", "10n"],
)
def test_anything_else_is_an_expression_covering_it_all(src):
    got, end, toks = value(src)
    assert isinstance(got, Expr) and (got.start, got.end) == (0, len(toks)) and end == len(toks)


def test_objects_skip_what_isnt_a_plain_key():
    got, _, toks = value("{...rest, [k]: 1, method() { return 1 }, get g() { return 2 }, a, b: 2}")
    assert got["b"] == 2 and isinstance(got["a"], Expr) and set(got) == {"a", "b"}


def test_an_expression_value_inside_an_object_leaves_the_rest_readable():
    got, _, toks = value("{s: z.string().describe('the path'), n: 3}")
    assert isinstance(got["s"], Expr) and got["n"] == 3
    assert [t.value for t in toks[got["s"].start : got["s"].end]][-2] == "the path"


def test_call_arguments():
    toks = tokens("server.tool('add', 'Adds.', { a: z.number() }, async ({a}) => a); next")
    args, end = call_args(toks, 3)
    assert args[:2] == ["add", "Adds."] and isinstance(args[2], dict)
    assert isinstance(args[3], Expr) and toks[end].value == ";"


@pytest.mark.parametrize("src", ["f(1, 2", "f(1, ]", "f({a: 1)", "f([1}"])
def test_broken_calls_end_without_crashing(src):
    toks = tokens(src)
    call_args(toks, 1)


def test_nesting_past_the_limit_is_skipped_not_recursed():
    deep = "[" * (MAX_DEPTH * 50) + "]" * (MAX_DEPTH * 50)
    got, end, toks = value(deep + ", 1")
    assert end == len(toks) - 2  # stopped at the comma after it


@pytest.mark.parametrize(
    "src",
    [
        '"' + "a" * 200_000,
        "`" + "${`" * 2000,
        "`${" * 2000,
        "/*" + "x" * 200_000,
        "{" * 100_000,
        "a(" * 50_000,
        "x = /" + "[" * 100_000,
        "'\\" * 100_000,
    ],
)
def test_hostile_input_is_fast(src):
    start = time.perf_counter()
    try:
        toks = tokens(src)
    except TooDeep:
        return  # the extractor turns this into a refusal
    if toks:
        read_value(toks, 0)
    assert time.perf_counter() - start < 2


def test_templates_nested_within_the_limit_are_read():
    src = "`" + "${`" * MAX_DEPTH + "x" + "`}" * MAX_DEPTH + "`"
    assert kinds(src) == [("template", HOLE)]


def test_templates_nested_past_the_limit_are_refused():
    with pytest.raises(TooDeep):
        tokens("`${" * (MAX_DEPTH + 2))

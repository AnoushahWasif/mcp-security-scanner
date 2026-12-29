"""Read tool, prompt and resource definitions out of TypeScript or JavaScript MCP server source,
without running it.

Covers the ways the official TypeScript SDK declares them:
- McpServer: `server.tool(name, description?, shape?, annotations?, handler)`,
  `server.registerTool(name, {title, description, inputSchema, annotations}, handler)`, and the
  same pairs for prompts (`prompt`, `registerPrompt`) and resources (`resource`,
  `registerResource`, with a URI or a `new ResourceTemplate("uri/{id}", ...)`).
  Parameters come from zod: the type, `.describe(...)`, and `.optional()` / `.default(...)`.
- Low-level Server: object literals with `name`, `description` and an inline JSON
  `inputSchema`, as returned from a tools/list handler.
- Server instructions: `new McpServer(info, {instructions: "..."})` (or `Server`).

Only literal text is read. A plain name is followed to its `const`, `let` or `var` value
when the file declares it exactly once (`server.registerTool(name, config, handler)` with both
declared above); a name declared twice, imported, or built by a function call is missed. A
template literal's ${...} holes become {…}. The result has the same shape as a
`tools/list` capture, like the Python extractor's.
"""

from pathlib import Path
from typing import Any

from mcpscan.collect import MAX_FILE_BYTES, MAX_ITEMS, CollectError
from mcpscan.js_tokens import Expr, Token, TooDeep, call_args, read_value, tokens

TOOL_CALLS = {"tool": "tools", "prompt": "prompts", "resource": "resources"}
REGISTER_CALLS = {
    "registerTool": "tools",
    "registerPrompt": "prompts",
    "registerResource": "resources",
}
SERVER_CLASSES = {"McpServer", "Server"}
ZOD_TYPES = {
    "string": "string", "number": "number", "boolean": "boolean", "array": "array",
    "object": "object", "record": "object", "bigint": "integer", "date": "string",
    "enum": "string", "literal": None, "any": None, "unknown": None, "union": None,
}  # fmt: skip
OPTIONAL = {"optional", "nullish", "default"}


def _top_level(toks: list[Token], expr: Expr):
    """(index, token) for the tokens of an expression outside any brackets, opening brackets
    included (so a call's `(` is there to read the arguments from)."""
    depth = 0
    for i in range(expr.start, expr.end):
        t = toks[i]
        if t.kind == "punct" and t.value in "([{":
            if depth == 0:
                yield i, t
            depth += 1
        elif t.kind == "punct" and t.value in ")]}":
            depth -= 1
        elif depth == 0:
            yield i, t


def _argument(toks: list[Token], i: int) -> Any:
    """The first argument of a call whose `(` is toks[i], as a value, or None."""
    if i < len(toks) and toks[i].kind == "punct" and toks[i].value == "(":
        args, _ = call_args(toks, i)
        return args[0] if args else None
    return None


def zod_property(toks: list[Token], expr: Expr) -> tuple[dict, bool]:
    """A JSON schema for one zod chain (`z.string().describe("...").optional()`), and whether
    it's required. Only the outer chain counts: `.describe()` inside `z.array(...)` doesn't."""
    schema: dict = {}
    required = True
    seen_type = False
    top = list(_top_level(toks, expr))
    for n, (_, t) in enumerate(top):
        if t.kind != "name" or n == 0 or top[n - 1][1].value not in (".", "?."):
            continue
        method = t.value
        call_at = top[n + 1][0] if n + 1 < len(top) else expr.end
        if not seen_type and method in ZOD_TYPES:
            seen_type = True
            if ZOD_TYPES[method]:
                schema["type"] = ZOD_TYPES[method]
            if method == "enum":
                values = _argument(toks, call_at)
                if isinstance(values, list) and all(isinstance(v, str) for v in values):
                    schema["enum"] = values
            first = _argument(toks, call_at)
            if isinstance(first, dict) and isinstance(first.get("description"), str):
                schema["description"] = first["description"]
        elif method == "describe":
            text = _argument(toks, call_at)
            if isinstance(text, str):
                schema["description"] = text
        elif method == "int" and schema.get("type") == "number":
            schema["type"] = "integer"
        elif method in OPTIONAL:
            required = False
            if method == "default":
                default = _argument(toks, call_at)
                if isinstance(default, str | int | float | bool):
                    schema["default"] = default
    return schema, required


_SHAPES: dict[int, tuple[Any, dict | None]] = {}


def _zod_shape(toks: list[Token], value: Any) -> dict | None:
    """A zod raw shape ({a: z.string()}) or a z.object({...}) as a JSON object schema. A
    shape shared through a constant is converted once per file (see extract_source)."""
    key = id(value)
    if key in _SHAPES and _SHAPES[key][0] is value:
        return _SHAPES[key][1]
    result = _convert_shape(toks, value)
    _SHAPES[key] = (value, result)  # holding value keeps its id from being reused
    return result


def _convert_shape(toks: list[Token], value: Any) -> dict | None:
    if isinstance(value, Expr):  # z.object({...}), maybe with .strict() and the like
        top = list(_top_level(toks, value))
        for n, (_, t) in enumerate(top):
            if t.kind == "name" and t.value == "object" and n + 1 < len(top):
                value = _argument(toks, top[n + 1][0])
                break
        else:
            return None
    if not isinstance(value, dict):
        return None
    if value.get("type") == "object" and isinstance(value.get("properties"), dict):
        return value  # already JSON schema
    properties, required = {}, []
    for name, item in value.items():
        if isinstance(item, Expr):
            properties[name], needed = zod_property(toks, item)
        elif isinstance(item, dict):
            properties[name], needed = item, False
        else:
            continue
        if needed:
            required.append(name)
    schema: dict = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    return schema


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _tool_from_args(toks: list[Token], name: str, rest: list[Any]) -> dict:
    """server.tool(name, description?, shape?, annotations?, handler)."""
    entry: dict = {"name": name, "description": ""}
    objects = [r for r in rest if isinstance(r, dict)]
    if rest and isinstance(rest[0], str):
        entry["description"] = rest[0]
    shape = _zod_shape(toks, objects[0]) if objects else None
    entry["inputSchema"] = shape or {"type": "object", "properties": {}}
    if len(objects) > 1:
        entry["annotations"] = {k: v for k, v in objects[1].items() if not isinstance(v, Expr)}
    return entry


def _resource_uri(toks: list[Token], value: Any) -> str | None:
    """A URI string, or the first argument of `new ResourceTemplate("...", ...)`."""
    if isinstance(value, str):
        return value
    if isinstance(value, Expr):
        for i in range(value.start, value.end - 1):
            if toks[i].kind == "name" and toks[i].value == "ResourceTemplate":
                return _text(_argument(toks, i + 1))
    return None


def _prompt_arguments(toks: list[Token], shape: Any) -> list[dict]:
    schema = _zod_shape(toks, shape) or {"properties": {}}
    return [
        {"name": n, **({"description": p["description"]} if "description" in p else {}),
         "required": n in schema.get("required", [])}
        for n, p in schema["properties"].items()
    ]  # fmt: skip


def _definition(toks: list[Token], method: str, args: list[Any]) -> tuple[str, dict] | None:
    if not args or not isinstance(args[0], str):
        return None
    name, rest = args[0], args[1:]
    key = TOOL_CALLS.get(method) or REGISTER_CALLS[method]
    registered = method in REGISTER_CALLS
    meta = rest[0] if registered and rest and isinstance(rest[0], dict) else {}
    if key == "tools":
        if not registered:
            return key, _tool_from_args(toks, name, rest)
        entry = {"name": name, "description": _text(meta.get("description")) or ""}
        entry["inputSchema"] = _zod_shape(toks, meta.get("inputSchema")) or {
            "type": "object",
            "properties": {},
        }
        if isinstance(meta.get("annotations"), dict):
            entry["annotations"] = {
                k: v for k, v in meta["annotations"].items() if not isinstance(v, Expr)
            }
    elif key == "prompts":
        if registered:
            description, shape = _text(meta.get("description")), meta.get("argsSchema")
        else:
            description = _text(rest[0]) if rest else None
            shape = next((r for r in rest if isinstance(r, dict)), None)
        entry = {"name": name, "description": description or ""}
        entry["arguments"] = _prompt_arguments(toks, shape)
    else:  # resources: (name, uri or template, metadata?, handler)
        uri = _resource_uri(toks, rest[0]) if rest else None
        if not uri:
            return None
        if registered:
            meta = rest[1] if len(rest) > 1 and isinstance(rest[1], dict) else {}
        else:
            meta = next((r for r in rest[1:] if isinstance(r, dict)), {})
        entry = {"name": name, "description": _text(meta.get("description")) or ""}
        entry["uriTemplate" if "{" in uri else "uri"] = uri
        if "{" in uri:
            key = "resourceTemplates"
    if registered and _text(meta.get("title")):
        entry["title"] = meta["title"]
    return key, entry


MAX_HOPS = 4  # const a = b; const b = c; ... and cycles stop here


class Names:
    """Values of names declared once in the file, read when first asked for."""

    def __init__(self, toks: list[Token]):
        self.toks = toks
        self.at: dict[str, int] = {}
        twice: set[str] = set()
        n = len(toks)
        for i, t in enumerate(toks[:-2]):
            if t.kind != "name" or t.value not in ("const", "let", "var"):
                continue
            name = toks[i + 1]
            if name.kind != "name":
                continue  # destructuring: const { z } = ...
            j = i + 2
            if toks[j].value == ":":  # a type annotation: find the = after it
                j = skip_expression_to_equals(toks, j + 1, min(n, j + 200))
            if j < n and toks[j].kind == "punct" and toks[j].value == "=":
                if name.value in self.at:
                    twice.add(name.value)
                self.at[name.value] = j + 1
        for name in twice:
            del self.at[name]
        self._done: dict[str, Any] = {}

    def resolve(self, value: Any, hops: int = 0) -> Any:
        """The value with plain names replaced by what they were declared as, inside objects
        and arrays too. Each name is worked out once, so repeated use stays cheap."""
        if isinstance(value, Expr) and value.end - value.start == 1:
            token = self.toks[value.start]
            if token.kind == "name" and token.value in self.at and hops < MAX_HOPS:
                if token.value not in self._done:
                    self._done[token.value] = value  # a cycle back here stays a name
                    raw, _ = read_value(self.toks, self.at[token.value])
                    self._done[token.value] = self.resolve(raw, hops + 1)
                return self._done[token.value]
            return value
        paren = self._json_schema_call(value) if isinstance(value, Expr) else None
        if paren is not None:
            # fromJsonSchema(schema): the SDK's wrapper for a plain JSON Schema input
            args, _ = call_args(self.toks, paren)
            return self.resolve(args[0], hops + 1) if args and hops < MAX_HOPS else value
        if isinstance(value, dict):
            return {k: self.resolve(v, hops) for k, v in value.items()}
        if isinstance(value, list):
            return [self.resolve(v, hops) for v in value]
        return value

    def _json_schema_call(self, value: Expr) -> int | None:
        """Where the `(` is, if the expression is `fromJsonSchema<T>(...)` and nothing more."""
        toks = self.toks
        if value.start == value.end:  # nothing there: the file ends in the middle of a call
            return None
        if toks[value.start].value != "fromJsonSchema" or toks[value.end - 1].value != ")":
            return None
        i = value.start + 1
        if i < value.end and toks[i].value == "<":  # a type argument
            depth = 0
            while i < value.end:
                depth += {"<": 1, ">": -1}.get(toks[i].value, 0)
                i += 1
                if depth == 0:
                    break
        return i if i < value.end and toks[i].value == "(" else None


def skip_expression_to_equals(toks: list[Token], i: int, end: int) -> int:
    """The index of the `=` that ends a type annotation, or `end` if there's none."""
    depth = 0
    while i < end:
        t = toks[i]
        if t.kind == "punct":
            if t.value in "([{<":
                depth += 1
            elif t.value in ")]}>":
                depth -= 1
            elif depth == 0 and t.value == "=":
                return i
            elif depth == 0 and t.value in (";", ","):
                return end
        i += 1
    return end


def _low_level_tools(toks: list[Token]) -> list[dict]:
    """Object literals with name, description and an inline inputSchema. One pass finds the
    object around each `inputSchema:`; each is read once, and objects inside one already read
    are skipped, so the cost stays in proportion to the file."""
    starts: list[int] = []
    stack: list[int] = []
    for i, t in enumerate(toks):
        if t.kind == "punct" and t.value in "([{":
            stack.append(i if t.value == "{" else -1)
        elif t.kind == "punct" and t.value in ")]}":
            if stack:
                stack.pop()
        elif (
            t.kind == "name"
            and t.value == "inputSchema"
            and i + 1 < len(toks)
            and toks[i + 1].value == ":"
            and stack
            and stack[-1] >= 0
        ):
            starts.append(stack[-1])
    tools, read_to = [], -1
    for start in starts:
        if start < read_to:
            continue
        value, read_to = read_value(toks, start)
        if (
            isinstance(value, dict)
            and isinstance(value.get("name"), str)
            and isinstance(value.get("inputSchema"), dict)
        ):
            entry = {"name": value["name"], "description": _text(value.get("description")) or ""}
            if _text(value.get("title")):
                entry["title"] = value["title"]
            entry["inputSchema"] = value["inputSchema"]
            if isinstance(value.get("annotations"), dict):
                entry["annotations"] = {
                    k: v for k, v in value["annotations"].items() if not isinstance(v, Expr)
                }
            tools.append(_plain(entry))
    return tools


def _plain(value: Any) -> Any:
    """Expr leftovers (a variable inside an inline schema) dropped, so the result is JSON."""
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items() if not isinstance(v, Expr)}
    if isinstance(value, list):
        return [_plain(v) for v in value if not isinstance(v, Expr)]
    return value


def extract_source(source: str, server: str) -> dict:
    try:
        toks = tokens(source)
    except TooDeep:
        raise CollectError(f"{server}: nested too deeply to read") from None
    out: dict = {"server": server, "tools": [], "prompts": [], "resources": []}
    names = Names(toks)
    _SHAPES.clear()
    read_to = -1
    found_count = 0
    n = len(toks)
    for i, t in enumerate(toks):
        if i < read_to or t.kind != "name" or i + 1 >= n or toks[i + 1].value != "(":
            continue
        after_dot = i > 0 and toks[i - 1].value in (".", "?.")
        if after_dot and (t.value in TOOL_CALLS or t.value in REGISTER_CALLS):
            args, read_to = call_args(toks, i + 1)
            found = _definition(toks, t.value, names.resolve(args))
            if found:
                key, entry = found
                out.setdefault(key, []).append(_plain(entry))
                found_count += 1
                if found_count > MAX_ITEMS:
                    break  # collect refuses this many anyway; no point building more
        elif t.value in SERVER_CLASSES and i > 0 and toks[i - 1].value == "new":
            args, _ = call_args(toks, i + 1)
            options = args[1] if len(args) > 1 and isinstance(args[1], dict) else {}
            if _text(options.get("instructions")):
                out["instructions"] = options["instructions"]
    out["tools"] += _low_level_tools(toks)
    _SHAPES.clear()
    return out


SUFFIXES = {".ts", ".mts", ".cts", ".js", ".mjs", ".cjs"}


def extract_file(path: Path, server: str | None = None) -> dict:
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        raise CollectError(f"{path.name} is {size:,} bytes, over the {MAX_FILE_BYTES:,} cap")
    try:
        source = path.read_bytes().decode("utf-8-sig")
    except UnicodeDecodeError:
        raise CollectError(f"{path.name} isn't UTF-8") from None
    return extract_source(source, server or path.parent.name)

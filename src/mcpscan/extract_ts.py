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

Only literal text is read: a description built from a variable or a function call is missed,
and a template literal's ${...} holes become {…}. The result has the same shape as a
`tools/list` capture, like the Python extractor's.
"""

from pathlib import Path
from typing import Any

from mcpscan.collect import MAX_FILE_BYTES, CollectError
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


def _zod_shape(toks: list[Token], value: Any) -> dict | None:
    """A zod raw shape ({a: z.string()}) or a z.object({...}) as a JSON object schema."""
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
    read_to = -1
    n = len(toks)
    for i, t in enumerate(toks):
        if i < read_to or t.kind != "name" or i + 1 >= n or toks[i + 1].value != "(":
            continue
        after_dot = i > 0 and toks[i - 1].value in (".", "?.")
        if after_dot and (t.value in TOOL_CALLS or t.value in REGISTER_CALLS):
            args, read_to = call_args(toks, i + 1)
            found = _definition(toks, t.value, args)
            if found:
                key, entry = found
                out.setdefault(key, []).append(_plain(entry))
        elif t.value in SERVER_CLASSES and i > 0 and toks[i - 1].value == "new":
            args, _ = call_args(toks, i + 1)
            options = args[1] if len(args) > 1 and isinstance(args[1], dict) else {}
            if _text(options.get("instructions")):
                out["instructions"] = options["instructions"]
    out["tools"] += _low_level_tools(toks)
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

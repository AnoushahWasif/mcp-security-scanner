"""Read tool, prompt and resource definitions out of Python MCP server source, without running it.

Covers the ways Python servers declare them:
- FastMCP decorators: `@mcp.tool()`, `@mcp.prompt()`, `@mcp.resource("uri")`, with the name and
  description from decorator arguments or the function name and docstring (as FastMCP does),
  and parameters from the signature, including `Annotated[..., Field(description=...)]`.
- The same calls on a function: `mcp.tool(fn, name=...)`, `mcp.tool()(fn)`, `mcp.add_tool(fn)`,
  `Tool.from_function(fn)`, `FunctionTool(fn)`.
- Low-level servers: `Tool(name=..., description=..., inputSchema={...})`, and the same thing as
  a plain dict with `name` and `inputSchema`.

Values are followed inside the file (see pyvalues.py), and into the server's other files when a
whole folder is scanned (see project.py). What can't be read, such as a description built at run
time, is listed under `unread`.

The result is the same shape as a `tools/list` capture, so everything downstream treats them alike.
The code is parsed, never imported: importing a server runs it.
"""

import ast
from pathlib import Path

from mcpscan.collect import MAX_FILE_BYTES, MAX_ITEMS, CollectError
from mcpscan.pyvalues import HOLE, Function, Scope, Values, called_name

DECORATORS = {"tool": "tools", "prompt": "prompts", "resource": "resources"}
SKIP_PARAMS = {"self", "ctx", "context"}
# Calls that fetch a value, so their one text argument is a key and not the tool's name.
LOOKUPS = {"getenv", "get", "environ", "getattr"}


def _kwargs(call: ast.Call) -> dict[str, ast.AST]:
    return {k.arg: k.value for k in call.keywords if k.arg}


def _is_none(node) -> bool:
    return node is None or (isinstance(node, ast.Constant) and node.value is None)


class Reader:
    def __init__(self, values: Values, server: str):
        self.values = values
        self.out: dict = {"server": server, "tools": [], "prompts": [], "resources": []}
        self.unread: dict[str, None] = {}  # a dict, to keep the order and drop repeats
        for node in ast.walk(values.scope.tree):
            if isinstance(node, Function):
                for decorator in node.decorator_list:
                    self._decorated(node, decorator)
            elif isinstance(node, ast.Call) and called_name(node) != "dict":
                self._call(node)
            elif isinstance(node, ast.Dict | ast.Call | ast.BinOp):
                self._tool_dict(node)
        self.unread |= dict.fromkeys(values.changes.lost_in(values.scope))
        if self.unread:
            self.out["unread"] = list(self.unread)

    def _add(self, key: str, entry: dict) -> None:
        entries = self.out.setdefault(key, [])
        if entry in entries:
            return
        if len(entries) == MAX_ITEMS:
            raise CollectError(f"more than {MAX_ITEMS} {key}")
        entries.append(entry)

    def _read(self, node, what: str, value: bool = False):
        """The node's text (or value). Anything in it that isn't known is noted as `what`."""
        before = self.values.missed
        found = self.values.value(node) if value else self.values.text(node)
        if self.values.missed > before:
            self.unread[what] = None
        return found

    def _name(self, node) -> str | None:
        """A tool's name. `prefixed("run")` counts as "run": the prefix is a run-time setting."""
        name = self.values.text(node)
        if name and name.replace(HOLE, "").strip():
            return name
        call = self.values.follow(node)
        if isinstance(call, ast.Call) and called_name(call) not in LOOKUPS and len(call.args) == 1:
            return self.values.text(call.args[0])
        return None

    def _input_schema(self, fn: Function, label: str) -> dict:
        args = [a for a in fn.args.args + fn.args.kwonlyargs if a.arg not in SKIP_PARAMS]
        positional = fn.args.args
        with_defaults = positional[len(positional) - len(fn.args.defaults) :]
        defaults = {a.arg: d for a, d in zip(with_defaults, fn.args.defaults, strict=True)}
        for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True):
            if d is not None:
                defaults[a.arg] = d
        before = self.values.missed
        properties = {a.arg: self.values.parameter(a.annotation, defaults.get(a.arg)) for a in args}
        if self.values.missed > before:
            self.unread[f"a parameter of {label}"] = None
        schema: dict = {"type": "object", "properties": properties}
        required = [a.arg for a in args if a.arg not in defaults]
        if required:
            schema["required"] = required
        return schema

    def _decorated(self, fn: Function, decorator) -> None:
        call = decorator if isinstance(decorator, ast.Call) else None
        target = call.func if call else decorator
        if isinstance(target, ast.Attribute) and target.attr in DECORATORS:
            args = call.args if call else []
            self._function(DECORATORS[target.attr], fn, args, _kwargs(call) if call else {})

    def _function(self, key: str, fn: Function, args: list, kwargs: dict) -> None:
        kwargs, _ = self.values.changed(fn, kwargs)
        name = (self._name(kwargs["name"]) if "name" in kwargs else None) or fn.name
        before = self.values.missed
        entry: dict = {"name": name, "description": self.values.docstring(fn)}
        if self.values.missed > before:
            self.unread[f"the description of {name}"] = None
        if not _is_none(kwargs.get("description")):
            description = self._read(kwargs["description"], f"the description of {name}")
            if description is not None:
                entry["description"] = description
        title = self.values.text(kwargs["title"]) if "title" in kwargs else None
        if title:
            entry["title"] = title
        if key == "resources":
            uri_node = args[0] if args else kwargs.get("uri")
            uri = self.values.text(uri_node) if uri_node is not None else None
            if not uri:
                self.unread[f"the resource {name}, whose URI is set at run time"] = None
                return
            entry["uri" if "{" not in uri else "uriTemplate"] = uri
            if "{" in uri:
                key = "resourceTemplates"
        elif key == "tools":
            entry["inputSchema"] = self._input_schema(fn, name)
            self._annotations(kwargs, entry)
        else:  # prompts
            schema = self._input_schema(fn, name)
            entry["arguments"] = [
                {"name": n, **({"description": p["description"]} if "description" in p else {}),
                 "required": n in schema.get("required", [])}
                for n, p in schema["properties"].items()
            ]  # fmt: skip
        self._add(key, entry)

    def _annotations(self, kwargs: dict, entry: dict) -> None:
        if "annotations" not in kwargs:
            return
        node = self.values.follow(kwargs["annotations"])
        if isinstance(node, ast.Call) and called_name(node) == "ToolAnnotations":
            pairs = _kwargs(node)
            node = ast.Dict(keys=[ast.Constant(k) for k in pairs], values=list(pairs.values()))
        if isinstance(node, ast.Dict):
            entry["annotations"] = self.values.value(node)

    def _call(self, call: ast.Call) -> None:
        name = called_name(call)
        kwargs, unknown = self.values.changed(call, _kwargs(call))
        if unknown and name == "Tool":
            self.unread[f"a change to the tool on line {call.lineno}"] = None
        if name in {"FastMCP", "Server", "MCPServer"} and not _is_none(kwargs.get("instructions")):
            instructions = self._read(kwargs["instructions"], "the server instructions")
            if instructions:
                self.out["instructions"] = instructions
        elif name == "Tool" and ("name" in kwargs or "description" in kwargs):
            self._tool(kwargs, call.lineno)
        elif isinstance(call.func, ast.Call):  # mcp.tool(name="x")(fn)
            made = call.func
            if isinstance(made.func, ast.Attribute) and made.func.attr in DECORATORS and call.args:
                key = DECORATORS[made.func.attr]
                self._registered(key, call.args[0], made.args, _kwargs(made), call.lineno)
        elif name in {"add_tool", "FunctionTool", "from_function"} or (
            name in {"tool", "prompt"}
            and isinstance(call.func, ast.Attribute)
            and not self.values.is_module(call.func.value)  # inquirer.prompt(questions)
        ):
            fn = call.args[0] if call.args else kwargs.get("fn", kwargs.get("func"))
            if isinstance(fn, ast.Name | ast.Attribute):
                key = DECORATORS.get(name, "tools")
                self._registered(key, fn, [], kwargs, call.lineno)

    def _registered(self, key: str, node, args: list, kwargs: dict, line: int) -> None:
        """A function handed to a register call instead of decorated."""
        functions = self.values.functions_of(node)
        for fn in functions:
            self._function(key, fn, args, kwargs)
        if functions:
            return
        if key == "tools" and not _is_none(kwargs.get("description")):
            self._tool(kwargs, line)
            return
        known = self.values.follow(node)
        if isinstance(known, ast.Constant) or (
            isinstance(known, ast.Call) and called_name(known) in {"Tool", "from_function"}
        ):
            return  # a name for a decorator, or a tool that is read where it's made
        root = node
        while isinstance(root, ast.Attribute):
            root = root.value
        imported = isinstance(root, ast.Name) and self.values.is_imported(root)
        # Its text is a docstring we don't have, so it isn't counted as a scanned tool.
        name = self._name(kwargs["name"]) if "name" in kwargs else None
        why = "is in another file" if imported else "is chosen at run time"
        self.unread[f"the {key[:-1]} {name or ast.unparse(node)}, which {why}"] = None

    def _tool(self, kwargs: dict, line: int) -> None:
        name = self._name(kwargs["name"]) if "name" in kwargs else None
        label = name or f"the tool on line {line}"
        description = None
        if not _is_none(kwargs.get("description")):
            description = self._read(kwargs["description"], f"the description of {label}")
        if not name:
            if not description:
                # Usually a copy of a tool listed somewhere else: Tool(name=t.name, ...).
                self.unread.pop(f"the description of {label}", None)
                self.unread[f"{label}, which is built at run time"] = None
                return
            name = f"unnamed-line-{line}"
        entry: dict = {"name": name, "description": description or ""}
        title = self.values.text(kwargs["title"]) if "title" in kwargs else None
        if title:
            entry["title"] = title
        for key in ("inputSchema", "outputSchema"):
            if not _is_none(kwargs.get(key)):
                schema = self._read(kwargs[key], f"part of the {key} of {name}", value=True)
                if isinstance(schema, dict):
                    entry[key] = schema
        self._annotations(kwargs, entry)
        self._add("tools", entry)

    def _tool_dict(self, node: ast.Dict | ast.Call | ast.BinOp) -> None:
        pairs, unknown = self.values.changed(node, self.values.pairs(node))
        if "name" in pairs and "inputSchema" in pairs:
            if unknown:
                self.unread[f"a change to the tool on line {node.lineno}"] = None
            self._tool(pairs, node.lineno)


def parse(source: str, name: str) -> ast.Module:
    try:
        return ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        raise CollectError(f"{name}: not parseable Python ({type(exc).__name__})") from None


def read(values: Values, server: str) -> dict:
    try:
        return Reader(values, server).out
    except RecursionError:
        raise CollectError(f"{server}: nested too deeply to read") from None


def extract_source(source: str, server: str) -> dict:
    return read(Values(Scope(parse(source, server))), server)


def source_of(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        raise CollectError(f"{path.name} is {size:,} bytes, over the {MAX_FILE_BYTES:,} cap")
    try:
        return path.read_bytes().decode("utf-8-sig")
    except UnicodeDecodeError:
        raise CollectError(f"{path.name} isn't UTF-8") from None


def extract_file(path: Path, server: str | None = None) -> dict:
    return extract_source(source_of(path), server or path.parent.name)

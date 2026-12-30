"""Work out what an expression in Python source is worth, without running it.

Only what the source itself says is followed: literals, names bound exactly once to a value, class
constants (`Names.ADD`, `Names.ADD.value`) and a few text helpers such as `textwrap.dedent`.
Anything else is UNKNOWN and remembered in `Values.missed`, so the caller can say what it
couldn't read instead of treating it as empty.

A name imported from another file is followed only when that file is one of the modules handed
in (see project.py). Every node remembers the file it came from, so a name is always looked up
where where it was written.

Text that the source changes later is read along with the first text (see changes.py).
"""

import ast
import inspect
import textwrap
from contextlib import suppress
from dataclasses import dataclass
from typing import Protocol

from mcpscan.changes import UPDATE, Budget, Changes, Write, writes_in

UNKNOWN = object()
HOLE = "{…}"
# In characters of text, so slow steps use up the same budget sooner.
NODE_COST = 10
FIELD_COST = 200
STRIPS = {"strip": str.strip, "lstrip": str.lstrip, "rstrip": str.rstrip}
HELPERS = STRIPS | {
    "dedent": textwrap.dedent,
    "cleandoc": inspect.cleandoc,
    "str": str,
    "_": str,
    "gettext": str,
}
# Schema keys whose value is a number or a switch, never text for the model.
NOT_TEXT = {
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
    "minLength", "maxLength", "minItems", "maxItems", "additionalProperties", "uniqueItems",
}  # fmt: skip

Function = ast.FunctionDef | ast.AsyncFunctionDef


def called_name(call: ast.Call) -> str:
    return call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "")


@dataclass(frozen=True)
class Import:
    """`from ..pkg import name` is Import(2, ("pkg",), "name"); `import a.b as c` has no name."""

    level: int
    module: tuple[str, ...]
    name: str | None = None


@dataclass(frozen=True)
class Module:
    """A file or folder that an import names."""

    parts: tuple[str, ...]


class Modules(Protocol):
    """How imports are found. project.Project is the real one; a lone file has none."""

    set_later: set[str]
    changes: Changes

    def scope(self, module: Module) -> "Scope | None": ...
    def find(self, scope: "Scope", wanted: Import) -> Module | None: ...
    def child(self, module: Module, name: str) -> Module | None: ...
    def docs_for(self, name: str) -> list[tuple["Scope", ast.AST, ast.AST]]: ...


class Names:
    """Every value the names of one function (or of the file, outside functions) are ever given.

    Only changes.py uses this: a change can land on any of them, while reading a text needs a
    name that has a single value."""

    def __init__(self):
        self.values: dict[str, list[ast.AST]] = {}
        self.looped: dict[str, list[ast.AST]] = {}
        self.params: dict[str, tuple[Function, int]] = {}
        self.elsewhere: set[str] = set()  # `global x`

    def __contains__(self, name: str) -> bool:
        return any(name in d for d in (self.values, self.looped, self.params, self.elsewhere))


class Scope:
    """What one file binds, and how often."""

    def __init__(self, tree: ast.AST, path: tuple[str, ...] = (), is_package: bool = False):
        self.tree = tree
        self.path = path
        self.package = path if is_package else path[:-1]
        self.imports: dict[str, Import] = {}
        self.stars: list[Import] = []
        self.loads: list[Import] = []  # `import a.b` binds only a, but runs a/b.py too
        self.functions: dict[str, list[Function]] = {}
        self.classes: dict[str, list[ast.ClassDef]] = {}
        self.bound: dict[str, int] = {}
        self.assigned: dict[str, ast.AST] = {}
        self.loops: dict[str, ast.AST] = {}
        self.set_later: set[str] = set()  # attributes given a value from outside: `T.D = ...`
        self.set_from_outside: set[str] = set()  # the same, without `self.D = ...`
        self.docs: list[tuple[ast.AST, ast.AST]] = []  # `fn.__doc__ = text`
        self.found: dict = {}  # where each name leads, worked out once
        self.from_stars: dict[str, Scope | None] | None = None
        self.writes: list[Write] = []
        self.calls: dict[str, list[ast.Call]] = {}
        self.on_self: dict[str, list[ast.AST]] = {}
        self.names: dict[int, Names] = {id(tree): Names()}
        self.filled_in: dict[str, list[Names]] = {}  # by functions, after `global x`
        tree.within = ()
        for node in ast.walk(tree):
            node.scope = self
            self._collect(node)
            self._collect_changes(node)
            for child in ast.iter_child_nodes(node):
                # Defaults and decorators belong outside, but a name too many does no harm here.
                child.within = (*node.within, node) if isinstance(node, Function) else node.within

    def _collect(self, node: ast.AST) -> None:
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store | ast.Del):
            self._bind(node.id)
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store | ast.Del):
            self.set_later.add(node.attr)
            if not _is_name(node.value, "self"):
                self.set_from_outside.add(node.attr)
        elif isinstance(node, ast.arg):
            self._bind(node.arg)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                parts = tuple(alias.name.split("."))
                self.loads.append(Import(0, parts))
                self._bind(alias.asname or parts[0])
                self.imports[alias.asname or parts[0]] = Import(
                    0, parts if alias.asname else parts[:1]
                )
        elif isinstance(node, ast.ImportFrom):
            module = tuple(node.module.split(".")) if node.module else ()
            for alias in node.names:
                if alias.name == "*":
                    self.stars.append(Import(node.level, module))
                    continue
                name = alias.asname or alias.name
                self._bind(name)
                self.imports[name] = Import(node.level, module, alias.name)
        elif isinstance(node, ast.ExceptHandler | ast.MatchAs | ast.MatchStar) and node.name:
            self._bind(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            self._bind(node.rest)
        elif isinstance(node, Function):
            self._bind(node.name)
            self.functions.setdefault(node.name, []).append(node)
        elif isinstance(node, ast.ClassDef):
            self._bind(node.name)
            self.classes.setdefault(node.name, []).append(node)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.assigned[target.id] = node.value
        elif isinstance(node, ast.AnnAssign | ast.NamedExpr):
            if isinstance(node.target, ast.Name) and node.value is not None:
                self.assigned[node.target.id] = node.value
        elif isinstance(node, ast.For | ast.AsyncFor | ast.comprehension) and isinstance(
            node.target, ast.Name
        ):
            self.loops[node.target.id] = node.iter

    def _collect_changes(self, node: ast.AST) -> None:
        for write in writes_in(node):
            self.writes.append(write)
            if write.key == "__doc__":
                self.docs.append((write.target, write.value))
        if isinstance(node, Function):
            self.names[id(node)] = Names()
            for index, arg in enumerate(node.args.posonlyargs + node.args.args):
                self.names[id(node)].params[arg.arg] = (node, index)
            for arg in node.args.kwonlyargs:
                self.names[id(node)].params[arg.arg] = (node, -1)
            return
        names = self.names[id(node.within[-1] if node.within else self.tree)]
        if isinstance(node, ast.Global | ast.Nonlocal):
            names.elsewhere.update(node.names)
            for name in node.names:
                self.filled_in.setdefault(name, []).append(names)
        elif isinstance(node, ast.Assign | ast.AnnAssign | ast.NamedExpr) and node.value:
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Tuple | ast.List):  # first, second = TOOLS
                    for name in _names_in(target):
                        names.looped.setdefault(name.id, []).append(node.value)
                elif isinstance(target, ast.Name):
                    names.values.setdefault(target.id, []).append(node.value)
                elif isinstance(target, ast.Attribute) and _is_name(target.value, "self"):
                    self.on_self.setdefault(target.attr, []).append(node.value)
        elif isinstance(node, ast.For | ast.AsyncFor | ast.comprehension):
            for name in _names_in(node.target):
                names.looped.setdefault(name.id, []).append(node.iter)
        elif isinstance(node, ast.Call):
            self.calls.setdefault(called_name(node), []).append(node)

    def names_at(self, node: ast.AST, name: str) -> list["Names"]:
        """Where a name used at this node can get its values: its function, or the whole file."""
        found = []
        for function in reversed(getattr(node, "within", ())):
            names = self.names[id(function)]
            if name in names:
                found.append(names)
                if name not in names.elsewhere:
                    return found
        # A function can also fill in a file's name after `global`.
        return [*found, self.names[id(self.tree)], *self.filled_in.get(name, [])]

    def _bind(self, name: str) -> None:
        self.bound[name] = self.bound.get(name, 0) + 1


class Values:
    def __init__(self, scope: Scope, modules: Modules | None = None, budget: Budget | None = None):
        self.missed = 0
        self.scope = scope
        self.modules = modules
        self._following: set[int] = set()
        self._spend = (budget or Budget()).spend
        self._items: dict[int, ast.AST] = {}
        self._joint: dict[tuple[int, ...], ast.AST] = {}
        self._first: dict[int, ast.AST | None] = {}  # what a changed value was before
        self.changes: Changes | None = None
        self.changes = modules.changes if modules else Changes([scope], self)
        self._items.clear()  # looked up before all the changes were known

    def spend_node(self, count: int = 1) -> None:
        self._spend(NODE_COST * count)

    def home(self, node) -> Scope:
        # Nodes made here, such as the dict for dict(a=1), have no file of their own.
        return getattr(node, "scope", self.scope)

    def _find(self, scope: Scope, name: str) -> tuple[Scope, str] | Module | None:
        """Where a name gets its one value, through any imports. None if that isn't certain."""
        if name not in scope.found:
            scope.found[name] = self._search(scope, name)
        return scope.found[name]

    def _search(self, scope: Scope, name: str) -> tuple[Scope, str] | Module | None:
        start = scope
        for _ in range(20):
            count = scope.bound.get(name, 0)
            if count > 1:
                return None
            if count and name not in scope.imports:
                changed = scope is not start and name in self.modules.set_later
                return None if changed else (scope, name)
            if self.modules is None:
                return None
            if not count:
                other = self.star(scope, name)
                if other is None:
                    return None
                scope = other
                continue
            wanted = scope.imports[name]
            module = self.modules.find(scope, wanted)
            if module is None or wanted.name is None:
                return module
            other = self.modules.scope(module)
            if other is scope or other is None or not self._has(other, wanted.name):
                return self.modules.child(module, wanted.name)
            scope, name = other, wanted.name
        return None

    def _has(self, scope: Scope, name: str) -> bool:
        return name in scope.bound or self.star(scope, name) is not None

    def star(self, scope: Scope, name: str) -> Scope | None:
        """The one file a name can come from through `from x import *`."""
        if self.modules is None or name.startswith("_"):
            return None
        if scope.from_stars is None:
            scope.from_stars = self._star_names(scope)
        return scope.from_stars.get(name)

    def _star_names(self, scope: Scope) -> dict[str, Scope | None]:
        names: dict[str, Scope | None] = {}
        for star in scope.stars:
            module = self.modules.find(scope, star)
            other = self.modules.scope(module) if module else None
            if other is None:
                return {}  # a package we don't have could be the one that sets it
            self._spend(len(other.bound))
            for name in other.bound:
                names[name] = None if name in names else other
        return names

    def _where(self, node) -> tuple[Scope, str] | Module | None:
        """The file and name a reference means: `x`, or `module.x`."""
        if isinstance(node, ast.Name):
            return self._find(self.home(node), node.id)
        if isinstance(node, ast.Attribute) and self.modules is not None:
            module = self._where(node.value)
            if not isinstance(module, Module):
                return None
            scope = self.modules.scope(module)
            if scope is None or not self._has(scope, node.attr):
                return self.modules.child(module, node.attr)
            return None if node.attr in self.modules.set_later else self._find(scope, node.attr)
        return None

    def module_scope(self, node) -> Scope | None:
        module = self._where(node) if isinstance(node, ast.Name | ast.Attribute) else None
        return self.modules.scope(module) if isinstance(module, Module) else None

    def is_imported(self, name: ast.Name) -> bool:
        return name.id in self.home(name).imports

    def is_module(self, node) -> bool:
        """`import x` made this name, so it's a module and not an object like `mcp`."""
        wanted = self.home(node).imports.get(node.id) if isinstance(node, ast.Name) else None
        return wanted is not None and wanted.name is None

    def follow(self, node):
        """The expression a name stands for, or the node itself if that isn't certain."""
        for _ in range(20):
            if isinstance(node, ast.Subscript):
                item = self._item(node)
                if item is node:
                    return node
                node = item
                continue
            if not isinstance(node, ast.Name | ast.Attribute):
                return node
            where = self._where(node)
            if isinstance(where, tuple):
                target = where[0].assigned.get(where[1])
            else:
                target = self._class_constant(node) if isinstance(node, ast.Attribute) else None
            if target is None:
                return node
            node = target
        return node

    def _item(self, node: ast.Subscript):
        """What `TEXTS["add"]` or `TEXTS[0]` is, or the node itself if that isn't certain."""
        if id(node) not in self._items:
            self._items[id(node)] = node  # names that point at each other end here
            with suppress(RecursionError):  # hundreds of names deep: listed as unread
                self._items[id(node)] = self._look_up(node)
        return self._items[id(node)]

    def _look_up(self, node: ast.Subscript):
        holder, key = self.follow(node.value), self.follow(node.slice)
        if not isinstance(key, ast.Constant):
            return node
        if isinstance(holder, ast.Dict):
            keys = [self.follow(k) for k in holder.keys]
            if not all(isinstance(k, ast.Constant) for k in keys):
                return node
            found = [v for k, v in zip(keys, holder.values, strict=True) if k.value == key.value]
        elif isinstance(holder, ast.List | ast.Tuple) and isinstance(key.value, int):
            starred = any(isinstance(e, ast.Starred) for e in holder.elts)
            found = [] if starred else holder.elts[key.value :][:1]
        else:
            return node
        written = self.changes.of(holder) if self.changes else []
        if any(k is UPDATE or isinstance(k, ast.AST) for k, _ in written):
            return node
        return (
            self._both(found[-1] if found else None, [v for k, v in written if k == key.value])
            or node
        )

    def _both(self, first, later: list):
        """One expression for a value and what it's changed to."""
        if not later:
            return first
        options = [first, *later] if first is not None else later
        mark = tuple(map(id, options))
        if mark not in self._joint:
            self._joint[mark] = ast.BoolOp(op=ast.Or(), values=options)
            self._first[id(self._joint[mark])] = first
        return self._joint[mark]

    def pairs(self, node, inside: frozenset = frozenset()) -> dict[str, ast.AST]:
        """The keys and values of a dict, with {**shared} filled in where it can be.

        `dict(shared, a=1)` and `shared | {"a": 1}` are dicts too."""
        node = self.follow(node)
        if id(node) in inside:
            return {}
        inside |= {id(node)}
        self.spend_node()
        out: dict[str, ast.AST] = {}
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return self.pairs(node.left, inside) | self.pairs(node.right, inside)
        if isinstance(node, ast.Call) and called_name(node) == "dict":
            for shared in node.args[:1]:
                out = self.pairs(shared, inside)
            return out | {k.arg: k.value for k in node.keywords if k.arg}
        if not isinstance(node, ast.Dict):
            return {}
        for key, value in zip(node.keys, node.values, strict=True):
            self.spend_node()
            if key is None:
                out |= self.pairs(value, inside)
            elif isinstance(key, ast.Constant) and isinstance(key.value, str):
                out[key.value] = value
        return out

    def changed(self, node, pairs: dict[str, ast.AST]) -> tuple[dict[str, ast.AST], bool]:
        """A tool's fields with the later changes added, and whether one couldn't be followed."""
        later: dict[str, list[ast.AST]] = {}
        unknown = False
        for key, value in self.changes.of(node):
            if key is UPDATE:
                more = self.follow(value)
                if isinstance(more, ast.Dict):
                    for name, new in self.pairs(more).items():
                        later.setdefault(name, []).append(new)
                else:
                    unknown = True
            elif isinstance(key, str):
                later.setdefault(key, []).append(value)
            else:
                unknown = True
        if "name" in pairs and "name" in later:
            # A tool has one name. A new one that isn't fully known is usually a prefix.
            before = self.missed
            names = [n for n in later.pop("name") if self.text(n) and self.missed == before]
            self.missed = before
            pairs = pairs | ({"name": names[-1]} if names else {})
        return pairs | {k: self._both(pairs.get(k), v) for k, v in later.items()}, unknown

    def _class_constant(self, node: ast.Attribute):
        if node.attr == "value" and isinstance(node.value, ast.Attribute):
            node = node.value  # an enum member: Names.ADD.value
        cls = self.class_of(node.value)
        if cls is None or node.attr in self.home(cls).set_later:
            return None
        if self.modules is not None and node.attr in self.modules.set_later:
            return None
        found = [
            s.value
            for s in cls.body
            if (isinstance(s, ast.Assign) and any(_is_name(t, node.attr) for t in s.targets))
            or (isinstance(s, ast.AnnAssign) and _is_name(s.target, node.attr))
        ]
        return found[0] if len(found) == 1 else None

    def docstring(self, fn: Function) -> str:
        """The docstring, and anything the source sets `fn.__doc__` to."""
        home = self.home(fn)
        texts = [ast.get_docstring(fn)]
        texts += [self.text(value) for target, value in home.docs if _named(target) == fn.name]
        for key, value in self.changes.of(fn):  # through another name for the function
            if key == "__doc__":
                texts.append(self.text(value))
        for scope, target, value in self.modules.docs_for(fn.name) if self.modules else []:
            if scope is not home and fn in self._function(target):
                texts.append(self.text(value))
        return "\n".join(dict.fromkeys(t for t in texts if t))

    def class_of(self, node) -> ast.ClassDef | None:
        where = self._where(node)
        return where[0].classes.get(where[1], [None])[0] if isinstance(where, tuple) else None

    def functions_of(self, node) -> list[Function]:
        """The functions a reference means: `fn`, `module.fn`, `self.fn`, or a loop over some."""
        home = self.home(node)
        if isinstance(node, ast.Name) and node.id in home.loops and home.bound[node.id] == 1:
            options = self.follow(home.loops[node.id])
            if isinstance(options, ast.List | ast.Tuple | ast.Set):
                elements = list(options.elts)
                for key, value in self.changes.of(options):
                    more = self.follow(value) if key is UPDATE else None
                    if isinstance(more, ast.List | ast.Tuple | ast.Set):
                        elements += more.elts
                    elif more is None:
                        elements.append(value)
                return [f for o in elements for f in self._function(o)]
            return []
        return self._function(node)

    def _function(self, node) -> list[Function]:
        node = self.follow(node)
        where = self._where(node)
        if isinstance(where, tuple):
            return where[0].functions.get(where[1], [])
        if isinstance(node, ast.Attribute) and _is_name(node.value, "self"):
            found = self.home(node).functions.get(node.attr, [])
            return found if len(found) == 1 else []
        return []

    def _miss(self):
        self.missed += 1
        return UNKNOWN

    def text(self, node) -> str | None:
        """The text, with {…} where a part isn't known. None if none of it is, or it isn't text."""
        value = self.value(node)
        return value if isinstance(value, str) else None

    def value(self, node):
        """A JSON-like value. Unknown parts of a dict or list are left out and counted."""
        target = self.follow(node)
        if id(target) in self._following:
            # `T["d"] = T["d"] + "more"` means the text T["d"] had before.
            first = self._first.get(id(target))
            return self._miss() if first is None else self.value(first)
        self._following.add(id(target))
        try:
            return self._read(target)
        finally:
            self._following.discard(id(target))

    def _read(self, node):
        self._spend(NODE_COST)
        if isinstance(node, ast.Constant):
            return self._constant(node.value)
        if isinstance(node, ast.JoinedStr):
            parts = [v.value if isinstance(v, ast.FormattedValue) else v for v in node.values]
            return self._joined([self._part(p) for p in parts])
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._sum(node)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            left = self.value(node.left)
            self.missed += 1  # the values put in are run-time ones
            return left if isinstance(left, str) else UNKNOWN
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            sides = [v for v in map(self.value, [node.left, node.right]) if isinstance(v, dict)]
            return self._merged(sides[0], sides[-1]) if sides else self._miss()
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            number = self.value(node.operand)
            return -number if isinstance(number, int | float) else self._miss()
        if isinstance(node, ast.IfExp | ast.BoolOp):
            # Either side can reach the model, so both are read.
            options = [node.body, node.orelse] if isinstance(node, ast.IfExp) else node.values
            values = [v for v in map(self.value, options) if v is not UNKNOWN and v is not None]
            if not values:
                return self._miss()
            both = values[0]
            for value in values[1:]:
                if type(value) is type(both):
                    both = self._merged(both, value)
            return both
        if isinstance(node, ast.Dict):
            return self._dict(node)
        if isinstance(node, ast.List | ast.Tuple | ast.Set):
            return self._list(node.elts) + self._added(node)
        if isinstance(node, ast.Call):
            return self._call(node)
        return self._miss()

    def _merged(self, old, new):
        """Two values that can both reach the model."""
        if isinstance(old, str) and isinstance(new, str):
            self._spend(len(old) + len(new))
            return old if new in old else new if old in new else f"{old}\n{new}"
        if isinstance(old, dict) and isinstance(new, dict):
            self._spend(NODE_COST * (len(old) + len(new)))
            return old | {k: self._merged(old[k], v) if k in old else v for k, v in new.items()}
        if isinstance(old, list) and isinstance(new, list):
            self._spend(NODE_COST * (len(old) + len(new)))
            return old + new
        return old if isinstance(old, str | dict | list) else new

    def _apply(self, node, out: dict) -> dict:
        """The changes made to a dict after it was written down."""
        for key, value in self.changes.of(node):
            before = self.missed
            new = self.value(value)
            if key is UPDATE:
                out = self._merged(out, new) if isinstance(new, dict) else out
                continue
            if isinstance(key, ast.AST):
                self.missed += isinstance(new, str | dict | list)
                key = HOLE
            elif key in NOT_TEXT:
                self.missed = before
            if new is not UNKNOWN and key is not None:
                out[str(key)] = self._merged(out.get(str(key)), new)
        return out

    def _added(self, node) -> list:
        """What is put into a list after it was written down."""
        out = []
        for key, value in self.changes.of(node):
            new = self.value(value)
            if key is UPDATE:
                out += new if isinstance(new, list) else []
            elif new is not UNKNOWN:
                out.append(new)
        return out

    def _constant(self, value):
        if isinstance(value, str):
            self._spend(len(value))
            return value
        if value is None or isinstance(value, bool | float):
            return value
        # A hex literal can be too long for json to print as a decimal.
        if isinstance(value, int) and value.bit_length() <= 1024:
            return value
        return self._miss()

    def _part(self, node) -> str:
        value = self.value(node)
        if isinstance(value, str):
            return value
        if value is not UNKNOWN:
            self.missed += 1
        return HOLE

    def _joined(self, parts: list[str], separator: str = "") -> str:
        self._spend(sum(map(len, parts)) + len(separator) * len(parts))
        return separator.join(parts)

    def _sum(self, node: ast.BinOp):
        # Unrolled: a long description is often dozens of pieces, nested one level per piece.
        pieces: list[ast.AST] = []
        left: ast.AST = node
        while isinstance(left, ast.BinOp) and isinstance(left.op, ast.Add):
            pieces.append(left.right)
            left = left.left
        pieces.append(left)
        before = self.missed
        values = [self.value(p) for p in reversed(pieces)]
        if any(isinstance(v, list) for v in values):
            return [x for v in values if isinstance(v, list) for x in v]
        if not any(isinstance(v, str) for v in values):
            return UNKNOWN if self.missed > before else self._miss()
        return self._joined([v if isinstance(v, str) else HOLE for v in values])

    def _dict(self, node: ast.Dict) -> dict:
        out: dict = {}
        for key_node, value_node in zip(node.keys, node.values, strict=True):
            if key_node is None:  # {**shared, ...}
                spread = self.value(value_node)
                if isinstance(spread, dict):
                    out |= spread
                continue
            key = self.value(key_node)
            before = self.missed
            value = self.value(value_node)
            if not isinstance(key, str | int | float):
                continue
            if key in NOT_TEXT:
                self.missed = before
            if value is not UNKNOWN:
                out[str(key)] = value
        return self._apply(node, out)

    def _list(self, nodes) -> list:
        out = []
        for node in nodes:
            value = self.value(node.value if isinstance(node, ast.Starred) else node)
            if isinstance(node, ast.Starred):
                out += value if isinstance(value, list) else []
            elif value is not UNKNOWN:
                out.append(value)
        return out

    def _call(self, node: ast.Call):
        name = called_name(node)
        method_of = node.func.value if isinstance(node.func, ast.Attribute) else None
        if name == "dict" and method_of is None and len(node.args) < 2:
            keys = [ast.Constant(k.arg) if k.arg else None for k in node.keywords]
            made = self._dict(ast.Dict(keys=keys, values=[k.value for k in node.keywords]))
            shared = self.value(node.args[0]) if node.args else None
            made = self._merged(shared, made) if isinstance(shared, dict) else made
            return self._apply(node, made)
        if name in {"model_json_schema", "schema"} and method_of is not None:
            cls = self.class_of(method_of)
            return self.model_schema(cls) if cls else self._miss()
        if name == "join" and method_of is not None and len(node.args) == 1:
            separator, parts = self.value(method_of), self.value(node.args[0])
            if isinstance(separator, str) and isinstance(parts, list):
                return self._joined([p for p in parts if isinstance(p, str)], separator)
            return self._miss()
        if name == "format" and method_of is not None:
            template = self.value(method_of)
            self.missed += 1
            return template if isinstance(template, str) else UNKNOWN
        source = method_of if name in STRIPS else node.args[0] if node.args else None
        if name in HELPERS and source is not None:
            text = self.value(source)
            return HELPERS[name](text) if isinstance(text, str) else UNKNOWN
        return self._miss()

    def model_schema(self, cls: ast.ClassDef) -> dict:
        """What a Pydantic model shows the model: its docstring, fields and their descriptions."""
        schema: dict = {"type": "object", "properties": {}}
        if id(cls) in self._following:  # a model that holds itself
            return schema
        self._following.add(id(cls))
        try:
            doc = ast.get_docstring(cls)
            if doc:
                self._spend(len(doc))
                schema["description"] = doc
            required = []
            for base in map(self.class_of, cls.bases):
                if base is not None:
                    inherited = self.model_schema(base)
                    schema["properties"] |= inherited["properties"]
                    required += inherited.get("required", [])
            for field in cls.body:
                if isinstance(field, ast.AnnAssign) and isinstance(field.target, ast.Name):
                    name = field.target.id
                    schema["properties"][name] = self.parameter(field.annotation, field.value)
                    if field.value is None:
                        required.append(name)
            if required:
                schema["required"] = required
        finally:
            self._following.discard(id(cls))
        return schema

    def parameter(self, annotation, default) -> dict:
        """The schema of one function parameter or model field."""
        self._spend(FIELD_COST)
        schema: dict = {}
        annotation = self.follow(annotation)
        if isinstance(annotation, ast.Subscript) and _named(annotation.value) == "Annotated":
            inside = annotation.slice
            parts = inside.elts if isinstance(inside, ast.Tuple) else []
            if parts:
                annotation = self.follow(parts[0])
                for extra in map(self.follow, parts[1:]):
                    is_field = isinstance(extra, ast.Call) and called_name(extra) == "Field"
                    description = self._field(extra) if is_field else self._plain_text(extra)
                    if description:
                        schema["description"] = description
        base = annotation.value if isinstance(annotation, ast.Subscript) else annotation
        type_name = getattr(base, "id", None)
        if type_name in JSON_TYPES:
            schema["type"] = JSON_TYPES[type_name]
        for name in _names_in(annotation):
            cls = self.class_of(name)
            if cls is not None and _is_model(cls):
                nested = self.model_schema(cls)
                if schema.get("type") == "array":
                    schema["items"] = nested
                else:
                    schema = nested | schema
        if default is not None:
            default = self.follow(default)
            if isinstance(default, ast.Call) and called_name(default) == "Field":
                description = self._field(default)
                if description:
                    schema["description"] = description
            elif isinstance(default, ast.Constant | ast.UnaryOp):
                value = self.value(default)
                if isinstance(value, str | int | float | bool):
                    schema["default"] = value
        return schema

    def _field(self, call: ast.Call) -> str | None:
        for keyword in call.keywords:
            if keyword.arg == "description":
                return self.text(keyword.value)
        return None

    def _plain_text(self, node) -> str | None:
        # Annotated can hold any marker object, and only text counts as a description.
        if isinstance(node, ast.Constant | ast.JoinedStr | ast.BinOp):
            return self.text(node)
        return None


JSON_TYPES = {
    "str": "string",
    "int": "integer",
    "float": "number",
    "bool": "boolean",
    "list": "array",
    "dict": "object",
}


def _is_name(node, name: str) -> bool:
    return isinstance(node, ast.Name) and node.id == name


def _named(node) -> str:
    return node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")


def _names_in(annotation) -> list[ast.Name]:
    if annotation is None:
        return []
    return [n for n in ast.walk(annotation) if isinstance(n, ast.Name)]


def _is_model(cls: ast.ClassDef) -> bool:
    return any(isinstance(s, ast.AnnAssign) for s in cls.body)

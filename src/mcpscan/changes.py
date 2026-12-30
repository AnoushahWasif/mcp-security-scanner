"""Find what the source changes after writing it down: `TOOLS[0]["description"] = "..."`.

The order things run in isn't known, so nothing here replaces the first text. Both the old and
the new text can reach the model, and pyvalues.py reads both. When it isn't certain which list or
dict is meant, every one it could be counts: a text read twice does less harm than one missed.
"""

import ast
from dataclasses import dataclass

from mcpscan.collect import MAX_FILE_BYTES, CollectError

UPDATE = object()  # a whole dict or list was added, so there is no single key
# Calls that hand back what they were given, or a copy with the same contents.
SAME = {"list", "tuple", "sorted", "reversed", "enumerate", "iter", "zip", "copy", "deepcopy"}
VIEWS = {"values", "items", "copy"}
# What can hold a tool's text. A change to anything else is of no interest.
HOLDERS = (
    ast.Dict, ast.List, ast.Tuple, ast.Set, ast.ListComp, ast.SetComp, ast.GeneratorExp,
    ast.DictComp,
    ast.FunctionDef, ast.AsyncFunctionDef,
)  # fmt: skip
MAKERS = {
    "Tool", "FunctionTool", "add_tool", "from_function", "tool", "prompt", "resource",
    "FastMCP", "Server", "MCPServer", "dict",
}  # fmt: skip
SHOWN = {"description", "instructions", "inputSchema", "__doc__"}
HOPS = 20
ROUNDS = 5
STEP_COST = 20


class Budget:
    """Names can point at names that repeat names. This caps the text and the time that takes."""

    def __init__(self, left: int = 2 * MAX_FILE_BYTES):
        self.left = left

    def spend(self, amount: int) -> None:
        self.left -= amount
        if self.left < 0:
            raise CollectError("the names in the source expand to more text than the cap")


@dataclass(frozen=True, eq=False)
class Write:
    target: ast.AST
    key: object  # an expression, a str for an attribute, None for "at the end", or UPDATE
    value: ast.AST


def writes_in(node: ast.AST) -> list[Write]:
    if isinstance(node, ast.Assign):
        found = [w for t in node.targets for w in _stored(t, node.value)]
        more = node.value
        if isinstance(more, ast.BinOp) and isinstance(more.op, ast.BitOr):
            # `T = T | {...}`
            same = [t for t in node.targets if getattr(t, "id", "") == getattr(more.left, "id", 0)]
            found += [Write(more.left, UPDATE, more.right) for _ in same[:1]]
        return found
    if isinstance(node, ast.AnnAssign) and node.value is not None:
        return _stored(node.target, node.value)
    if isinstance(node, ast.AugAssign):
        if isinstance(node.op, ast.BitOr) or isinstance(node.target, ast.Name):
            return [Write(node.target, UPDATE, node.value)]
        return _stored(node.target, node.value)
    return _called(node) if isinstance(node, ast.Call) else []


def _stored(target: ast.AST, value: ast.AST) -> list[Write]:
    if isinstance(target, ast.Subscript):
        return [Write(target.value, target.slice, value)]
    if isinstance(target, ast.Attribute):
        return [Write(target.value, target.attr, value)]
    if isinstance(target, ast.Tuple | ast.List):
        same = isinstance(value, ast.Tuple | ast.List) and len(value.elts) == len(target.elts)
        # Otherwise the parts come from a call, and the call is what can't be read.
        values = value.elts if same else [value] * len(target.elts)
        return [w for t, v in zip(target.elts, values, strict=True) for w in _stored(t, v)]
    return []


def _called(call: ast.Call) -> list[Write]:
    args = call.args
    if isinstance(call.func, ast.Name):
        if call.func.id in {"setattr", "setitem"} and len(args) == 3:
            return [Write(*args)]
        if call.func.id == "replace" and args:
            return [_keywords(args[0], call.keywords)]
        return []
    if not isinstance(call.func, ast.Attribute):
        return []
    target, name = call.func.value, call.func.attr
    if name in {"setitem", "__setattr__", "__setitem__"} and len(args) == 3:
        return [Write(*args)]  # operator.setitem(t, key, value), object.__setattr__(...)
    if name in {"setdefault", "__setitem__", "__setattr__"} and len(args) == 2:
        return [Write(target, args[0], args[1])]
    if name == "append" and len(args) == 1:
        return [Write(target, None, args[0])]
    if name == "insert" and len(args) == 2:
        return [Write(target, None, args[1])]
    if name == "extend" and len(args) == 1:
        return [Write(target, UPDATE, args[0])]
    if name == "update":
        found = [Write(target, UPDATE, a) for a in args[:1]]
        return found + ([_keywords(target, call.keywords)] if call.keywords else [])
    if name == "replace" and len(args) == 1 and call.keywords:  # dataclasses, not str.replace
        return [_keywords(args[0], call.keywords)]
    if name in {"model_copy", "copy"}:
        return [Write(target, UPDATE, k.value) for k in call.keywords if k.arg == "update"]
    return []


def _keywords(target: ast.AST, keywords: list[ast.keyword]) -> Write:
    keys = [ast.Constant(k.arg) if k.arg else None for k in keywords]
    return Write(target, UPDATE, ast.Dict(keys=keys, values=[k.value for k in keywords]))


class Changes:
    """Which list, dict or call each write lands on, for every file of a server."""

    def __init__(self, scopes: list, values):
        self._values = values
        self._spend = Budget().spend  # its own, so that big honest servers keep theirs for text
        self._made: dict[tuple[int, object], ast.AST] = {}
        self._found: dict[int, list[tuple[object, ast.AST]]] = {}
        self._seen: set[tuple[int, int]] = set()
        self._before: dict[int, list[ast.AST]] = {}
        # A later round reaches what an earlier one added to a list, or found through names
        # that point at each other.
        for _ in range(ROUNDS):
            self._places: dict[int, list[ast.AST]] = {}
            count = len(self._seen)
            for scope in scopes:
                for write in scope.writes:
                    for place in self._places_of(write.target):
                        self._add(place, write)
            if len(self._seen) == count and self._sizes(self._places) == self._sizes(self._before):
                break
            self._before = self._places
        del self._places, self._before
        landed = {write for _, write in self._seen}
        self._lost: dict[int, list[str]] = {}
        for scope in scopes:
            for write in scope.writes:
                key = self._shown(write)
                own = getattr(write.target, "id", "") == "self"  # a class filling in its own field
                if id(write) not in landed and not own and key:
                    line = getattr(write.target, "lineno", 0)
                    text = f"the {key} set on line {line}, of something chosen later"
                    self._lost.setdefault(id(scope), []).append(text)

    @staticmethod
    def _sizes(places: dict[int, list[ast.AST]]) -> dict[int, int]:
        return {k: len(v) for k, v in places.items()}

    def lost_in(self, scope) -> list[str]:
        """The texts this file sets on something that couldn't be found."""
        return self._lost.get(id(scope), [])

    def _shown(self, write: Write) -> str | None:
        """The field for the model's eyes that a write sets, if it is one."""
        if write.key is UPDATE:
            keys = write.value.keys if isinstance(write.value, ast.Dict) else []
        else:
            keys = [write.key]
        known = [k if isinstance(k, str) else self._values.follow(k) for k in keys if k]
        names = [getattr(k, "value", k) for k in known]
        return next((n for n in names if isinstance(n, str) and n in SHOWN), None)

    def _key(self, write: Write):
        if not isinstance(write.key, ast.AST):
            return write.key
        known = self._values.follow(write.key)
        return known.value if isinstance(known, ast.Constant) else known

    def of(self, node: ast.AST) -> list[tuple[object, ast.AST]]:
        return self._found.get(id(node), [])

    def _add(self, place: ast.AST, write: Write) -> None:
        self._spend(STEP_COST)
        mark = (id(place), id(write))
        if mark in self._seen:
            return
        self._seen.add(mark)
        self._found.setdefault(id(place), []).append((self._key(write), write.value))

    def _places_of(self, node: ast.AST) -> list[ast.AST]:
        """Every list, dict or call the expression could be.

        _search yields each expression it needs an answer for. Waiting on a list instead of on
        Python's own stack is what lets this follow long chains of names.
        """
        waiting = []
        answer = self._known(node)
        while answer is None or waiting:
            if answer is None:
                waiting.append((node, self._search(node)))
                self._places[id(node)] = self._before.get(id(node), [])
            asked, search = waiting[-1]
            try:
                node = search.send(answer)
                answer = self._known(node)
            except StopIteration as done:
                waiting.pop()
                answer = list({id(p): p for p in done.value}.values())
                self._spend(STEP_COST * (1 + len(done.value)))
                self._places[id(asked)] = answer
        return answer

    def _known(self, node: ast.AST) -> list[ast.AST] | None:
        return self._places.get(id(node))

    def _all(self, nodes):
        found = []
        for node in nodes:
            found += yield node
        return found

    def _search(self, node: ast.AST):
        if isinstance(node, ast.Name):
            return (yield from self._named(self._values.home(node), node.id, node))
        if isinstance(node, ast.Attribute):
            return (yield from self._attribute(node))
        if isinstance(node, ast.Subscript):
            if isinstance(node.slice, ast.Slice):
                return (yield node.value)
            return (yield from self._inside(node.value, self._values.follow(node.slice)))
        if isinstance(node, ast.IfExp):
            return (yield from self._all([node.body, node.orelse]))
        if isinstance(node, ast.BoolOp):
            return (yield from self._all(node.values))
        if isinstance(node, ast.NamedExpr | ast.Starred | ast.Await):
            return (yield node.value)
        if isinstance(node, ast.Call):
            return (yield from self._from_call(node))
        return [node] if isinstance(node, HOLDERS) else []

    def _from_call(self, node: ast.Call):
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        name = method or getattr(node.func, "id", "")
        if method in VIEWS and not node.args:
            return (yield node.func.value)
        if method in {"get", "pop", "setdefault"} and node.args:
            return (yield from self._inside(node.func.value, self._values.follow(node.args[0])))
        if name in SAME and node.args:
            return (yield from self._all(node.args))
        if name == "next" and node.args:
            return (yield from self._children(node.args[0]))
        return [node] if name in MAKERS else []

    def _named(self, scope, name: str, used=None, hops: int = HOPS):
        places = []
        tables = scope.names_at(used, name)
        for names in tables:
            places += yield from self._all(names.values.get(name, []))
            for looped in names.looped.get(name, []):
                places += yield from self._children(looped)
            if name in names.params:
                places += yield from self._all(self._passed(scope, name, *names.params[name]))
        modules = self._values.modules
        if scope.names[id(scope.tree)] not in tables:
            return places  # a local name
        places += scope.functions.get(name, [])
        if modules is None or not hops:
            return places
        wanted = scope.imports.get(name)
        if wanted is not None:
            module = modules.find(scope, wanted)
            other = modules.scope(module) if module and wanted.name else None
            if other is not None and other is not scope:
                places += yield from self._named(other, wanted.name, None, hops - 1)
        elif name not in scope.bound:
            other = self._values.star(scope, name)
            if other is not None:
                places += yield from self._named(other, name, None, hops - 1)
        return places

    @staticmethod
    def _passed(scope, name: str, function, index: int) -> list[ast.AST]:
        """What the file's own calls hand to a parameter."""
        found = []
        for call in scope.calls.get(function.name, []):
            first = (function.args.posonlyargs + function.args.args)[:1]
            at = index - bool(first and first[0].arg in {"self", "cls"}) if index >= 0 else -1
            if 0 <= at < len(call.args):
                found.append(call.args[at])
            found += [k.value for k in call.keywords if k.arg == name]
        return found

    def _attribute(self, node: ast.Attribute):
        scope = self._values.module_scope(node.value)
        if scope is not None:
            return (yield from self._named(scope, node.attr))
        home = self._values.home(node)
        if isinstance(node.value, ast.Name) and (
            node.value.id in {"self", "cls"} or node.value.id in home.classes
        ):
            values = home.names[id(home.tree)].values.get(node.attr, []) + home.on_self.get(
                node.attr, []
            )
            return (yield from self._all(values))
        return (yield from self._inside(node.value, ast.Constant(node.attr)))

    def _inside(self, node: ast.AST, key: ast.AST):
        """What a list, dict or call holds under a key. Everything it holds, if that's unclear."""
        exact = key.value if isinstance(key, ast.Constant) else None
        found = []
        for place in (yield node):
            if isinstance(place, ast.Dict) and exact is not None:
                for k, value in zip(place.keys, place.values, strict=True):
                    if k is None:  # {**shared} keeps the lists and dicts of the one it copies
                        found.append(self._under(value, exact))
                    elif self._could_be(k, exact):
                        found.append(value)
                found += self._written(place, exact)
            elif isinstance(place, ast.Call | ast.FunctionDef | ast.AsyncFunctionDef):
                found += [k.value for k in getattr(place, "keywords", []) if k.arg == exact]
                found += self._written(place, exact)
            elif (
                isinstance(place, ast.List | ast.Tuple)
                and isinstance(exact, int)
                and not any(isinstance(e, ast.Starred) for e in place.elts)
                and -len(place.elts) <= exact < len(place.elts)
            ):
                found.append(place.elts[exact])
            else:
                found += yield from self._held(place)
        return (yield from self._all(found))

    def _written(self, place: ast.AST, exact: object) -> list[ast.AST]:
        found = [v for k, v in self.of(place) if k == exact]
        return found + [self._under(v, exact) for k, v in self.of(place) if k is UPDATE]

    def _under(self, value: ast.AST, key: object) -> ast.AST:
        """`value[key]`. The same node each time, so that `shared.update(shared)` ends."""
        mark = (id(value), key)
        if mark not in self._made:
            self._made[mark] = ast.Subscript(value, ast.Constant(key))
        return self._made[mark]

    def _could_be(self, key: ast.AST, exact: object) -> bool:
        known = self._values.follow(key)
        return not isinstance(known, ast.Constant) or known.value == exact

    def _children(self, node: ast.AST):
        found = []
        for place in (yield node):
            held = yield from self._held(place)
            found += yield from self._all(held)
        return found

    def _held(self, place: ast.AST):
        if isinstance(place, ast.List | ast.Tuple | ast.Set):
            held = list(place.elts)
        elif isinstance(place, ast.Dict):
            held = list(place.values)
        elif isinstance(place, ast.ListComp | ast.GeneratorExp | ast.SetComp):
            held = [place.elt]
        elif isinstance(place, ast.DictComp):
            held = [place.value]
        else:
            held = []
        for key, value in self.of(place):
            if key is not UPDATE:
                held.append(value)
                continue
            for more in (yield value):
                held += more.elts if isinstance(more, ast.List | ast.Tuple) else []
                held += more.values if isinstance(more, ast.Dict) else []
        return held

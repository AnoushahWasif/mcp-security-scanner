"""Read a folder of server source as one server.

Servers often keep the tool functions in one file and register them in another. Here an import
is followed when it leads to exactly one file inside the folder. Installed packages are never
looked at, and nothing is imported or run.

Tests and examples are left out, because they're full of tools the server doesn't offer. If
the server imports one of them, it is read like any other file: otherwise that would be the place
to hide something.
"""

import ast
import os
from pathlib import Path

from mcpscan.changes import Budget, Changes
from mcpscan.collect import CollectError
from mcpscan.extract import parse, read, source_of
from mcpscan.pyvalues import Import, Module, Scope, Values

MAX_FILES = 5000
MAX_SOURCE_BYTES = 16 * 1024 * 1024
NOT_OURS = {".git", ".venv", "venv", "node_modules", "site-packages", "__pycache__", ".tox"}
NOT_THE_SERVER = {"test", "tests", "__tests__", "example", "examples"}


def walk(folder: Path) -> tuple[list[Path], int]:
    """Every file in the folder, and how many links there are. A link can lead anywhere on the
    computer, so none is followed."""
    found: list[Path] = []
    links = 0
    for here, folders, names in os.walk(folder):
        folders[:] = sorted(f for f in folders if f.lower() not in NOT_OURS)
        for name in [*folders, *sorted(names)]:
            path = Path(here, name)
            if path.is_symlink():
                links += 1
            elif name not in folders:
                found.append(path)
        if len(found) > 20 * MAX_FILES:
            raise CollectError(f"{folder.name} holds more than {20 * MAX_FILES:,} files")
    return found, links


def is_side_file(path: Path, folder: Path) -> bool:
    """A test or an example, going by where it is."""
    *folders, name = path.relative_to(folder).parts
    return bool(NOT_THE_SERVER & {f.lower() for f in folders}) or name.startswith("test_")


class Project:
    def __init__(self, folder: Path, files: list[Path]):
        """Parses the server's own files, and whatever else in the folder they import."""
        self.errors: dict[Path, str] = {}
        self.scopes: dict[Path, Scope] = {}
        self._files: dict[tuple[str, ...], Path] = {}
        self._folders: set[tuple[str, ...]] = {()}
        for path in files:
            parts = path.relative_to(folder).with_suffix("").parts
            if parts[-1] == "__init__":
                parts = parts[:-1]
            elif parts in self._files:
                continue  # Python picks the package pkg/ over a file pkg.py
            self._files[parts] = path
            self._folders |= {parts[:i] for i in range(len(parts))}
        self._folder = folder
        self._found: dict[tuple, Module | None] = {}
        self._size = 0
        self._budget = Budget()
        waiting = [p for p in files if not is_side_file(p, folder)]
        while waiting:
            path = waiting.pop()
            if path in self.scopes or path in self.errors:
                continue
            scope = self._parse(path)
            if scope is not None:
                waiting += self._imported_by(scope)
        self.set_later = {a for s in self.scopes.values() for a in s.set_from_outside}
        self._docs: dict[str, list[tuple[Scope, ast.AST, ast.AST]]] = {}
        for scope in self.scopes.values():
            for target, value in scope.docs:
                name = getattr(target, "attr", getattr(target, "id", ""))
                self._docs.setdefault(name, []).append((scope, target, value))

        self.changes: Changes | None = None
        if self.scopes:
            first = Values(next(iter(self.scopes.values())), self, self._budget)
            self.changes = Changes(list(self.scopes.values()), first)

    def _parse(self, path: Path) -> Scope | None:
        parts = path.relative_to(self._folder).with_suffix("").parts
        is_package = parts[-1] == "__init__"
        try:
            source = source_of(path)
            self._size += len(source)
            if len(self.scopes) == MAX_FILES or self._size > MAX_SOURCE_BYTES:
                raise TooLarge(f"{self._folder.name} is too large to read as one server")
            tree = parse(source, path.name)
        except TooLarge:
            raise
        except (CollectError, OSError) as exc:
            self.errors[path] = str(exc)
            return None
        scope = Scope(tree, parts[:-1] if is_package else parts, is_package)
        self.scopes[path] = scope
        return scope

    def _imported_by(self, scope: Scope) -> list[Path]:
        found = []
        for wanted in [*scope.imports.values(), *scope.stars, *scope.loads]:
            module = self.find(scope, wanted)
            if module is None:
                continue
            # `from pkg import name` can also mean the file pkg/name.py.
            names = [module.parts, (*module.parts, wanted.name or "")]
            found += [self._files[n] for n in names if n in self._files]
        return found

    def scope(self, module: Module) -> Scope | None:
        return self.scopes.get(self._files.get(module.parts))

    def find(self, scope: Scope, wanted: Import) -> Module | None:
        """The file or folder an import leads to, if there is exactly one it could be."""
        key = (scope.package, wanted)
        if key not in self._found:
            self._found[key] = self._search(scope, wanted)
        return self._found[key]

    def _search(self, scope: Scope, wanted: Import) -> Module | None:
        if wanted.level:
            up = len(scope.package) - (wanted.level - 1)
            starts = [scope.package[:up]] if up >= 0 else []
        else:
            # Where the server is started from decides this, so every parent folder is tried.
            starts = [scope.package[:i] for i in range(len(scope.package) + 1)]
            starts += [("src",)] if ("src",) not in starts else []
        found = [s + wanted.module for s in starts if self._exists(s + wanted.module)]
        return Module(found[0]) if len(found) == 1 else None

    def child(self, module: Module, name: str) -> Module | None:
        parts = (*module.parts, name)
        return Module(parts) if self._exists(parts) else None

    def _exists(self, parts: tuple[str, ...]) -> bool:
        return parts in self._files or parts in self._folders

    def docs_for(self, name: str) -> list[tuple[Scope, ast.AST, ast.AST]]:
        return self._docs.get(name, [])

    def listing(self, path: Path, server: str) -> dict:
        """The definitions one file registers, with its imports followed."""
        return read(Values(self.scopes[path], self, self._budget), server)


class TooLarge(CollectError):
    """The whole folder is refused, not just one file."""

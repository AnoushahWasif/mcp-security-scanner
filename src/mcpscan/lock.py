"""mcp.lock: pin every tool definition so a server that changes its tools later fails CI.

A rug pull is a server that looked fine when it was installed and changes its tool descriptions
afterwards. Reading the new text again would only catch it if the rules happen to spot it; a
hash catches any change, including ones written to slip past the rules.

The lock keeps a hash of the whole definition and one per top-level field, so a report can say
"description changed" instead of only "something changed". It never stores the text itself:
the lock is committed, and a definition can be long or contain things nobody wants in a repo.
"""

import json
import re
from pathlib import Path

from mcpscan.collect import CollectError, Item, definition_hash, read_json
from mcpscan.rules import Finding

VERSION = 1
MAX_LOCK_BYTES = 2 * 1024 * 1024
SHA256 = re.compile(r"^[0-9a-f]{64}$")
LOCK = "lock"


def _key(item: Item) -> str:
    return f"{item.kind}/{item.name}"


def _fields(definition: dict) -> dict[str, str]:
    return {k: definition_hash({"v": v}) for k, v in sorted(definition.items())}


def build(items: list[Item]) -> dict:
    servers: dict[str, dict] = {}
    for item in items:
        entries = servers.setdefault(item.server, {})
        key = _key(item)
        if key in entries:
            # Two files claiming the same server: one would silently replace the other.
            raise CollectError(f"{item.ref} appears twice; give each listing its own server name")
        entries[key] = {"sha256": item.sha256, "fields": _fields(item.definition)}
    return {"version": VERSION, "servers": {s: servers[s] for s in sorted(servers)}}


def dumps(lock: dict) -> str:
    return json.dumps(lock, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _check_hash(value, where: str) -> str:
    if not isinstance(value, str) or not SHA256.match(value):
        raise CollectError(f"mcp.lock: {where} is not a sha256")
    return value


def parse(data) -> dict:
    """Check a lock read from disk. It's committed to a repo anyone can send a PR to."""
    if not isinstance(data, dict) or data.get("version") != VERSION:
        raise CollectError(f"mcp.lock: not a version {VERSION} lock file")
    servers = data.get("servers")
    if not isinstance(servers, dict):
        raise CollectError("mcp.lock: 'servers' must be an object")
    for server, entries in servers.items():
        if not isinstance(entries, dict):
            raise CollectError(f"mcp.lock: server '{server}' must be an object")
        for key, entry in entries.items():
            where = f"{server}/{key}"
            if not isinstance(entry, dict):
                raise CollectError(f"mcp.lock: {where} must be an object")
            _check_hash(entry.get("sha256"), where)
            fields = entry.get("fields", {})
            if not isinstance(fields, dict):
                raise CollectError(f"mcp.lock: {where} fields must be an object")
            for name, value in fields.items():
                _check_hash(value, f"{where}.{name}")
    return data


def load(path: Path) -> dict:
    return parse(read_json(path, max_bytes=MAX_LOCK_BYTES))


def _changed_fields(pinned: dict, item: Item) -> list[str]:
    now = _fields(item.definition)
    before = pinned.get("fields", {})
    return sorted(k for k in set(now) | set(before) if now.get(k) != before.get(k))


def check(lock: dict, items: list[Item]) -> list[Finding]:
    """Changed, new and removed items, for the servers in this scan only.

    A server that isn't in this scan is left alone: CI may scan one server at a time, and
    calling all the others removed would bury the real finding.
    """
    findings: list[Finding] = []
    pinned_servers = lock["servers"]
    seen: dict[str, set[str]] = {}
    for item in items:
        key = _key(item)
        seen.setdefault(item.server, set()).add(key)
        pinned = pinned_servers.get(item.server, {}).get(key)
        if pinned is None:
            message = (
                "server is not in mcp.lock"
                if item.server not in pinned_servers
                else f"new {item.kind} since mcp.lock was written"
            )
            findings.append(Finding("MCP-LCK-002", LOCK, "medium", item.ref, "definition",
                                    message, item.sha256[:12]))  # fmt: skip
        elif pinned["sha256"] != item.sha256:
            changed = _changed_fields(pinned, item) or ["definition"]
            findings.append(Finding("MCP-LCK-001", LOCK, "high", item.ref, ", ".join(changed),
                                    "definition changed since mcp.lock was written",
                                    f"{pinned['sha256'][:12]} -> {item.sha256[:12]}"))  # fmt: skip
    for server in sorted(seen):
        for key in sorted(set(pinned_servers.get(server, {})) - seen[server]):
            findings.append(Finding("MCP-LCK-003", LOCK, "low", f"{server}/{key}", "definition",
                                    "in mcp.lock but no longer listed", ""))  # fmt: skip
    return findings

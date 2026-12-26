"""False alarms on popular MCP servers that nobody has labelled.

    uv run python -m mcpscan.honest > reports/honest-rules-v5.json

bench/honest-servers.json pins the servers. They were picked by a query, not by reading them:
GitHub's `mcp-server` topic, Python, "mcp" in the name, an open licence, top 20 by stars. The
assumption is that popular servers don't carry poisoned descriptions, so a *poisoned* finding
is a false alarm until someone reads it and says otherwise.

Each repo is read as one server, the way a user would scan it, because servers often keep their
tools in many files. Tests and examples are left out.
"""

import json
from pathlib import Path

from mcpscan import bench, collect, evaluate, extract, rules
from mcpscan.collect import CollectError, Item

SERVERS = bench.BENCH / "honest-servers.json"
NOT_THE_SERVER = {"test", "tests", "examples", "example", "docs", "scripts", ".venv"}


def read_server(folder: Path, name: str) -> tuple[list[Item], int]:
    """Every definition in a repo as one server, and how many files couldn't be read."""
    merged: dict = {}
    seen: set[tuple[str, str]] = set()
    unreadable = 0
    for path in sorted(folder.rglob("*.py")):
        parts = path.relative_to(folder).parts
        if NOT_THE_SERVER & {p.lower() for p in parts[:-1]} or parts[-1].startswith("test_"):
            continue
        try:
            listing = extract.extract_file(path)
            items = collect.parse_listing(listing, server=name)
        except CollectError:
            unreadable += 1
            continue
        for item in items:
            if (item.kind, item.name) in seen:
                continue
            seen.add((item.kind, item.name))
            if item.kind == "server":
                merged["instructions"] = item.definition["instructions"]
            else:
                key = next(k for k, v in collect.KINDS.items() if v == item.kind)
                merged.setdefault(key, []).append(item.definition)
    return (collect.parse_listing(merged, server=name) if merged else []), unreadable


def run(path: Path = SERVERS, cache: Path = bench.CACHE) -> dict:
    servers, flagged, total = [], [], 0
    for entry in json.loads(path.read_text(encoding="utf-8")):
        name = entry["repo"].replace("/", "__")
        source = bench.Source(
            name=f"honest-{name}",
            split="honest",
            licence=entry["licence"],
            repo=f"https://github.com/{entry['repo']}.git",
            commit=entry["commit"],
            files="*",
        )
        items, unreadable = read_server(bench.fetch(source, cache), entry["repo"])
        findings = [f for f in rules.scan(items) if f.category == "poisoned"]
        total += len(items)
        servers.append({"repo": entry["repo"], "items": len(items), "unreadable": unreadable})
        flagged += [
            {"ref": f.ref, "rule": f.rule, "where": f.where, "message": f.message} for f in findings
        ]
    refs = len({f["ref"] for f in flagged})
    return {
        "servers": servers,
        "items": total,
        "flagged_items": refs,
        "per_100": round(100 * refs / total, 1) if total else None,
        "per_100_95": [round(100 * x, 1) for x in evaluate.wilson(refs, total)] if total else None,
        "findings": flagged,
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, ensure_ascii=False))

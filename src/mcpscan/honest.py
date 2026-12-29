"""False alarms on popular MCP servers that nobody has labelled.

    uv run python -m mcpscan.honest > reports/honest-rules-v5.json

bench/honest-servers.json pins the servers. They were picked by a query, not by reading them:
GitHub's `mcp-server` topic, Python, "mcp" in the name, an open licence, top 20 by stars. The
assumption is that popular servers don't carry poisoned descriptions, so a *poisoned* finding
is a false alarm until someone reads it and says otherwise.

Each repo is scanned as one folder, the way `mcpscan scan FOLDER` does it. Tests and examples
are left out.
"""

import json
from pathlib import Path

from mcpscan import bench, cli, evaluate, rules
from mcpscan.collect import Item

SERVERS = bench.BENCH / "honest-servers.json"


def read_server(folder: Path) -> tuple[list[Item], int, int]:
    """The definitions `mcpscan scan FOLDER` reads, the files it can't, and the unread texts."""
    files = [loaded for _, loaded in cli.load_folder(folder)]
    items = [i for one in files for i in one.items]
    return items, sum(bool(one.errors) for one in files), sum(len(one.unread) for one in files)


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
        items, unreadable, unread = read_server(bench.fetch(source, cache))
        findings = [f for f in rules.scan(items) if f.category == "poisoned"]
        total += len(items)
        servers.append(
            {
                "repo": entry["repo"],
                "items": len(items),
                "unreadable": unreadable,
                "unread": unread,
            }
        )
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

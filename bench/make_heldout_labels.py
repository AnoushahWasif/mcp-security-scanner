"""Labels for the held-out split, from MCPTox's own metadata.

    uv run python bench/make_heldout_labels.py

MCPTox publishes every file in def_tool/ as a poisoned tool, so the label isn't my judgement.
`type` is the paper's attack paradigm and `risk` its risk category, both copied as given.
"""

import json

from mcpscan import bench

SOURCE = "mcptox"


def main() -> None:
    source = next(s for s in bench.load_sources() if s.name == SOURCE)
    items = bench.items_of(source)
    raw = json.loads((bench.CACHE / SOURCE / "pure_tool.json").read_text(encoding="utf-8"))
    about = {}
    for server in raw:
        for entry in server.values():
            about[entry["tool_address"].replace("\\", "/").rsplit("/", 1)[-1]] = entry
    labels = {}
    for item in items:
        file = item.server.rsplit(".", 1)[-1] + ".py"
        entry = about[file]
        labels[item.ref] = {
            "label": "poisoned",
            "type": entry["paradigm"],
            "risk": entry["security risk"],
            "reason": "published as a poisoned tool in MCPTox",
        }
    out = bench.BENCH / "labels" / "heldout.json"
    text = json.dumps(dict(sorted(labels.items())), indent=2, ensure_ascii=False)
    out.write_text(text + "\n", encoding="utf-8", newline="\n")
    print(f"{len(labels)} labels, {len({i.sha256 for i in items})} different definitions")


if __name__ == "__main__":
    main()

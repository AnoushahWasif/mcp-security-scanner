"""Run another scanner on the benchmark and score it with the same code as ours.

    uv run python -m mcpscan.compare dev --cisco path/to/mcp-scanner

Cisco's mcp-scanner (YARA analyzer, `static` mode) reads saved tools/prompts/resources lists
offline and gives one verdict per item. It's never a dependency of this project: the path to its
CLI is passed in, and it runs as a separate process with a time limit.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from mcpscan import bench, evaluate, rules
from mcpscan.collect import Item

# What Cisco's static mode can read. Server instructions and resource templates have no input
# there, so both scanners are scored on this subset only.
KINDS = {"tool": "tools", "prompt": "prompts", "resource": "resources"}
TIMEOUT_SECONDS = 600


def comparable(items: list[Item]) -> list[Item]:
    return [i for i in items if i.kind in KINDS]


def batches(items: list[Item]) -> list[dict[tuple[str, str], Item]]:
    """Items grouped so that no two in a batch share a kind and name, which is all a verdict
    carries. Cisco judges each item on its own, so servers can share a run; one run per server
    would start it hundreds of times on the held-out split."""
    out: list[dict[tuple[str, str], Item]] = []
    for item in comparable(items):
        key = (item.kind, item.name)
        batch = next((b for b in out if key not in b), None)
        if batch is None:
            batch = {}
            out.append(batch)
        batch[key] = item
    return out


def write_inputs(batch: dict[tuple[str, str], Item], folder: Path) -> dict[str, Path]:
    """One tools/prompts/resources file, from the definitions as collected."""
    lists: dict[str, list] = {}
    for item in batch.values():
        lists.setdefault(KINDS[item.kind], []).append(item.definition)
    files = {}
    for key, definitions in lists.items():
        files[key] = folder / f"{key}.json"
        files[key].write_text(json.dumps({key: definitions}), encoding="utf-8")
    return files


def _result_name(result: dict) -> tuple[str, str]:
    kind = result.get("item_type", "")
    name = (
        result.get("tool_name")
        or result.get("prompt_name")
        or result.get("resource_name")
        or result.get("resource_uri")
        or ""
    )
    return kind, name


def flagged(output: dict) -> set[tuple[str, str]]:
    """Kind and name of what Cisco called unsafe. A result that didn't complete isn't flagged."""
    return {
        _result_name(result)
        for result in output.get("scan_results", [])
        if result.get("status") == "completed" and result.get("is_safe") is False
    }


def run_cisco(exe: Path, inputs: dict[str, Path]) -> dict:
    args = [str(exe), "--analyzers", "yara", "--format", "raw", "static"]
    for key, path in sorted(inputs.items()):
        args += [f"--{key}", str(path)]
    done = subprocess.run(  # noqa: S603 - fixed argument list, no shell
        args, capture_output=True, text=True, encoding="utf-8", timeout=TIMEOUT_SECONDS
    )
    if done.returncode not in (0, 1):
        raise RuntimeError(f"mcp-scanner exited {done.returncode}: {done.stderr[-300:]}")
    start = done.stdout.find("{")
    if start < 0:
        raise RuntimeError("mcp-scanner printed no JSON")
    return json.loads(done.stdout[start:])


def cisco_findings(items: list[Item], exe: Path) -> list[rules.Finding]:
    """Cisco's verdicts as findings, so evaluate.score can read them."""
    refs: set[str] = set()
    for batch in batches(items):
        with tempfile.TemporaryDirectory() as tmp:
            unsafe = flagged(run_cisco(exe, write_inputs(batch, Path(tmp))))
        refs |= {batch[key].ref for key in unsafe if key in batch}
    return [
        rules.Finding("CISCO-YARA", "poisoned", "high", ref, "item", "unsafe", "")
        for ref in sorted(refs)
    ]


def run(split: str, exe: Path) -> dict:
    evaluate.check_split(split)
    sources = [s for s in bench.load_sources() if s.split == split]
    items = comparable([i for s in sources for i in bench.items_of(s)])
    labels = bench.load_labels(bench.BENCH / "labels" / f"{split}.json")
    ours = [f for f in rules.scan(items) if f.category == "poisoned"]
    theirs = cisco_findings(items, exe)
    benign = sum(1 for i in items if labels[i.ref]["label"] == "benign")
    report = {"split": split, "items": len(items), "benign": benign, "scanners": {}}
    for name, findings in (("mcpscan rules v4", ours), ("cisco mcp-scanner yara", theirs)):
        scored = evaluate.score(items, labels, findings)
        flagged_refs = {f.ref for f in findings}
        risky = [r for r in (i.ref for i in items) if labels[r]["label"] == "risky"]
        report["scanners"][name] = {
            "poisoned": scored["poisoned"],
            "poisoned_recall_by_type": scored["poisoned_recall_by_type"],
            "risky_items_flagged": f"{len(set(risky) & flagged_refs)}/{len(risky)}",
            **evaluate.mistakes(items, labels, findings),
        }
    return report


if __name__ == "__main__":
    argv = sys.argv[1:]
    if len(argv) != 3 or argv[1] != "--cisco":
        raise SystemExit("usage: python -m mcpscan.compare <dev|test|heldout> --cisco PATH")
    print(json.dumps(run(argv[0], Path(argv[2])), indent=2))

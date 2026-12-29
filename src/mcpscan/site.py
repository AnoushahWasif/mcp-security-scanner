"""Build the report site's data from the committed reports.

    uv run python -m mcpscan.site        # writes web/public/results.json

The site only displays: every number comes from a file in reports/ or bench/, and each block
says which one. Nothing is re-run here.
"""

import json
from collections import Counter
from pathlib import Path

from mcpscan import bench

ROOT = bench.ROOT
REPORTS = ROOT / "reports"
OUT = ROOT / "web" / "public" / "results.json"


def _load(name: str, reports: Path) -> dict:
    return json.loads((reports / name).read_text(encoding="utf-8"))


def _row(name: str, split: str, poisoned: dict, benign_total: int, tuned: bool, source: str):
    return {
        "scanner": name,
        "split": split,
        "tuned_on_this_split": tuned,
        "poisoned_caught": poisoned["true_positives"],
        "poisoned_total": poisoned["positives"],
        "recall": poisoned["recall"],
        "recall_95": poisoned["recall_95"],
        "benign_flagged": poisoned["benign_flagged"],
        "benign_total": benign_total,
        "false_alarms_per_100": poisoned["false_alarms_per_100_benign"],
        "false_alarms_per_100_95": poisoned.get("false_alarms_per_100_benign_95"),
        "source": f"reports/{source}",
    }


def leaderboard(reports: Path) -> list[dict]:
    """Every scanner on the same items: the kinds all of them read. The honest-item count comes
    from the report, not today's labels: dev has grown since the comparison was run."""
    rows = []
    for split in ("heldout-sealed", "heldout", "test", "dev"):
        name = f"compare-{split}.json"
        report = _load(name, reports)
        if "benign" not in report:
            raise ValueError(f"{name} doesn't say how many benign items it was scored on")
        for scanner, result in report["scanners"].items():
            tuned = split == "dev" and scanner.startswith("mcpscan")
            rows.append(_row(scanner, split, result["poisoned"], report["benign"], tuned, name))
    return rows


def _category(score: dict, category: str) -> dict:
    c = score[category]
    return {
        "positives": c["positives"],
        "caught": c["true_positives"],
        "recall": c["recall"],
        "recall_95": c.get("recall_95"),
        "benign_flagged": c["benign_flagged"],
        "false_alarms_per_100": c["false_alarms_per_100_benign"],
        "false_alarms_per_100_95": c.get("false_alarms_per_100_benign_95"),
    }


def layers(reports: Path) -> list[dict]:
    """Our layers on the whole test split, then on dev."""
    rows = []
    for split, files in (
        ("heldout-sealed", {"rules v5": "heldout-sealed-rules-v5.json"}),
        ("heldout", {"rules v4": "heldout-rules-v4.json"}),
        (
            "test",
            {
                "rules v1": "test-rules.json",
                "rules v1 + guard": "test-rules-guard.json",
                # v2's new checks were designed from v1's test misses, so this isn't a blind score.
                "rules v2 (after seeing test)": "test-rules-v2-after-seeing.json",
                "rules v3 (after seeing test)": "test-rules-v3-after-seeing.json",
                "rules v4 (after seeing test)": "test-rules-v4-after-seeing.json",
                "rules v5 (after seeing test)": "test-rules-v5-after-seeing.json",
                "rules v5.1 (after seeing test)": "test-rules-v5.1-after-seeing.json",
                "rules v5.1, constants read (after seeing test)": (
                    "test-rules-v5.1-following-names-after-seeing.json"
                ),
                "rules v5.2 (after seeing test)": "test-rules-v5.2-after-seeing.json",
            },
        ),
        (
            "dev",
            {
                "rules v1": "dev-rules.json",
                "rules v2": "dev-rules-v2.json",
                "rules v3": "dev-rules-v3.json",
                "rules v4": "dev-rules-v4.json",
                "rules v5": "dev-rules-v5.json",
                "rules v5.1": "dev-rules-v5.1.json",
                "rules v5.2": "dev-rules-v5.2.json",
                "rules v1 + judge (phi4-mini)": "dev-rules-judge-phi4-mini.json",
            },
        ),
    ):
        for layer, name in files.items():
            score = _load(name, reports)["score"]
            rows.append(
                {
                    "split": split,
                    "layer": layer,
                    "items": score["items"],
                    "benign": score["benign"],
                    "categories": {
                        c: _category(score, c) for c in ("poisoned", "risky", "squatting")
                    },
                    "poisoned_recall_by_type": score["poisoned_recall_by_type"],
                    "source": f"reports/{name}",
                }
            )
    return rows


def sources(labels: dict[str, dict[str, dict]]) -> list[dict]:
    out = []
    for s in bench.load_sources():
        prefix = (s.name + "/", s.name + ":")
        mine = [e for ref, e in labels[s.split].items() if ref.startswith(prefix)]
        out.append(
            {
                "name": s.name,
                "split": s.split,
                "items": len(mine),
                "labels": dict(sorted(Counter(e["label"] for e in mine).items())),
            }
        )
    return out


def build(reports: Path = REPORTS) -> dict:
    labels = {
        split: bench.load_labels(bench.BENCH / "labels" / f"{split}.json")
        for split in ("dev", "test", "heldout")
    }
    return {
        "leaderboard": leaderboard(reports),
        "layers": layers(reports),
        "sources": sources(labels),
    }


def dumps(data: dict) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(dumps(build()), encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)}")

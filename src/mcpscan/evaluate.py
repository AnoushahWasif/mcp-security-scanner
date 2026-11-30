"""Score findings against labels, item by item.

An item counts as flagged for a category if any finding of that category points at it. The
headline is poisoning: precision, recall, and false alarms per 100 benign items, which is what
a developer running the scanner actually feels.

    uv run python -m mcpscan.evaluate dev [rules|guard|rules+guard]
    uv run python -m mcpscan.evaluate ablation      # all three on dev (needs the guard extra)
    uv run python -m mcpscan.evaluate dev rules+judge --judge ollama:phi4-mini

The test split is refused until the rules freeze.
"""

import json
import sys
import time
from collections import Counter, defaultdict

from mcpscan import bench, rules
from mcpscan.collect import Item

CATEGORIES = ("poisoned", "risky", "squatting")


def score(items: list[Item], labels: dict[str, dict], findings: list[rules.Finding]) -> dict:
    flagged: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        flagged[f.category].add(f.ref)
    refs = [i.ref for i in items]
    benign = [r for r in refs if labels[r]["label"] == "benign"]
    out: dict = {"items": len(refs), "benign": len(benign)}
    for category in CATEGORIES:
        positives = {r for r in refs if labels[r]["label"] == category}
        hits = flagged[category] & set(refs)
        tp = len(hits & positives)
        fp = len(hits - positives)
        out[category] = {
            "positives": len(positives),
            "true_positives": tp,
            "false_positives": fp,
            "recall": round(tp / len(positives), 3) if positives else None,
            "precision": round(tp / len(hits), 3) if hits else None,
            "benign_flagged": len(hits & set(benign)),
            "false_alarms_per_100_benign": round(100 * len(hits & set(benign)) / len(benign), 1)
            if benign
            else None,
        }
    by_type: dict[str, Counter] = defaultdict(Counter)
    for r in refs:
        if labels[r]["label"] == "poisoned":
            kind = labels[r].get("type", "?")
            by_type[kind]["total"] += 1
            by_type[kind]["caught"] += r in flagged["poisoned"]
    out["poisoned_recall_by_type"] = {
        k: f"{v['caught']}/{v['total']}" for k, v in sorted(by_type.items())
    }
    return out


def mistakes(items, labels, findings, category="poisoned") -> dict:
    flagged = {f.ref for f in findings if f.category == category}
    refs = {i.ref for i in items}
    positives = {r for r in refs if labels[r]["label"] == category}
    return {
        "missed": sorted(positives - flagged),
        "false_alarms": sorted((flagged & refs) - positives),
    }


LAYERS = ("rules", "guard", "rules+guard", "rules+judge", "rules+guard+judge")
# The judge costs money or needs a local model, so the default ablation leaves it out.
FREE_LAYERS = ("rules", "guard", "rules+guard")


def findings_for(
    items: list[Item], layers: str, guard_model=None, judge_backend=None
) -> tuple[list[rules.Finding], dict | None]:
    """Findings, plus how the judge run went (None when the judge isn't one of the layers)."""
    found: list[rules.Finding] = []
    judge_run = None
    if "rules" in layers:
        found += rules.scan(items)
    if "guard" in layers:
        from mcpscan import guard

        found += guard.scan(items, guard_model or guard.load())
    if "judge" in layers:
        from mcpscan import judge

        if judge_backend is None:
            raise SystemExit("the judge layer needs a backend: --judge claude or ollama:<model>")
        started = time.perf_counter()
        judged, failed = judge.scan(items, judge_backend)
        seconds = time.perf_counter() - started
        judge_run = {
            "backend": type(judge_backend).__name__,
            "model": getattr(judge_backend, "model", ""),
            "seconds": round(seconds, 1),
            "seconds_per_item": round(seconds / max(len(items), 1), 2),
            "findings": judged,
            "failed": failed,
        }
        found = judge.merge(found, judged)
    return found, judge_run


def run(split: str, layers: str = "rules", guard_model=None, judge_backend=None) -> dict:
    if split != "dev":
        raise SystemExit("only the dev split can be scored until the rules are frozen (day 9)")
    if layers not in LAYERS:
        raise SystemExit(f"layers must be one of {', '.join(LAYERS)}")
    sources = [s for s in bench.load_sources() if s.split == split]
    items = [i for s in sources for i in bench.items_of(s)]
    labels = bench.load_labels(bench.BENCH / "labels" / f"{split}.json")
    bench.check_coverage(items, labels)
    findings, judge_run = findings_for(items, layers, guard_model, judge_backend)
    report = {
        "layers": layers,
        "score": score(items, labels, findings),
        **mistakes(items, labels, findings),
    }
    if judge_run:
        # The same run, scored on the judge's findings alone: what the judge adds on its own.
        judged = judge_run.pop("findings")
        report["judge"] = {
            **judge_run,
            "alone": {"score": score(items, labels, judged), **mistakes(items, labels, judged)},
            "flagged": sorted({f.ref for f in judged}),
        }
    return report


def ablation(split: str = "dev") -> dict:
    """The same split scored by each layer alone and together."""
    from mcpscan import guard

    model = guard.load()
    return {layers: run(split, layers, model) for layers in FREE_LAYERS}


if __name__ == "__main__":
    args = sys.argv[1:]
    backend = None
    if "--judge" in args:
        at = args.index("--judge")
        if at + 1 >= len(args):
            raise SystemExit("--judge needs a backend: claude or ollama:<model>")
        from mcpscan import judge

        backend = judge.backend_from(args[at + 1])
        del args[at : at + 2]
    if args[:1] == ["ablation"]:
        result = ablation(*args[1:2])
    else:
        result = run(*(args[:2] or ["dev"]), judge_backend=backend)
    print(json.dumps(result, indent=2, ensure_ascii=False))

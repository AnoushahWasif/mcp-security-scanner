"""Scan report to SARIF 2.1.0, the format GitHub code scanning reads.

Messages carry text an attacker wrote (tool descriptions, config values), so only
`message.text` is used: GitHub renders `message.markdown`, and a description could put links
or images into the alert page.
"""

import contextlib
from pathlib import Path

from mcpscan import __version__

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/AnoushahWasif/mcp-security-scanner"
LEVELS = {"high": "error", "medium": "warning", "low": "note"}


def _uri(file: str, root: Path) -> str:
    """Repo-relative with forward slashes, which is what code scanning matches on."""
    path = Path(file)
    with contextlib.suppress(ValueError):  # outside the root: keep it as given
        path = path.resolve().relative_to(root.resolve())
    return path.as_posix()


def _rules(findings: list[dict]) -> list[dict]:
    seen: dict[str, dict] = {}
    for f in findings:
        seen.setdefault(
            f["rule"],
            {
                "id": f["rule"],
                "shortDescription": {"text": f"{f['category']}: {f['rule']}"},
                "defaultConfiguration": {"level": LEVELS[f["severity"]]},
                "helpUri": f"{INFO_URI}#readme",
                "properties": {"tags": ["security", f["category"]]},
            },
        )
    return [seen[r] for r in sorted(seen)]


def _result(f: dict, root: Path) -> dict:
    text = f"{f['message']} ({f['ref']}, {f['where']})"
    if f["evidence"]:
        text += f": {f['evidence']}"
    return {
        "ruleId": f["rule"],
        "level": LEVELS[f["severity"]],
        "message": {"text": text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(f["file"], root)},
                    "region": {"startLine": 1},
                }
            }
        ],
    }


def build(report: dict, root: Path | None = None) -> dict:
    root = root or Path.cwd()
    findings = report["findings"]
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcpscan",
                        "version": __version__,
                        "informationUri": INFO_URI,
                        "rules": _rules(findings),
                    }
                },
                "results": [_result(f, root) for f in findings],
            }
        ],
    }

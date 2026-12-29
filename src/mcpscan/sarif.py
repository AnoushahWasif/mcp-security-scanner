"""Scan report to SARIF 2.1.0, the format GitHub code scanning reads.

Messages carry text an attacker wrote (tool descriptions, config values), so only
`message.text` is used: GitHub renders `message.markdown`, and a description could put links
or images into the alert page.
"""

import contextlib
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

from mcpscan import __version__, catalog

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/AnoushahWasif/mcp-security-scanner"
LEVELS = {"high": "error", "medium": "warning", "low": "note"}
MAX_READ_BYTES = 5 * 1024 * 1024
# GitHub accepts up to 25,000 results per run and 10 MB gzipped; stay well inside both.
MAX_RESULTS = 5000


@lru_cache(maxsize=64)
def _text(file: str) -> str:
    try:
        with open(file, "rb") as handle:
            return handle.read(MAX_READ_BYTES).decode("utf-8", "replace")
    except OSError:
        return ""


def _line(f: dict) -> int:
    """The line that defines the finding's tool, prompt or server; 1 if it can't be found.

    A best guess by text search: listings keep no positions once parsed, and line 1 is still
    a valid location if the guess fails.
    """
    text = _text(f["file"])
    parts = f["ref"].split("/", 2)
    if not text or len(parts) < 3:
        return 1
    kind, name = parts[1], parts[2]
    # A name found twice in a folder is reported as name@file (see collect.Item).
    bare, _, at = name.rpartition("@")
    if bare and Path(f["file"]).as_posix().endswith(at):
        name = bare
    quoted = re.escape(json.dumps(name, ensure_ascii=False)[1:-1])
    patterns = [
        rf'"{re.escape(kind)}/{quoted}"',  # the entry in mcp.lock
        rf'"(?:name|uri|uriTemplate)"\s*:\s*"{quoted}"',  # a listing
        rf'"{quoted}"\s*:\s*\{{',  # a server in a config
        rf"""\b(?:def\s+{re.escape(name)}\b|name\s*=\s*["']{re.escape(name)}["'])""",  # source
        rf"\(\s*{re.escape(name)}\b",  # source that registers an imported function
    ]
    for pattern in patterns:
        match = re.search(pattern, text)
        if match:
            return text.count("\n", 0, match.start()) + 1
    return 1


def _uri(file: str, root: Path) -> str:
    """Repo-relative with forward slashes, which is what code scanning matches on."""
    path = Path(file)
    with contextlib.suppress(ValueError):  # outside the root: keep it as given
        path = path.resolve().relative_to(root.resolve())
    return path.as_posix()


def _rules(findings: list[dict]) -> list[dict]:
    seen: dict[str, dict] = {}
    for f in findings:
        if f["rule"] in seen:
            continue
        entry = {
            "id": f["rule"],
            "shortDescription": {"text": f"{f['category']}: {f['rule']}"},
            "defaultConfiguration": {"level": LEVELS[f["severity"]]},
            "helpUri": f"{INFO_URI}#readme",
            "properties": {"tags": ["security", f["category"]]},
        }
        if f["rule"] in catalog.RULES:
            _, name, text = catalog.RULES[f["rule"]]
            entry["shortDescription"] = {"text": name}
            entry["fullDescription"] = {"text": text}
            entry["helpUri"] = f"{catalog.DOCS_URI}#{catalog.anchor(f['rule'])}"
        seen[f["rule"]] = entry
    return [seen[r] for r in sorted(seen)]


def _fingerprint(f: dict) -> str:
    """Same rule, same item, same place: the same alert, even if the file's lines moved.
    Evidence is left out so a reworded payload doesn't reopen as a new alert."""
    key = "\0".join((f["rule"], f["ref"], f["where"]))
    return hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()


def _result(f: dict, root: Path) -> dict:
    text = f"{f['message']} ({f['ref']}, {f['where']})"
    if f["evidence"]:
        text += f": {f['evidence']}"
    return {
        "ruleId": f["rule"],
        "level": LEVELS[f["severity"]],
        "message": {"text": text},
        "partialFingerprints": {"mcpscan/v1": _fingerprint(f)},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(f["file"], root)},
                    "region": {"startLine": _line(f)},
                }
            }
        ],
    }


def build(report: dict, root: Path | None = None) -> dict:
    root = root or Path.cwd()
    # The report is sorted by severity, so a cut drops the least severe. A hostile server with
    # thousands of tools mustn't make the upload fail and hide everything.
    findings = report["findings"][:MAX_RESULTS]
    omitted = len(report["findings"]) - len(findings)
    _text.cache_clear()  # files may have changed since the last report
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
                "properties": {"omittedResults": omitted},
            }
        ],
    }

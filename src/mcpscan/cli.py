"""mcpscan command line.

mcpscan scan FILE... [--guard] [--judge B]     findings in listings, server source or configs
mcpscan scan FILE... --lock mcp.lock            also fail on definitions changed since locked
mcpscan scan FILE... --sarif out.sarif          also write SARIF for GitHub code scanning
mcpscan lock FILE... [-o mcp.lock]              pin every definition's hash
mcpscan judge-cost FILE...                      what the Claude judge would cost
mcpscan inventory FILE...                       what the listings and configs contain
mcpscan capture --image IMG --name N -- CMD...  list a server's tools inside Docker
"""

import argparse
import json
import sys
from pathlib import Path

from mcpscan import (
    __version__,
    collect,
    configs,
    extract,
    extract_ts,
    hygiene,
    judge,
    live,
    lock,
    rules,
    sarif,
)
from mcpscan.collect import CollectError
from mcpscan.guard import GuardError
from mcpscan.judge import JudgeError


def _is_config(data) -> bool:
    return isinstance(data, dict) and ("mcpServers" in data or "servers" in data)


SOURCE = {".py": extract.extract_file} | dict.fromkeys(extract_ts.SUFFIXES, extract_ts.extract_file)


def is_config_file(path: Path) -> bool:
    if path.suffix in SOURCE:
        return False
    text = path.read_bytes()[: collect.MAX_FILE_BYTES + 1].decode("utf-8-sig", "replace")
    try:
        return _is_config(json.loads(configs.strip_jsonc(text)))
    except (json.JSONDecodeError, CollectError, RecursionError):
        return path.name.endswith("mcp.json")  # let the config parser explain the error


def inventory(paths: list[Path]) -> dict:
    report: dict = {"listings": [], "configs": [], "errors": []}
    for path in paths:
        try:
            if is_config_file(path):
                for server in configs.load_config(path):
                    report["configs"].append(
                        {
                            "file": str(path),
                            "server": server.name,
                            "transport": server.transport,
                            "command": " ".join([server.command, *server.args]).strip(),
                            "url": server.url,
                            "plainTextSecrets": list(server.secrets),
                        }
                    )
            else:
                items = collect.load_listing(path)
                counts: dict[str, int] = {}
                for item in items:
                    counts[item.kind] = counts.get(item.kind, 0) + 1
                report["listings"].append(
                    {
                        "file": str(path),
                        "server": items[0].server if items else path.stem,
                        "counts": counts,
                        "texts": sum(len(i.texts) for i in items),
                    }
                )
        except (CollectError, OSError) as exc:
            report["errors"].append({"file": str(path), "error": str(exc)})
    return report


def load_items(path: Path) -> list:
    """A listing (JSON), or Python, TypeScript or JavaScript server source."""
    if path.suffix in SOURCE:
        return collect.parse_listing(SOURCE[path.suffix](path), server=path.parent.name)
    return collect.load_listing(path)


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def _fails(finding: dict) -> bool:
    """Poisoning fails a run, and so does a changed or new definition. A removed one doesn't:
    it can't put new text in front of the model. In configs, only high findings fail: an
    unpinned package is worth a warning, a token in a committed file is worth a red build."""
    if finding["category"] == "config":
        return finding["severity"] == "high"
    return finding["category"] == "poisoned" or finding["rule"] in {"MCP-LCK-001", "MCP-LCK-002"}


def scan(
    paths: list[Path],
    use_guard: bool = False,
    judge_spec: str | None = None,
    lock_path: Path | None = None,
) -> dict:
    items, servers, errors = [], [], []
    origin: dict[str, str] = {}  # finding ref -> the file it came from, for SARIF locations
    for path in paths:
        try:
            if is_config_file(path):
                loaded = configs.load_config(path)
                servers.extend(loaded)
                origin.update({f"{s.source}/config/{s.name}": str(path) for s in loaded})
            else:
                loaded = load_items(path)
                items.extend(loaded)
                origin.update({i.ref: str(path) for i in loaded})
        except (CollectError, OSError) as exc:
            errors.append({"file": str(path), "error": str(exc)})
    findings = rules.scan(items) + hygiene.check(servers)
    if lock_path is not None:
        try:
            findings += lock.check(lock.load(lock_path), items)
        except (CollectError, OSError) as exc:
            errors.append({"file": str(lock_path), "error": str(exc)})
    if use_guard:
        from mcpscan import guard

        findings += guard.scan(items, guard.load())
    judge_failed: list[str] = []
    if judge_spec:
        judged, judge_failed = judge.scan(items, judge.backend_from(judge_spec))
        findings = judge.merge(findings, judged)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.ref, f.rule))
    return {
        "items": len(items),
        "configured_servers": len(servers),
        # A removed item has no file left to point at, so it points at the lock.
        "findings": [{**f.__dict__, "file": origin.get(f.ref, str(lock_path))} for f in findings],
        "errors": errors,
        "judge_failed": judge_failed,
    }


def print_text(report: dict) -> None:
    for f in report["findings"]:
        print(f"{f['severity'].upper():6} {f['rule']}  {f['ref']}  [{f['where']}]")
        print(f"       {f['message']}" + (f": {f['evidence']}" if f["evidence"] else ""))
    for e in report["errors"]:
        print(f"ERROR  {e['file']}: {e['error']}")
    counts = {}
    for f in report["findings"]:
        counts[f["category"]] = counts.get(f["category"], 0) + 1
    print(
        f"{report['items']} items and {report['configured_servers']} configured servers scanned; "
        + (", ".join(f"{n} {c}" for c, n in counts.items()) or "no findings")
    )


def main(argv: list[str] | None = None) -> int:
    # Tool text can be in any script. A console that can't show a character (cp1252 on
    # Windows) gets an escape code instead of a crash halfway through the report.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(
        prog="mcpscan", description="Scan MCP servers and client configs for security problems."
    )
    parser.add_argument("--version", action="version", version=f"mcpscan {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    inv = sub.add_parser("inventory", help="list what saved listings and client configs contain")
    inv.add_argument("files", nargs="+", type=Path)

    scn = sub.add_parser(
        "scan", help="scan listings, server source (Python, TS, JS) or client configs"
    )
    scn.add_argument("files", nargs="+", type=Path)
    scn.add_argument(
        "--guard", action="store_true", help="also run the prompt-injection model (off by default)"
    )
    scn.add_argument(
        "--judge",
        metavar="BACKEND",
        help="also ask an LLM judge: claude (costs money) or ollama:<model> (local)",
    )
    scn.add_argument("--json", action="store_true", help="print the report as JSON")
    scn.add_argument(
        "--lock", type=Path, metavar="MCP_LOCK", help="compare against a lock from `mcpscan lock`"
    )
    scn.add_argument("--sarif", type=Path, metavar="FILE", help="also write SARIF 2.1.0 here")

    lck = sub.add_parser("lock", help="pin the hash of every tool, prompt and resource")
    lck.add_argument("files", nargs="+", type=Path)
    lck.add_argument("-o", "--output", type=Path, default=Path("mcp.lock"))

    cost = sub.add_parser("judge-cost", help="estimate what the Claude judge would cost")
    cost.add_argument("files", nargs="+", type=Path)

    cap = sub.add_parser("capture", help="list a server's tools, prompts and resources")
    cap.add_argument("--name", required=True, help="server name used in reports")
    cap.add_argument("--image", help="Docker image that already contains the server")
    cap.add_argument(
        "--no-sandbox",
        action="store_true",
        help="run the command directly on this machine (only for servers you trust)",
    )
    cap.add_argument("--timeout", type=float, default=live.TIMEOUT_SECONDS)
    cap.add_argument("-o", "--output", type=Path, help="write the capture here (default: stdout)")
    cap.add_argument("server_command", nargs=argparse.REMAINDER, help="-- then the command")

    args = parser.parse_args(argv)

    if args.command == "inventory":
        report = inventory(args.files)
        print(json.dumps(report, indent=2))
        return 1 if report["errors"] else 0

    if args.command == "judge-cost":
        items = [i for path in args.files for i in load_items(path)]
        print(json.dumps({"normal": judge.estimate(items), "batch": judge.estimate(items, True)}))
        return 0

    if args.command == "scan":
        try:
            report = scan(args.files, args.guard, args.judge, args.lock)
        except (GuardError, JudgeError) as exc:
            print(f"mcpscan: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=True))
        else:
            print_text(report)
        if args.sarif:
            # Written even when the run fails: the alerts are what explain a red build.
            document = sarif.build(report)
            args.sarif.write_text(json.dumps(document, indent=2), encoding="utf-8", newline="\n")
        if report["errors"]:
            return 2
        return 1 if any(_fails(f) for f in report["findings"]) else 0

    if args.command == "lock":
        try:
            items = [i for path in args.files for i in load_items(path)]
            text = lock.dumps(lock.build(items))
        except (CollectError, OSError) as exc:
            # Never write a partial lock: it would pin whatever happened to parse.
            print(f"mcpscan: {exc}", file=sys.stderr)
            return 2
        args.output.write_text(text, encoding="utf-8", newline="\n")
        print(f"pinned {len(items)} items to {args.output}")
        return 0

    command = [c for c in args.server_command if c != "--"] if args.server_command else []
    if args.no_sandbox == bool(args.image):
        parser.error("give exactly one of --image or --no-sandbox")
    if args.image:
        argv_ = live.sandbox_argv(args.image, command)
    elif command:
        argv_ = command
    else:
        parser.error("--no-sandbox needs a command after --")
    try:
        result = live.capture(argv_, server=args.name, timeout=args.timeout)
    except CollectError as exc:
        print(f"mcpscan: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

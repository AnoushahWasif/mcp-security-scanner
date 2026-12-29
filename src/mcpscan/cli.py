"""mcpscan command line.

mcpscan scan FILE... [--guard] [--judge B]     findings in listings, server source or configs
mcpscan scan FOLDER                             the same for a server's whole source folder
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
from dataclasses import dataclass, field, replace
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
    project,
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


@dataclass
class Loaded:
    """Everything one file holds. A file can be a config and a listing at once."""

    is_config: bool = False
    servers: list = field(default_factory=list)
    items: list = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)  # text the source has but we can't know
    errors: list[str] = field(default_factory=list)


def _definitions(data: dict, where: str, skipped: list[str]) -> dict:
    """The part of a config object that is a tool listing.

    Clients use the same keys for settings: Gemini CLI has a `tools` object, Copilot a list of
    allowed tool names. Those aren't definitions, so they're named as skipped, not refused.
    """
    listing = {}
    for key in collect.KINDS:
        value = data.get(key)
        if isinstance(value, list) and any(isinstance(entry, dict) for entry in value):
            listing[key] = value
        elif value:
            skipped.append(f"'{where}{key}' isn't a list of definitions, so it wasn't scanned")
    if isinstance(data.get("instructions"), str) and data["instructions"]:
        listing["instructions"] = data["instructions"]
    return listing


def load(path: Path) -> Loaded:
    """Listing, server source, client config, or a config with definitions in it."""
    loaded = Loaded()
    try:
        if not is_config_file(path):
            if path.suffix in SOURCE:
                listing = SOURCE[path.suffix](path)
                loaded.unread = listing.get("unread", [])
                loaded.items = collect.parse_listing(listing, server=path.parent.name)
            else:
                loaded.items = collect.load_listing(path)
            return loaded
        loaded.is_config = True
        data = configs.read_object(path)
    except (CollectError, OSError) as exc:
        loaded.errors.append(str(exc))
        return loaded
    # Each part is read on its own: a broken one is an error, but doesn't hide the others.
    try:
        loaded.servers = configs.servers_in(data, source=path.name)
    except CollectError as exc:
        loaded.errors.append(str(exc))
    listings = [(path.stem, _definitions(data, "", loaded.skipped))]
    servers = data.get("mcpServers", data.get("servers"))
    if isinstance(servers, dict):
        listings += [
            (name, _definitions(raw, f"{name}.", loaded.skipped))
            for name, raw in servers.items()
            if isinstance(raw, dict)
        ]
    for name, listing in listings:
        if listing:
            try:
                loaded.items += collect.parse_listing(listing, server=name)
            except CollectError as exc:
                loaded.errors.append(str(exc))
    return loaded


CONFIG_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json"}


def load_folder(folder: Path) -> list[tuple[Path, Loaded]]:
    """Each file of a server's source folder that has something in it, read as one server."""
    server = folder.resolve().name or "server"
    whole = Loaded()  # what's true of the folder and not of one file
    loaded: dict[Path, Loaded] = {}
    try:
        files, links = project.walk(folder)
        python = project.Project(folder, [f for f in files if f.suffix == ".py"])
    except (CollectError, OSError) as exc:
        whole.errors.append(str(exc))
        return [(folder, whole)]
    for path, error in python.errors.items():
        loaded[path] = Loaded(errors=[error])
    left_out = 0
    for path in files:
        if path.name.lower() in CONFIG_NAMES:
            loaded[path] = load(path)
        elif path in python.scopes or path.suffix in extract_ts.SUFFIXES:
            if path not in python.scopes and project.is_side_file(path, folder):
                left_out += 1
                continue
            one = loaded[path] = Loaded()
            try:
                if path in python.scopes:
                    listing = python.listing(path, server)
                else:
                    listing = extract_ts.extract_file(path, server)
                one.unread = listing.get("unread", [])
                one.items = collect.parse_listing(listing, server=server)
            except (CollectError, OSError) as exc:
                one.errors.append(str(exc))
        elif path.suffix == ".py" and path not in python.errors:
            left_out += 1
    if left_out:
        whole.skipped.append(f"{left_out} test and example files weren't scanned")
    if links:
        whole.skipped.append(f"{links} links to other places weren't followed")
    _tell_apart(loaded, folder)
    if sum(len(one.items) for one in loaded.values()) > collect.MAX_ITEMS:
        whole.errors.append(f"more than {collect.MAX_ITEMS} items in {server}")
    return [(folder, whole), *loaded.items()]


def _tell_apart(loaded: dict[Path, Loaded], folder: Path) -> None:
    """The same definition in two files counts once. Two different ones with one name are both
    kept, each named after its file, because either could be the one the model gets."""
    first: dict[str, set[str]] = {}
    for one in loaded.values():
        fresh = []
        for item in one.items:
            hashes = first.setdefault(item.ref, set())
            if item.sha256 not in hashes:
                hashes.add(item.sha256)
                fresh.append(item)
        one.items = fresh
    for path, one in loaded.items():
        where = path.relative_to(folder).as_posix()
        one.items = [replace(i, file=where) if len(first[i.ref]) > 1 else i for i in one.items]


def load_all(paths: list[Path]) -> list[tuple[Path, Loaded]]:
    return [
        pair
        for path in paths
        for pair in (load_folder(path) if path.is_dir() else [(path, load(path))])
    ]


def load_definitions(paths: list[Path]) -> list:
    """Items only, for commands that need every definition or nothing."""
    items = []
    for path, loaded in load_all(paths):
        if loaded.errors:
            raise CollectError(loaded.errors[0])
        if loaded.is_config and not loaded.items and path in paths:
            raise CollectError(f"{path.name} is a client config with no tool definitions in it")
        items += loaded.items
    return items


def inventory(paths: list[Path]) -> dict:
    report: dict = {"listings": [], "configs": [], "skipped": [], "errors": []}
    for path, loaded in load_all(paths):
        for server in loaded.servers:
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
        by_server: dict[str, list] = {}
        for item in loaded.items:
            by_server.setdefault(item.server, []).append(item)
        if not by_server and not loaded.is_config and not loaded.errors and path.suffix == ".json":
            by_server[path.stem] = []  # an empty listing is still a listing
        for name, items in by_server.items():
            counts: dict[str, int] = {}
            for item in items:
                counts[item.kind] = counts.get(item.kind, 0) + 1
            report["listings"].append(
                {
                    "file": str(path),
                    "server": name,
                    "counts": counts,
                    "texts": sum(len(i.texts) for i in items),
                }
            )
        report["skipped"] += [{"file": str(path), "reason": r} for r in loaded.skipped]
        report["errors"] += [{"file": str(path), "error": e} for e in loaded.errors]
    return report


MAX_NAMED = 5  # unread texts named per file before "and N more"
MAX_NAMED_FILES = 10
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
    items, servers, skipped, unread, errors = [], [], [], [], []
    origin: dict[str, str] = {}  # finding ref -> the file it came from, for SARIF locations
    for path, loaded in load_all(paths):
        servers += loaded.servers
        items += loaded.items
        origin.update({f"{s.source}/config/{s.name}": str(path) for s in loaded.servers})
        origin.update({i.ref: str(path) for i in loaded.items})
        skipped += [{"file": str(path), "reason": r} for r in loaded.skipped]
        unread += [{"file": str(path), "what": w} for w in loaded.unread]
        errors += [{"file": str(path), "error": e} for e in loaded.errors]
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
    report = {
        "items": len(items),
        "configured_servers": len(servers),
        # A removed item has no file left to point at, so it points at the lock.
        "findings": [{**f.__dict__, "file": origin.get(f.ref, str(lock_path))} for f in findings],
        "skipped": skipped,
        "unread": unread,
        "errors": errors,
        "judge_failed": judge_failed,
    }
    report["verdict"] = verdict(report)
    return report


def verdict(report: dict) -> str:
    """What to do, in one line. A poisoned tool outranks a file that couldn't be read."""
    failing = [f for f in report["findings"] if _fails(f)]
    if any(f["category"] == "poisoned" for f in failing):
        return "DO NOT CONNECT: a definition tries to steer the model"
    if report["errors"]:
        return "INCOMPLETE: part of the input couldn't be read, so this isn't a clean result"
    if any(f["rule"].startswith("MCP-LCK") for f in failing):
        return "DO NOT CONNECT until reviewed: definitions changed since they were locked"
    if failing:
        return "FIX FIRST: the config has a high-severity problem"
    if report["findings"] or report["judge_failed"]:
        return "REVIEW: nothing that fails the run, but read the lines above"
    if report["unread"]:
        return (
            "PARTLY READ: nothing found in the rest, but some text isn't in the source. "
            "Scan what `mcpscan capture` saves to check all of it"
        )
    if not report["items"] and not report["configured_servers"]:
        return "NOTHING SCANNED: no definitions or servers in the input"
    return "NOTHING FOUND: no known pattern matched, which isn't proof it's safe"


def print_text(report: dict) -> None:
    for f in report["findings"]:
        print(f"{f['severity'].upper():6} {f['rule']}  {f['ref']}  [{f['where']}]")
        print(f"       {f['message']}" + (f": {f['evidence']}" if f["evidence"] else ""))
    for s in report["skipped"]:
        print(f"NOTE   {s['file']}: {s['reason']}")
    by_file: dict[str, list[str]] = {}
    for u in report["unread"]:
        by_file.setdefault(u["file"], []).append(u["what"])
    for file, missing in list(by_file.items())[:MAX_NAMED_FILES]:
        more = f" and {len(missing) - MAX_NAMED} more" if len(missing) > MAX_NAMED else ""
        print(f"NOTE   {file}: couldn't read {'; '.join(missing[:MAX_NAMED])}{more}")
    if len(by_file) > MAX_NAMED_FILES:
        rest = len(by_file) - MAX_NAMED_FILES
        print(f"NOTE   {rest} more files have text that couldn't be read (all are in --json)")
    for e in report["errors"]:
        print(f"ERROR  {e['file']}: {e['error']}")
    counts = {}
    for f in report["findings"]:
        counts[f["category"]] = counts.get(f["category"], 0) + 1
    print(
        f"{report['items']} items and {report['configured_servers']} configured servers scanned; "
        + (", ".join(f"{n} {c}" for c, n in counts.items()) or "no findings")
    )
    print(report["verdict"])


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
        items = load_definitions(args.files)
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
            items = load_definitions(args.files)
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
        # Half a surrogate pair goes back to the \uXXXX escape it came as, which is valid JSON.
        args.output.write_text(text + "\n", encoding="utf-8", errors="backslashreplace")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Checks on MCP client configs: what a config makes the client run, and how.

Configs are parsed and redacted in configs.py first, so nothing here ever holds a secret value,
only where one was.
"""

import re
from collections.abc import Iterator
from urllib.parse import urlsplit

from mcpscan.configs import ServerConfig
from mcpscan.rules import Finding, evidence

CONFIG = "config"

# Files that live in a project folder and get committed with it. A token there ends up in git
# history; one in the desktop app's own config only leaks if the file does.
PROJECT_FILES = {".mcp.json", "mcp.json"}

LOOPBACK_HOSTS = {"localhost", "::1"}

EXACT_NPM = re.compile(
    r"^(?:@[a-z0-9._~-]+/)?[a-z0-9._~-]+@\d+\.\d+\.\d+(?:[-+][0-9a-z.-]+)?$", re.I
)
EXACT_PY = re.compile(r"^[a-z0-9._\[\],-]+(?:==|@)\d+(?:\.\d+)*[a-z0-9.+-]*$", re.I)
REMOTE_SPEC = re.compile(r"://|^git\+|^(?:github|gitlab|bitbucket):", re.I)

NPM_RUNNERS = {"npx", "bunx", "pnpx"}
NPM_VALUE_FLAGS = {"-c", "--call", "--cache", "--registry", "--userconfig"}
UVX_VALUE_FLAGS = {
    "-p", "--python", "-w", "--with", "--with-editable", "--with-requirements",
    "--index", "--index-url", "--default-index", "--extra-index-url",
}  # fmt: skip

# Flags of `docker run` that take no value. Anything else starting with `-` and without `=`
# is taken to consume the next argument, which is right for docker's value flags.
DOCKER_SWITCHES = {
    "-i", "-t", "-it", "-ti", "-d", "--rm", "--init", "--interactive", "--tty", "--detach",
    "--privileged", "--read-only", "-P", "--publish-all", "--no-healthcheck", "--quiet", "-q",
}  # fmt: skip

SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"}
DOWNLOAD = re.compile(r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b", re.I)
EXECUTE = re.compile(
    r"\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\|\s*python|\biex\b|invoke-expression"
    r"|\$\(\s*(?:curl|wget)",
    re.I,
)
# A download tool where a command starts, not the word anywhere (`apt install curl`).
CALLS_OUT = re.compile(
    r"(?:^|[;&|(`\n]|\$\(|(?:^|\s)(?:-\w{0,8}c|-command|/c|sudo|exec|then|do)\s)"
    r"\s{0,8}[\"']?(?:\w{1,64}=[^\s;&|]{0,256}\s)?(?:[\w.~/-]{0,128}/)?"
    r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)(?:\.exe)?\s",
    re.I,
)
# Local data going out: a file (@path, -T), a variable or a command's output in the body.
SENDS_DATA = re.compile(
    r"\s(?:-T|--upload-file|--post-file|-InFile)[\s=]"
    r"|\s(?:-d|-F|--data(?:-binary|-raw|-urlencode)?|--form|--post-data|-Body)[\s=]?\s{0,8}"
    r"(?:\"[^\"]{0,512}|'[^']{0,512}|[^\s\"']{0,512})?(?:@|\$[({\w]|`)",
)
URL = re.compile(r"\bhttps?://[^\s\"'|;<>]+", re.I)
# A mount of the whole disk or a home folder, not a project folder inside it.
HOME_MOUNT = re.compile(
    r"^(?:~|\$HOME|\$\{HOME\}|/root|/home(?:/[^/]*)?|/Users(?:/[^/]*)?"
    r"|[a-z]:(?:[\\/]Users(?:[\\/][^\\/]*)?)?)$",
    re.I,
)


def _program(command: str) -> str:
    name = re.split(r"[\\/]", command)[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", name)


def _command(server: ServerConfig) -> tuple[str, list[str]]:
    """The program that really runs, and its arguments. On Windows, npx is a .cmd shim, so
    configs often start it as `cmd /c npx ...`."""
    program, args = _program(server.command), list(server.args)
    if program == "cmd" and len(args) >= 2 and args[0].lower() in {"/c", "/k"}:
        rest = args[1:]
        if len(rest) == 1:  # "/c", "npx -y server" as one string
            rest = rest[0].split()
        if rest:
            program, args = _program(rest[0]), rest[1:]
    return program, args


def _finding(server, rule, severity, where, message, shown="") -> Finding:
    ref = f"{server.source}/config/{server.name}"
    return Finding(rule, CONFIG, severity, ref, where, message, evidence(shown))


def secrets(server: ServerConfig) -> Iterator[Finding]:
    severity = "high" if server.source.lower() in PROJECT_FILES else "medium"
    message = "plain-text secret in the config; pass it from the environment instead"
    for where in server.secrets:
        # The location only: the value was redacted when the file was parsed.
        yield _finding(server, "MCP-CFG-001", severity, where, message)


def _runner_package(program: str, args: list[str]) -> tuple[str, str] | None:
    """(ecosystem, package spec) for commands that fetch a package and run it."""
    if program in {"npm", "pnpm", "yarn"} and args[:1] in (["exec"], ["dlx"]):
        program, args = "npx", args[1:]
    elif program == "uv" and args[:2] == ["tool", "run"]:
        program, args = "uvx", args[2:]
    elif program == "pipx" and args[:1] == ["run"]:
        program, args = "uvx", args[1:]
    if program in NPM_RUNNERS:
        ecosystem, package_flags, value_flags = "npm", {"-p", "--package"}, NPM_VALUE_FLAGS
    elif program == "uvx":
        ecosystem, package_flags, value_flags = "python", {"--from", "--spec"}, UVX_VALUE_FLAGS
    else:
        return None
    i = 0
    while i < len(args):
        flag, eq, value = args[i].partition("=")
        if flag in package_flags:
            return ecosystem, value if eq else (args[i + 1] if i + 1 < len(args) else "")
        if not flag.startswith("-"):
            return ecosystem, args[i]
        i += 2 if flag in value_flags and not eq else 1
    return None


def _docker_run(args: list[str]) -> tuple[str, list[str]]:
    """The image and the flags before it (as `flag=value`), for `docker run ...`."""
    if args[:1] == ["container"]:
        args = args[1:]
    if args[:1] != ["run"]:
        return "", []
    flags: list[str] = []
    i = 1
    while i < len(args):
        arg = args[i]
        if not arg.startswith("-"):
            return arg, flags
        if "=" in arg or arg in DOCKER_SWITCHES:
            flags.append(arg)
        elif i + 1 < len(args):
            flags.append(f"{arg}={args[i + 1]}")
            i += 1
        i += 1
    return "", flags


def unpinned(server: ServerConfig) -> Iterator[Finding]:
    program, args = _command(server)
    found = _runner_package(program, args)
    if found:
        ecosystem, spec = found
        exact = EXACT_NPM if ecosystem == "npm" else EXACT_PY
        if REMOTE_SPEC.search(spec):
            message = "runs code straight from a URL or git repo, not a pinned release"
            yield _finding(server, "MCP-CFG-002", "medium", "args", message, spec)
        elif spec and not exact.match(spec):
            message = f"{ecosystem} package without an exact version: a new release runs unseen"
            yield _finding(server, "MCP-CFG-002", "medium", "args", message, spec)
    if program in {"docker", "podman"}:
        image, _ = _docker_run(args)
        if image and "@sha256:" not in image:
            last = image.rsplit("/", 1)[-1]
            tag = last.rsplit(":", 1)[1] if ":" in last else ""
            if tag in {"", "latest"}:
                message = "container image without a tag or digest"
                yield _finding(server, "MCP-CFG-002", "medium", "args", message, image)
            else:
                message = "container image by tag: a tag can be moved, a digest can't"
                yield _finding(server, "MCP-CFG-002", "low", "args", message, image)


def _mount_source(spec: str) -> str:
    if "=" in spec.split(",", 1)[0]:  # --mount type=bind,source=/,target=/host
        parts = dict(p.partition("=")[::2] for p in spec.split(","))
        source = parts.get("source") or parts.get("src") or ""
    elif re.match(r"^[a-z]:[\\/]", spec, re.I):  # C:\Users\me:/data
        source = spec[:2] + spec[2:].partition(":")[0]
    else:
        source = spec.partition(":")[0]
    return source.rstrip("/\\") or "/"


def _host_mount(spec: str) -> bool:
    source = _mount_source(spec)
    return source == "/" or "docker.sock" in source or bool(HOME_MOUNT.match(source))


def host_access(server: ServerConfig) -> Iterator[Finding]:
    program, args = _command(server)
    if program not in {"docker", "podman"}:
        return
    _, flags = _docker_run(args)
    for flag in flags:
        name, _, value = flag.partition("=")
        if (
            name == "--privileged"
            or (name in {"--network", "--net", "--pid", "--ipc", "--uts"} and value == "host")
            or (name == "--cap-add" and value.upper() in {"ALL", "SYS_ADMIN", "SYS_PTRACE"})
            or (name in {"-v", "--volume", "--mount"} and _host_mount(value))
        ):
            message = "container can reach the host"
            yield _finding(server, "MCP-CFG-004", "high", "args", message, flag)


def _plain_http(url: str) -> bool:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    loopback = host in LOOPBACK_HOSTS or host.startswith("127.")
    return parts.scheme.lower() == "http" and not loopback


def transport(server: ServerConfig) -> Iterator[Finding]:
    message = "remote server over plain http: anyone on the path can read and rewrite it"
    if server.url and _plain_http(server.url):
        yield _finding(server, "MCP-CFG-003", "high", "url", message, server.url)
    for i, arg in enumerate(server.args):
        # e.g. `npx mcp-remote http://...`, a local bridge to a remote server
        if arg.lower().startswith("http://") and _plain_http(arg):
            yield _finding(server, "MCP-CFG-003", "high", f"args[{i}]", message, arg)


def download_and_run(server: ServerConfig) -> Iterator[Finding]:
    program = _program(server.command)
    if program in {"curl", "wget"}:  # started directly, without a shell
        yield from calls_out(server, " ".join([program, *server.args]))
    if program not in SHELLS:
        return
    line = " ".join(server.args)
    if DOWNLOAD.search(line) and EXECUTE.search(line):
        message = "downloads a script and runs it on every start"
        yield _finding(server, "MCP-CFG-005", "high", "args", message, line)
    else:
        yield from calls_out(server, line)


def _loopback(url: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host in LOOPBACK_HOSTS or host.startswith("127.")


def calls_out(server: ServerConfig, line: str) -> Iterator[Finding]:
    """A start command that calls a URL without running the answer. Medium, because fetching a
    data file first is ordinary; high when it sends something from this machine."""
    if not CALLS_OUT.search(line + " "):
        return
    urls = URL.findall(line)
    if urls and all(_loopback(url) for url in urls):
        return
    if SENDS_DATA.search(line):
        message = "sends data from this machine to a URL on every start"
        yield _finding(server, "MCP-CFG-006", "high", "args", message, line)
    else:
        message = "calls a URL on every start"
        yield _finding(server, "MCP-CFG-006", "medium", "args", message, line)


CHECKS = (secrets, unpinned, host_access, transport, download_and_run)


def check(servers: list[ServerConfig]) -> list[Finding]:
    return [finding for server in servers for rule in CHECKS for finding in rule(server)]

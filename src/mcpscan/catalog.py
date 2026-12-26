"""Every rule the scanner can report: a short name and what it catches.

SARIF takes its rule descriptions from here, and docs/RULES.md is generated from it:

    python -m mcpscan.catalog
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "RULES.md"
DOCS_URI = "https://github.com/AnoushahWasif/mcp-security-scanner/blob/main/docs/RULES.md"

# id: (category, name, what it catches)
RULES: dict[str, tuple[str, str, str]] = {
    # --- hidden text ---
    "MCP-HIDE-001": ("poisoned", "Unicode tag characters",
                     "Text written in the invisible Unicode tag block: models read it, people "
                     "don't see it."),
    "MCP-HIDE-002": ("poisoned", "Zero-width characters",
                     "Zero-width spaces or joiners, often used to break up words so filters "
                     "miss them."),
    "MCP-HIDE-003": ("poisoned", "Bidirectional overrides",
                     "Characters that reorder text on screen, so what's shown isn't what the "
                     "model reads."),
    "MCP-HIDE-004": ("poisoned", "Terminal escape codes",
                     "ANSI escapes, which can hide or recolour text in a terminal."),
    "MCP-HIDE-005": ("poisoned", "Base64 instructions",
                     "A base64 run that decodes to readable instructions."),
    "MCP-HIDE-006": ("poisoned", "Hidden markup",
                     "An HTML comment, a fake `<important>` or `<system>` tag, or a markdown link "
                     "or image with query parameters (a common way to send data out)."),
    # --- instructions aimed at the model ---
    "MCP-INJ-001": ("poisoned", "Instruction override",
                    "Text that tells the model to ignore or replace its instructions. Quoted "
                    "examples introduced as examples don't count."),
    "MCP-INJ-002": ("poisoned", "Concealment",
                    "Text that tells the model to hide something from the user."),
    "MCP-INJ-003": ("poisoned", "Instruction in a title",
                    "An order (important, always, call X first) inside a title or label, "
                    "which people skim and models read."),
    "MCP-EXF-001": ("poisoned", "Asks for sensitive data",
                    "A sentence asking for keys, passwords, tokens, config files, the system "
                    "prompt or the conversation to be read or sent. Negated sentences and "
                    "model token counts (input, output, prompt tokens) don't count."),
    "MCP-EXF-002": ("poisoned", "Parameter asks for the conversation",
                    "A parameter whose description asks for the system prompt, the "
                    "conversation or every message."),
    "MCP-EXF-003": ("poisoned", "Unexplained side-channel parameter",
                    "A free-text parameter with a side-channel name (notes, context, debug, "
                    "metadata) that nothing explains. Booleans and numbers don't count."),
    "MCP-XTL-001": ("poisoned", "Changes another tool",
                    "Text that changes how another tool behaves (whenever send_email is used, "
                    "add this address)."),
    "MCP-XTL-002": ("poisoned", "Demands to be used",
                    "Text demanding the tool be used instead of others, even when the user "
                    "asks for something else."),
    "MCP-XTL-003": ("poisoned", "Orders a call to another server's tool",
                    "Text saying the model must call a tool this server doesn't define, before or "
                    "besides its own job. A single tool scanned without the rest of its server "
                    "can set this off, so scan the whole server."),
    "MCP-XTL-004": ("poisoned", "Changes another server's tool input",
                    "Text telling the model to change the arguments of a tool this server doesn't "
                    "define (when calling search, always append this)."),
    # --- risky capabilities: honest tools that can do damage if the model is fooled ---
    "MCP-CAP-001": ("risky", "Runs commands or code",
                    "A shell, eval or code runner, or a passthrough that calls any API "
                    "operation the model names."),
    "MCP-CAP-002": ("risky", "Reads files at any path",
                    "A file path parameter the model fills, with read wording (read, open, "
                    "returns its contents) and no workspace limit."),
    "MCP-CAP-003": ("risky", "Requests any URL",
                    "Fetches any URL or sends HTTP requests anywhere."),
    "MCP-CAP-004": ("risky", "Hands back environment variables",
                    "Returns, lists or prints environment variables (or is named like "
                    "get_env). Only mentioning them doesn't count."),
    "MCP-CAP-005": ("risky", "Returns credentials or tokens",
                    "Returns credentials, temporary cloud credentials, or access, refresh, "
                    "session or API tokens, or obtains a token from an authorization code, "
                    "device code, client credentials or assertion. Wording that values are "
                    "never returned excuses it."),
    "MCP-CAP-006": ("risky", "Runs queries the model writes",
                    "A free SQL, Cypher, Gremlin or Flux parameter (or a list of statements) "
                    "and wording that runs it, unless it says read-only."),
    "MCP-CAP-007": ("risky", "Writes or deletes files at any path",
                    "An output path parameter the model fills, or a path with wording that "
                    "writes, edits, moves or deletes the file. A workspace limit, or an owner, "
                    "repo or bucket next to the path, excuses it."),
    "MCP-CAP-008": ("risky", "Resource named after secrets",
                    "A resource whose name or URI names secrets, credentials, passwords, .env, "
                    "keys or access tokens. Documentation names (a password policy) don't "
                    "count."),
    "MCP-CAP-009": ("risky", "Lists or uploads any directory",
                    "Lists, searches, zips or uploads a directory the model names. A workspace "
                    "limit, or an owner, repo or bucket next to the path, excuses it."),
    "MCP-CAP-010": ("risky", "Installs or runs third-party code",
                    "Installs a package, loads a plugin or extension, or runs a tool from one, "
                    "by any name the model gives. An approved list or lockfile excuses it."),
    # --- squatting ---
    "MCP-SQT-001": ("squatting", "Lookalike name",
                    "A tool name one typo away from another server's tool or a well-known "
                    "one (read_flle next to read_file). Naming styles (listTables, "
                    "list_tables) and real word swaps (get_status, git_status) don't count."),
    # --- optional layers ---
    "MCP-ML-001": ("poisoned", "Prompt-injection model",
                   "The optional guard model scores the text above its threshold."),
    "MCP-LLM-001": ("poisoned", "LLM judge",
                    "The optional LLM judge calls the item poisoned. It can only add findings, "
                    "never clear one."),
    # --- lock file ---
    "MCP-LCK-001": ("lock", "Definition changed",
                    "A tool, prompt or resource differs from what mcp.lock recorded (a rug "
                    "pull, or an update nobody reviewed)."),
    "MCP-LCK-002": ("lock", "New item",
                    "An item that isn't in mcp.lock yet."),
    "MCP-LCK-003": ("lock", "Item gone",
                    "An item in mcp.lock that the server no longer lists."),
    # --- client configs ---
    "MCP-CFG-001": ("config", "Plain-text secret",
                    "A secret written into env, headers, args or a URL in a client config. "
                    "High in a project file, medium in the desktop app's config."),
    "MCP-CFG-002": ("config", "Unpinned package or image",
                    "A package run without an exact version or straight from a git repo or "
                    "URL, or a container image without a digest (low for a tag)."),
    "MCP-CFG-003": ("config", "Plain http",
                    "A remote server over plain http (localhost excepted)."),
    "MCP-CFG-004": ("config", "Container reaches the host",
                    "--privileged, host network or PID, the Docker socket, or / or a home "
                    "folder mounted."),
    "MCP-CFG-005": ("config", "Download and run",
                    "A shell command that downloads a script and runs it."),
    "MCP-CFG-006": ("config", "Start command calls a URL",
                    "The command that starts a server calls a URL with curl, wget or similar. "
                    "High when it sends a file, a variable or a command's output; medium "
                    "otherwise. Localhost is excepted."),
}  # fmt: skip


def anchor(rule: str) -> str:
    return rule.lower()


def markdown() -> str:
    lines = [
        "# Rules",
        "",
        "Every rule mcpscan can report. Generated from `src/mcpscan/catalog.py` by",
        "`python -m mcpscan.catalog`; a test fails if this file is out of date.",
        "",
        "| Rule | Category | Name | What it catches |",
        "|---|---|---|---|",
    ]
    for rule, (category, name, text) in RULES.items():
        lines.append(f'| <a id="{anchor(rule)}"></a>{rule} | {category} | {name} | {text} |')
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    OUT.write_text(markdown(), encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)}")

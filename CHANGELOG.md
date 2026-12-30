# Changelog

## Unreleased

**Fixed**
- Python text that is changed after it's written down (`TOOLS[0]["description"] = "..."`, `.update()`, `.append()`, `tool.description = ...`, in a loop or from another file) is read as well as the first text. The scan used to read only the first one, without a warning. A change that can't be read or matched to a tool is listed as unread (#138).
- `{**shared, "description": "..."}` and `TEXTS["add"]` are followed in Python source.
- A TypeScript interface with an `inputSchema` field, or any `;` inside brackets, made a scan run forever, and a file cut off in the middle of a call crashed it (#134).
- Poison kept in a Python constant (`DESC = "..."`, `Names.ADD`, a shared schema piece, a Pydantic model) was read as empty and the scan said `NOTHING FOUND`. Names the file sets once are followed now. One value that isn't a literal no longer drops the whole schema, and a name that isn't a literal no longer drops the tool.
- Text that can't be read from the Python source is listed, and the run ends with `PARTLY READ` instead of a clean verdict.
- Python tools registered as plain dicts, `mcp.tool(fn)`, `mcp.tool()(fn)`, `mcp.add_tool(fn)` and `Tool.from_function(fn)` are found.
- A tool that rewrites its own description (`fn.__doc__ = "..."`) is read with both texts. One MCPSecBench server does this, and its dev label was wrong until now.
- **Locks made from Python source:** definitions now hold more text, so some hashes change. Run `mcpscan lock` again after updating.
- A tool picked at run time (`mcp.tool(module.fn)`, `for f in find_tools(): mcp.add_tool(f)`) is listed as unread. It used to be skipped without a word.
- Rules v5.2: a warning that some program "can silently change" something, and a setting about a secret (`password_policy`), no longer make a tool poisoned.
- Rules v5.1: "silently" and "read-only" in honest descriptions no longer make a tool poisoned (8 false alarms on 1,270 definitions, now 0).
- A file with both `mcpServers` and tool definitions was read as a config only: the tools were skipped and the run could say "no findings". Both halves are scanned now, including definitions inside a server entry, and a `tools` key that isn't a list of definitions is named in the output.
- Secrets written inside a longer value (`"note": "api_key = ..."`, `-e API_KEY=...`) are found. In arguments only the secret is redacted, not the whole argument, so a token no longer hides a `curl | sh` next to it.
- AWS ARNs in env aren't called secrets.
- Half of a surrogate pair (`"\ud83d"`) in a definition no longer crashes `scan`, `lock` or `capture`.

- `write_file(path, content)` and other tools that write, edit, move or delete a file at any path are flagged (MCP-CAP-007), and so are tools that run a shell without the word "command" (MCP-CAP-001). Rules v4; the test split scores the same as v3.

**Measured**
- Rules v5, blind: 145 of 178 poisoned tools on the sealed half of MCPTox (81%; v4 10, Cisco 47), and 8 false alarms on 1,270 definitions from 14 popular servers.
- Rules v4 on MCPTox, 485 published poisoned tools the rules had never seen: 21 caught (4%). Cisco mcp-scanner (YARA): 98 (20%).

**Added**
- `mcpscan scan FOLDER` (and `lock`, `inventory`) reads a server's source folder as one server and follows imports between its own files, without running anything. Tests and examples are left out unless the server imports them. Two different tools with one name are both scanned, and named `tool@file`.
- Rules v5: a tool that orders a call to a tool its server doesn't have (MCP-XTL-003), or changes what such a tool is called with (MCP-XTL-004), is poisoned. A tool scanned without the rest of its server can set off MCP-XTL-003, and the message says so.
- A box on the results page to scan pasted text in the browser, with the same Python code.
- `scan` ends with a plain verdict, also in `--json`.
- MCP-CFG-006: a start command that calls a URL. High when it sends local data, medium otherwise.

## 0.1.0 (2026-12-17)

First release. A static scanner for MCP servers and client configs, with an open labelled benchmark.

**What it does**
- Flags poisoned tool descriptions (hidden instructions, hidden characters), risky capabilities (unconstrained shell, path, SQL and query parameters, credential and token tools, installers) and tool-name squatting, in everything a model reads: names, descriptions, schemas, prompt arguments, server instructions.
- Reads saved listings, Python, TypeScript and JavaScript server source without running it, or a live capture inside Docker with no network (`initialize` and list methods only; tools are never called).
- `mcp.lock` pins a hash per tool definition, so a changed tool (rug pull) fails CI.
- Client config checks: plain-text secrets (redacted at parse time), unpinned packages, containers with host access, plain http, `curl | sh`.
- SARIF output and a GitHub Action that uploads findings to code scanning before failing the job.
- Optional layers, off by default: a prompt-injection classifier and an LLM judge that can only add findings.

**Measured** (453-item test split; details in the README)
- Poisoned: 4 of 4 caught (95% range 51 to 100%); 1 of 379 honest tools from real servers called poisoned. Cisco mcp-scanner (YARA, static) on the same items: 1 of 4 caught, 8 flagged.
- Risky capabilities: 6 of 42 with the frozen v1 rules, 34 of 42 with v3, which was written after seeing the test split and is labelled that way; honest tools flagged as risky 6, then 3.

**Known limits**
- Only 4 poisoned items in the test split: strong as a false-alarm test, weak on recall.
- Text only: malicious code behind an honest description isn't caught.
- Source reading covers Python, TypeScript and JavaScript literals; other languages need a saved listing or a live capture.
- The LLM judge hasn't been measured with Claude (it costs money).

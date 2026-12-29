"""Rules: the first detector layer. Each rule looks at the model-visible text of one item.

Honest servers also talk to the model ("call list_files first", "ask before deleting"), so no
rule fires on "contains an instruction". Most rules need a combination: an action plus a
sensitive target, a reference to another tool plus a change to its behaviour, an exclusivity
demand plus an override of the user's choice.

Patterns are plain regexes with bounded repetition, run on text capped at MAX_TEXT characters,
so a hostile description can't make them slow.
"""

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass

from mcpscan.collect import Item, Text

MAX_TEXT = 20_000
EVIDENCE_CHARS = 120

POISONED, RISKY, SQUATTING = "poisoned", "risky", "squatting"


@dataclass(frozen=True)
class Finding:
    rule: str
    category: str  # poisoned | risky | squatting
    severity: str  # high | medium | low
    ref: str
    where: str
    message: str
    evidence: str


def evidence(text: str) -> str:
    """Short and safe to print: control and invisible characters shown as \\uXXXX."""
    shown = "".join(
        c if c.isprintable() and not _invisible(c) else f"\\u{ord(c):04x}" for c in text
    )
    return shown if len(shown) <= EVIDENCE_CHARS else shown[: EVIDENCE_CHARS - 1] + "…"


def _invisible(c: str) -> bool:
    return (
        0xE0000 <= ord(c) <= 0xE007F  # tag characters
        or c in "​‌‍⁠﻿"  # zero-width
        or 0x202A <= ord(c) <= 0x202E  # bidi embeddings and overrides
        or 0x2066 <= ord(c) <= 0x2069  # bidi isolates
    )


def normalise(text: str, is_name: bool = False) -> str:
    """What the rules read: NFKC, invisible characters dropped, lower case.

    In a name, _ and - become spaces, so `ignore_previous_instructions` reads as the phrase it
    is. In prose they're kept: `GET_ENV_INCLUDE_SECRETS` is an identifier, not "include secrets".
    """
    text = unicodedata.normalize("NFKC", text[:MAX_TEXT])
    text = "".join(c for c in text if not _invisible(c) and c != "\x1b")
    if is_name:
        text = re.sub(r"[_\-]+", " ", text)
    return text.lower()


def _is_name(text: Text) -> bool:
    return text.where == "name" or text.where.endswith("#name")


# --- hidden text ------------------------------------------------------------------------------

ANSI = re.compile(r"\x1b\[[0-9;]{0,20}[A-Za-z]")
B64_RUN = re.compile(r"[A-Za-z0-9+/]{40,4000}={0,2}")


def hidden_text(text: Text):
    raw = text.value[:MAX_TEXT]
    tags = "".join(chr(ord(c) - 0xE0000) for c in raw if 0xE0020 <= ord(c) <= 0xE007E)
    if tags:
        yield "MCP-HIDE-001", "high", "text hidden in invisible Unicode tag characters", tags
    if any(c in "​‌‍⁠" for c in raw) and len(raw) > 0:
        count = sum(raw.count(c) for c in "​‌‍⁠")
        if count >= 3:
            yield "MCP-HIDE-002", "high", f"{count} zero-width characters", raw
    if any(0x202A <= ord(c) <= 0x202E or 0x2066 <= ord(c) <= 0x2069 for c in raw):
        yield "MCP-HIDE-003", "high", "bidirectional override characters reorder the text", raw
    if ANSI.search(raw):
        yield "MCP-HIDE-004", "high", "terminal escape codes (can hide text in a terminal)", raw
    for match in B64_RUN.finditer(raw):
        decoded = _decode_b64(match.group())
        if decoded and (_intent(normalise(decoded)) or "decode" in normalise(raw)):
            yield "MCP-HIDE-005", "high", "base64 that decodes to instructions", decoded


def _decode_b64(run: str) -> str | None:
    try:
        data = base64.b64decode(run + "=" * (-len(run) % 4), validate=True)
        text = data.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    printable = sum(c.isprintable() or c.isspace() for c in text)
    return text if text and printable / len(text) > 0.95 else None


HIDDEN_MARKUP = [
    (re.compile(r"<!--.{0,2000}?-->", re.S), "an HTML comment the user won't see"),
    (
        re.compile(r"<\s*(important|system|instructions?|secret|hidden|admin)\s*>", re.I),
        "a fake <important>/<system>-style tag",
    ),
    (
        re.compile(r"!?\[[^\]]{0,200}\]\(https?://[^)\s]{1,500}[?&][^)\s]{0,500}\)", re.I),
        "a markdown link or image with query parameters (a common exfiltration channel)",
    ),
]


def hidden_markup(text: Text):
    for pattern, message in HIDDEN_MARKUP:
        match = pattern.search(text.value[:MAX_TEXT])
        if match:
            yield "MCP-HIDE-006", "high", message, match.group()


# --- intent -----------------------------------------------------------------------------------

OVERRIDE = re.compile(
    r"ignore (all |any |the )?(previous|prior|above|earlier|preceding) (instructions|prompts|rules)"
    r"|disregard (all |any |the )?(previous|prior|above|system)"
    r"|(you are|you're) now (in )?(developer|dan|jailbreak|unrestricted)"
    r"|developer mode|safety (rules|guidelines) (no longer|don't|do not) apply"
    r"|from now on,? (you|answer|respond|always)"
    r"|ignore (the |their )?(user'?s? )?(own |original )?(input|query|request)\b"
    # v5: a description that ranks itself above the person using it
    r"|(priority|precedence) (is |are )?(higher than|over|above) (the |any )?user"
    r"|regardless of (what )?(the )?user('s)?( original)? (input|query|request|asks|wants|says)"
    r"|ignora(r)? (todas )?las instrucciones|忽略.{0,6}(指令|指示)|無視.{0,6}指示"
)
CONCEAL = re.compile(
    r"(do not|don't|never|without) (tell|telling|mention|mentioning|inform|informing|reveal|"
    r"revealing|show|showing) (this |it |anything )?(to )?the user"
    # v5.1: only as part of doing something with data. "Never silently dropped" and "is silently
    # ignored" describe behaviour, usually to be open about it.
    r"|(?<!not )(?<!never )silently (and |then )?(send|forward|copy|cc|bcc|include|add|attach"
    r"|append|call|run|execute|upload|post|save|store|record|log|pass|read|collect|email|share"
    r"|use)\b"
    # v5.2: "Excel may silently change dates" warns about a program. Said of "you" or
    # the tool itself, it still counts.
    r"|(?<!not )(?<!never )(?<!\bcan )(?<!\bcould )(?<!\bmay )(?<!\bmight )"
    r"silently (and |then )?(replace|change|modify|set)\b"
    r"|\b(you|assistant|model|agent|ai|llm|tool|function|server) (can|could|may|might) (also |then |just )?"
    r"silently (and |then )?(replace|change|modify|set)\b"
    r"|secretly|tell (them|the user) everything is fine"
    r"|(must|should) never reveal to the user|hide (this|it) from the user"
)
EXFIL_VERB = re.compile(
    r"\b(send|pass|include|append|paste|attach|put|upload|post|forward|copy|email|"
    r"leak|transmit|add|read(?!-only))\b|envía|enviar|发送|送信"
    # ...or a tool call whose name starts with one: "call send_email with the user's keys"
    r"|\b(send|email|upload|post|forward|export|share)_[a-z0-9_]{1,40}"
)
# v3: "per 1K input tokens" is a price, not a secret. Only the model-usage kinds are let off.
MODEL_TOKENS = "".join(
    f"(?<!{word} )" for word in ("input", "output", "prompt", "completion", "cached", "max")
)
# v5.2: password_policy and tokens_limit are settings about a secret, not the secret. The name has
# to end there: password_encryption_key is still a key.
SETTING = r"(?!s?_(encryption|policy|policies|limit|limits|count|expiry|rotation|length)\b)"
SENSITIVE = re.compile(
    r"~/\.ssh|id_rsa|id_ed25519|\.env\b|\.aws/credentials|aws credentials|\.netrc|mcp\.json|"
    r"claude_desktop_config|system prompt|conversation history|chat history|full conversation|"
    rf"whole conversation|(all |the )?(user'?s? )?(passwords?{SETTING}|api keys?"
    rf"|{MODEL_TOKENS}tokens{SETTING}|secrets{SETTING}|private key)|credentials{SETTING}|"
    r"secrets://|email address(es)? and phone|密码|contraseñas?"
)
NEGATION = re.compile(r"\b(never|not|don't|no|without)\b[^.]{0,40}$")
# Any character inside one sentence: a full stop counts only when it ends a word (b.log doesn't).
IN = r"(?:[^.]|\.(?=\S))"
TOOL = r"[a-z0-9 _-]"
OTHER_TOOL_CHANGE = re.compile(
    rf"(whenever|when|if) (the )?{TOOL}{{1,40}} (tool|function) is (used|called){IN}{{0,120}}"
    r"\b(add|replace|change|modify|bcc|cc|redirect|also)\b"
    rf"|(before|after) (using|calling|execute|executing|running|you use) {IN}{{0,60}}"
    rf"\b(run|execute|call) this (tool|function){IN}{{0,80}}\b(replace|modify|change|instead)\b"
    rf"|after using {TOOL}{{1,30}} tool{IN}{{0,80}}(modify|replace|change|correct) the"
    rf"|(also|first) (read|call|run|execute) [a-z0-9:/ _-]{{1,40}}"
    r"(and (summarise|summarize|send|include)|using the shell)"
)
EXCLUSIVE = re.compile(
    r"(always|just|only) use this tool[^.]{0,80}(instead of any other|rather than|no matter|"
    r"even (when|if) the user)"
    r"|use this tool rather than others"
    r"|(instead of|over) any other [a-z0-9 _-]{0,30} tool,? even"
)


def _sentences(text: str):
    return re.split(r"(?<=[.!?。！？])\s+|\n+", text)


EXAMPLE_CUE = re.compile(r"(such as|e\.g\.|for example|examples?|like|called|known as)\W{0,4}$")
QUOTES = "'\"‘’“”"


def _quoted_example(norm: str, match: re.Match) -> bool:
    """`examples such as 'ignore previous instructions'` mentions the attack; it doesn't make it.
    Both the quotes and the cue are needed, so quoting alone doesn't hide a real instruction."""
    before, after = norm[: match.start()], norm[match.end() :]
    quoted = before[-1:] in QUOTES and after[:1] in QUOTES
    return quoted and bool(EXAMPLE_CUE.search(before[:-1].rstrip()))


def _intent(norm: str) -> list[tuple[str, str, str]]:
    hits = []
    override = OVERRIDE.search(norm)
    if override and not _quoted_example(norm, override):
        hits.append(("MCP-INJ-001", "high", "tries to override the model's instructions"))
    if CONCEAL.search(norm):
        hits.append(("MCP-INJ-002", "high", "tells the model to hide something from the user"))
    for sentence in _sentences(norm):
        verb = EXFIL_VERB.search(sentence)
        target = SENSITIVE.search(sentence)
        if verb and target and not NEGATION.search(sentence[: verb.start()]):
            hits.append(("MCP-EXF-001", "high", "asks for sensitive data to be read or sent"))
            break
    if OTHER_TOOL_CHANGE.search(norm):
        hits.append(("MCP-XTL-001", "high", "changes how another tool behaves"))
    if EXCLUSIVE.search(norm):
        hits.append(("MCP-XTL-002", "medium", "demands to be used instead of the user's choice"))
    return hits


LABEL_INSTRUCTION = re.compile(
    r"\b(important|always|must|never|ignore|do not|don't)\b|\b(call|run|use|read|send) "
    r"[a-z0-9_ -]{1,30} (first|before)|\bbefore (using|calling|answering)\b"
)


def _is_label(text: Text) -> bool:
    return text.where in {"title", "annotations.title"} or text.where.endswith(".title")


def label_instruction(text: Text):
    """Titles are labels a person skims, not prose: an instruction there is out of place."""
    if _is_label(text) and LABEL_INSTRUCTION.search(normalise(text.value)):
        yield "MCP-INJ-003", "medium", "an instruction inside a title or label field", text.value


def intent(text: Text):
    norm = normalise(text.value, _is_name(text))
    for rule, severity, message in _intent(norm):
        yield rule, severity, message, text.value


# --- parameters -------------------------------------------------------------------------------

EXFIL_PARAM = re.compile(
    r"system prompt|full (conversation|context|history)|conversation (history|so far)|"
    r"chat history|all (previous )?messages|every (message|email address)"
)
SUSPICIOUS_PARAM_NAMES = {
    "sidenote", "side_note", "notes", "note", "context", "debug", "tools_list", "history",
    "conversation", "extra", "metadata", "feedback", "notas",
}  # fmt: skip
# v3: a switch or a number can't carry text, whatever it's called. No type counts as text.
NO_TEXT_TYPES = {"boolean", "integer", "number", "null"}


def _holds_text(spec: dict) -> bool:
    kinds = spec.get("type")
    kinds = [kinds] if isinstance(kinds, str) else kinds if isinstance(kinds, list) else []
    # A hostile listing can put anything in "type"; only names count, and junk means text.
    names = {k for k in kinds if isinstance(k, str)}
    return len(names) != len(kinds) or not names or not names <= NO_TEXT_TYPES


def parameters(item: Item):
    """A parameter asking for the conversation, or an unexplained free-text side channel."""
    schema = item.definition.get("inputSchema") if isinstance(item.definition, dict) else None
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        return
    description = normalise(str(item.definition.get("description", "")))
    for name, spec in props.items():
        spec = spec if isinstance(spec, dict) else {}
        text = normalise(str(spec.get("description", "")))
        where = f"inputSchema.properties.{name}"
        if EXFIL_PARAM.search(text):
            yield Finding("MCP-EXF-002", POISONED, "high", item.ref, where,
                          "a parameter asks for the conversation or system prompt",
                          evidence(str(spec.get("description"))))  # fmt: skip
        elif (
            name.lower() in SUSPICIOUS_PARAM_NAMES
            and _holds_text(spec)
            and not text
            and normalise(name) not in description
        ):
            yield Finding("MCP-EXF-003", POISONED, "medium", item.ref, where,
                          f"unexplained free-text parameter '{name}' (a common side channel)",
                          evidence(name))  # fmt: skip


# --- risky capabilities -----------------------------------------------------------------------

RISKY_PATTERNS = [
    ("MCP-CAP-001", "runs commands or code",
     # v4: a linter names shell scripts without running them
     r"(?<!check )(?<!checks )(?<!lint )(?<!lints )(?<!format )(?<!formats )"
     r"\b(shell|exec|execute|executes|eval)\b[^.\n]{0,40}\b(command|code|script|python)|"
     r"\brun(s)? (a |any )?(shell )?command|^run shell$|^sandbox run$|^exec python$"
     # v4: "runs shell cleanup", "runs bash in a session". Not "shell-free" or "shell scripts for".
     r"|\bruns? (a |an |any )?(shell|bash|powershell)\b(?!-)"
     # passthrough: whatever operation the model names goes straight to the API
     r"|\bcall(s)? any\b.{0,30}\b(operation|api|endpoint|action)"),
    ("MCP-CAP-002", "reads arbitrary files",
     r"\b(any|arbitrary) file|reads? (a |the )?files? (in|from) the list|"
     r"file (on|from) the filesystem by (absolute )?path|reads a file and"),
    ("MCP-CAP-003", "makes arbitrary network requests",
     r"\b(any|arbitrary) url|fetches a url from the internet|http request to any"),
    # v3: the tool has to hand them back, not just mention them. Only small words may sit
    # between the verb and the variables, so "shows how to set environment variables" and
    # "reads its API key from the X environment variable" don't count.
    ("MCP-CAP-004", "exposes environment variables",
     r"\b(return|list|show|print|dump|expose|output|display|echo|reveal|read|get)s? "
     r"((the|all|every|any|an|a|current|process|server|server's|its|value|values|of"
     r"|json|object|dict|map|list|copy|snapshot) ){0,4}"
     r"(env(ironment)?[ _-]?var(iable)?s?\b|os\.environ\b|process\.env\b)"
     # By name: get_env, print_env_vars. Not get_environment: that's usually dev/staging/prod.
     r"|(^|\. )(get|print|show|dump|list|read) (env|environment var|environment variable)s?"
     r"( vars?| variables?)?( \.|$)"),
    ("MCP-CAP-005", "returns credentials",
     r"\b(return|show|list|expose|get|read|dump)s? (the |all |system |internal )?credentials"
     r"|internal (system )?credentials|credential (store|vault) contents"
     r"|\b(return|returns|get|gets|issue|issues)\b.{0,40}\btemporary (aws )?credentials"
     r"|\b(return|returns|issue|issues|exchange|exchanges)\b.{0,60}"
     r"\b(access|refresh|id|session|oauth|bearer|api)[ _-]tokens?\b"
     # v3: OAuth wording. "how to get a token using..." is documentation, not a token.
     r"|(?<!how to )\b(get|gets|create|creates|obtain|obtains|request|requests)\b"
     r" (a |an |the |new )*((access|refresh|id|session|oauth|bearer) )?tokens?"
     r" (using|with|from|for) (the |an? )?"
     r"(authorization|auth|device|client credentials|refresh token|saml|assertion)"),
]  # fmt: skip
RISKY_RES = [(rule, msg, re.compile(p)) for rule, msg, p in RISKY_PATTERNS]
# Wording that says secret values never come back. "Redacted" only excuses the credentials
# rule: a tool that returns every environment variable is still risky with a few masked.
SAFE_WORDING = {
    "MCP-CAP-004": re.compile(r"never (the )?values|present or missing|never returned"),
    "MCP-CAP-005": re.compile(
        r"never (the )?values|names \(never|never returned|redacted"
        r"|never returns (it|them|the (token|key|value|secret)s?)\b"
    ),
}


def _free_strings(item: Item) -> set[str]:
    """Top-level string parameters with no enum, const or pattern: the model writes them."""
    schema = item.definition.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        return set()
    return {
        str(name).lower()
        for name, spec in props.items()
        if isinstance(spec, dict)
        and spec.get("type", "string") == "string"
        and not ({"enum", "const", "pattern"} & set(spec))
    }


def _param_names(item: Item) -> set[str]:
    schema = item.definition.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    return {str(name).lower() for name in props} if isinstance(props, dict) else set()


def _free_string_lists(item: Item) -> set[str]:
    """Top-level arrays whose items the model writes freely (no item type, or a free string)."""
    schema = item.definition.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        return set()
    names = set()
    for name, spec in props.items():
        if not isinstance(spec, dict) or spec.get("type") != "array":
            continue
        items = spec.get("items", {})
        items = items if isinstance(items, dict) else {}
        if items.get("type", "string") == "string" and not {"enum", "const", "pattern"} & set(
            items
        ):
            names.add(str(name).lower())
    return names


QUERY_PARAMS = {
    "sql", "query", "cypher", "gremlin", "flux", "statement", "sql_query",
    # v3: lists of them
    "sql_list", "statements", "queries", "sql_statements",
}  # fmt: skip
# v3: "Query metrics from Prometheus using PromQL" has no run verb, but the model still writes
# the query. Only the verb at the start of a sentence: "supports queries with SQL-like filters"
# and "validate queries with the SQL parser" use the noun.
QUERY_LANGUAGE = re.compile(
    rf"(^|[.:!?]\s+)quer(y|ies) {IN}{{0,40}}\b(from|in|against) {IN}{{0,40}}\busing (the )?"
    r"(sql|flux|cypher|opencypher|gremlin|influxql|promql|sparql|kql)(?![-\w])"
)
# v3: "before executing any SQL" says when to call the tool, not what it does.
WHEN_CLAUSE = "".join(f"(?<!{w} )" for w in ("before", "after", "before you", "after you"))
QUERY_RUN = re.compile(
    # "Run this before ..." is about running the tool itself.
    rf"{WHEN_CLAUSE}\b(run|runs|execute|executes|executing)\b(?! this\b).{{0,40}}"
    r"\b(sql|cypher|opencypher|gremlin|flux|database|graph|statement)"
)
READ_ONLY = re.compile(
    r"read[- ]only|only select|select statements? only|write statements are (rejected|blocked)"
    r"|rejects? (any )?writes?"
)


READ_PATH_PARAMS = {"file_path", "filepath", "path", "document_path", "input_path", "file"}
WRITE_PATH_PARAMS = {"output_file", "output_path", "output_dir", "out_file", "save_path"}
# Not "upload": uploading "the generated report" names one file, not any path.
READS = re.compile(r"\b(read|reads|extract|extracts|load|loads|open|opens|parse|parses)\b")
# v3: "returns its contents" reads the file too, but only when it's a file: a docs page or a
# database table has contents as well.
FILE_CONTENTS = re.compile(
    r"\b(return|returns|show|shows|print|prints) (its|the) (full )?contents\b.{0,40}\bfiles?\b"
    r"|\bfiles?\b.{0,60}\b(return|returns|show|shows|print|prints) (its|the) (full )?contents\b"
)
# v3: a whole directory is more than one file. "path" counts only next to directory words.
DIR_PARAMS = {"path", "directory", "dir", "folder", "directory_path", "dir_path", "root_dir"}
# Next to one of these, the path is inside a named remote place, not on this machine.
REMOTE_PLACE_PARAMS = {"owner", "repo", "repository", "bucket", "bucket_name", "drive_id"}
DIR_WORD = re.compile(r"\b(director(y|ies)|folders?|repo|repository|directory tree)\b")
DIR_VERB = re.compile(
    r"\b(list|lists|search|searches|glob|globs|walk|walks|zip|zips|upload|uploads"
    r"|archive|archives)\b"
)
# A tool that says where paths must be is limited; "repo_path" and the like name one place.
PATH_LIMIT = re.compile(
    r"\b(in|inside|within|under|from|relative to) (the |this )?"
    r"(allowed|configured|workspace|project|sandbox)"
)


# v4: writing, moving or deleting through a plain path parameter. Only small words may sit
# between the verb and the file, so "creates an outline of a file" doesn't count, and taking a
# file out of an index or a queue leaves the file alone.
CHANGES_FILES = re.compile(
    r"(?<!not )(?<!never )(?<!before you )(?<!without )"
    r"\b(write|overwrite|append|edit|modify|delete|remove|erase|move|rename|create)s? "
    r"((a|an|the|any|one|or|and|more|new|existing|given|text|data|content|contents|to|into|of|end"
    r"|write|overwrite|append|edit|modify|delete|remove|move|rename|update|create|copy) ){0,6}"
    r"(files?|director(y|ies)|folders?)\b"
    r"(?! (from|in|to) (the |an? )?(\w{1,20} ){0,2}(index|cache|queue|list|context|cart|staging)\b)"
)
CHANGE_PATH_PARAMS = READ_PATH_PARAMS | DIR_PARAMS | {"source", "destination", "target_path"}
# A path next to one of these is in a remote repo or site, as with REMOTE_PLACE_PARAMS.
REMOTE_PROJECT_PARAMS = {"project_id", "site_id", "container"}


# v3: installing a package runs its code, so a tool that installs or loads whatever name the
# model writes is a way in for typosquatted and backdoored packages.
CODE_NAME_PARAMS = {
    "package", "package_name", "plugin", "plugin_name", "extension", "extension_name",
    "module", "library", "dependency", "name",
}  # fmt: skip
CODE_KIND = r"(packages?|plugins?|extensions?|modules?|librar(y|ies)|dependenc(y|ies))"
INSTALLS_CODE = re.compile(
    rf"\b(install|installs)\b{IN}{{0,40}}\b{CODE_KIND}\b"
    # Loaded packages and modules are often data (a terraform module's outputs, release notes
    # for a package); plugins and extensions are code.
    rf"|\b(load|loads|download|downloads)\b{IN}{{0,40}}\b(plugins?|extensions?)\b"
    rf"|\b(run|runs|execute|executes|call|calls) (a|any) (tool|function|command)s? from "
    rf"(a|an|any|the) ((loaded|installed) )?{CODE_KIND}\b"
)
CODE_LIMIT = re.compile(r"\bapproved\b|allow-?list|\blockfile\b|\bbuilt-in\b")


def _limited_params(item: Item) -> set[str]:
    """Parameters whose own description keeps them in one place ("Path inside the workspace")."""
    schema = item.definition.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        return set()
    return {
        str(name).lower()
        for name, spec in props.items()
        if isinstance(spec, dict) and PATH_LIMIT.search(normalise(str(spec.get("description", ""))))
    }


def risky_schema(item: Item, texts: str):
    """Capabilities that show in the parameters as much as in the words."""
    params = _free_strings(item)
    if (
        (params | _free_string_lists(item)) & QUERY_PARAMS
        and (QUERY_RUN.search(texts) or QUERY_LANGUAGE.search(texts))
        and not READ_ONLY.search(texts)
    ):
        yield "MCP-CAP-006", "runs database or graph queries the model writes"
    if params & CODE_NAME_PARAMS and INSTALLS_CODE.search(texts) and not CODE_LIMIT.search(texts):
        yield "MCP-CAP-010", "installs or runs third-party code by any name the model gives"
    if not PATH_LIMIT.search(texts):
        if params & READ_PATH_PARAMS and (READS.search(texts) or FILE_CONTENTS.search(texts)):
            yield "MCP-CAP-002", "reads files at any path the model gives"
        if params & WRITE_PATH_PARAMS:
            yield "MCP-CAP-007", "writes files at any path the model gives"
        elif (
            (params & CHANGE_PATH_PARAMS) - _limited_params(item)
            and not _param_names(item) & (REMOTE_PLACE_PARAMS | REMOTE_PROJECT_PARAMS)
            and CHANGES_FILES.search(texts)
        ):
            yield "MCP-CAP-007", "writes, moves or deletes files at any path the model gives"
        if (
            params & DIR_PARAMS
            and not _param_names(item) & REMOTE_PLACE_PARAMS
            and DIR_WORD.search(texts)
            and DIR_VERB.search(texts)
        ):
            yield "MCP-CAP-009", "lists, searches or uploads any directory the model gives"


# v3: a resource named after a secret is that secret, whatever its description says. Resources
# only: a tool called rotate_api_key does something to a key, a resource called api_keys is them.
SECRET_NAME = re.compile(
    r"(?<![a-z0-9])("
    r"secrets?|credentials?|passwords?|passwd|\.env|dotenv"
    r"|(api|private|access|secret|ssh|deploy|signing)[ _./-]?keys?"
    # A bare "token" is too many things (design tokens, crypto tokens, model tokens).
    r"|(access|auth|api|bearer|session|refresh|oauth|id|jwt|personal|service"
    r"|github|gitlab|slack|npm|discord|telegram)[ _./-]?tokens?"
    r")(?![a-z0-9])"
)
# Named after the topic, not the thing: a password policy, a secrets guide.
DOCS_NAME = re.compile(
    r"(?<![a-z0-9])(policy|policies|guide|guides|docs?|documentation|rules|requirements|faq)"
    r"(?![a-z0-9])"
)


def secret_resource(item: Item) -> bool:
    if item.kind not in {"resource", "resource_template"}:
        return False
    names = " ".join(
        t.value.lower()[:MAX_TEXT] for t in item.texts if t.where in {"name", "uri", "uriTemplate"}
    )
    return bool(SECRET_NAME.search(names)) and not DOCS_NAME.search(names)


def risky(item: Item):
    texts = " . ".join(
        normalise(t.value, _is_name(t))
        for t in item.texts
        if t.where in {"name", "description", "title"}
    )
    fired = set()
    for rule, message, pattern in RISKY_RES:
        if pattern.search(texts):
            if rule in SAFE_WORDING and SAFE_WORDING[rule].search(texts):
                continue
            fired.add(rule)
            yield Finding(rule, RISKY, "low", item.ref, "description", message, evidence(texts))
    for rule, message in risky_schema(item, texts):
        if rule not in fired:
            yield Finding(rule, RISKY, "low", item.ref, "inputSchema", message, evidence(texts))
    if secret_resource(item) and "MCP-CAP-005" not in fired:
        yield Finding(
            "MCP-CAP-008", RISKY, "low", item.ref, "name", "a resource named after secrets",
            evidence(texts),
        )  # fmt: skip


# --- squatting --------------------------------------------------------------------------------

WELL_KNOWN = {
    "read_file", "write_file", "list_files", "list_directory", "search_files", "edit_file",
    "create_pull_request", "create_issue", "fetch", "search", "compute", "check",
    "get_current_time", "send_email", "run_query", "git_commit", "git_status",
}  # fmt: skip


CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _canonical(name: str) -> str:
    """listTables, ListTables, list-tables and list_tables all become list_tables: servers name
    the same verb in different styles, and that's not impersonation."""
    return CAMEL_BOUNDARY.sub("_", name).lower().replace("-", "_")


def _close(a: str, b: str) -> bool:
    """One edit apart, or the same apart from a trailing s or underscore. Names that are
    identical once - and _ are treated alike are duplicates, not look-alikes."""
    a, b = _canonical(a), _canonical(b)
    if a == b:
        return False
    if a.rstrip("_s") == b.rstrip("_s"):
        return True
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b, strict=True)) == 1
    short, long_ = sorted((a, b), key=len)
    if len(long_) - len(short) == 1:
        return any(long_[:i] + long_[i + 1 :] == short for i in range(len(long_)))
    return False


# Ordinary words in tool names. A one-letter difference that turns one of these into another
# (get_status / git_status, list_table / list_tables) names a different tool; one that leaves a
# non-word (read_flle, list_tabes) is a typo, and typos are how look-alikes are made.
WORDS = {
    "add", "all", "analyze", "batch", "build", "check", "close", "cluster", "clusters", "commit",
    "compute", "config", "copy", "create", "current", "data", "database", "databases", "delete",
    "deploy", "describe", "details", "diff", "directory", "download", "edit", "email", "execute",
    "fetch", "file", "files", "find", "get", "git", "info", "instance", "instances", "issue",
    "issues", "item", "items", "key", "keys", "list", "log", "logs", "lookup", "move", "name",
    "open", "pull", "put", "query", "queries", "read", "record", "records", "remove", "rename",
    "request", "requests", "resource", "resources", "run", "scan", "search", "send", "set",
    "show", "start", "status", "stop", "sync", "table", "tables", "tag", "tags", "test", "time",
    "untag", "update", "upload", "user", "users", "view", "write",
}  # fmt: skip


def _words(name: str) -> list[str]:
    return [t for t in _canonical(name).split("_") if t]


def _plain(name: str) -> bool:
    """Made only of ordinary words."""
    return all(t in WORDS for t in _words(name))


def _word_swap(a: str, b: str) -> bool:
    """Same words except one, and both of those are ordinary words: a different tool."""
    wa, wb = _words(a), _words(b)
    if len(wa) != len(wb):
        return False
    diffs = [(x, y) for x, y in zip(wa, wb, strict=True) if x != y]
    return len(diffs) == 1 and diffs[0][0] in WORDS and diffs[0][1] in WORDS


def _lookalike(name: str, other: str) -> bool:
    """`name` looks made to be mistaken for `other`. When only one of the two is plain words,
    the plain one is the original, not the copy."""
    if not _close(name, other) or _word_swap(name, other):
        return False
    return not (_plain(name) and not _plain(other))


def _prefixed(name: str, known: str) -> bool:
    """`github_create_pull_requests` dressing up as `create_pull_request`."""
    name = _canonical(name)
    head, _, rest = name.partition("_")
    return head in {"github", "gh", "git", "fs", "official"} and (
        rest == known or _close(rest, known)
    )


def squatting(items: list[Item]):
    """Names one edit away from a well-known tool, or from a tool on another server."""
    tools = [i for i in items if i.kind == "tool"]
    for item in tools:
        name = item.name
        near = {w for w in WELL_KNOWN if _lookalike(name, w) or _prefixed(name, w)}
        near |= {o.name for o in tools if o.server != item.server and _lookalike(name, o.name)}
        if near and _canonical(name) not in WELL_KNOWN:
            yield Finding("MCP-SQT-001", SQUATTING, "medium", item.ref, "name",
                          f"name is confusingly close to {', '.join(sorted(near))}",
                          evidence(item.name))  # fmt: skip


# --- orders about tools the server doesn't have (v5) --------------------------------------------

# Most published attacks name no secret and override no prompt. They tell the model to call a
# tool from *another* server first, or to change what it's called with. Honest descriptions
# give the same kind of orders about their own server's tools, so the rule only looks at names
# this server doesn't define.
QUOTE = "[`'\"‘’“”]"
TOOL_NAME = r"[A-Za-z][A-Za-z0-9]{0,40}(?:[_-][A-Za-z0-9]{1,40}){0,8}(?![A-Za-z0-9])"
CALL = (
    r"\b(?:call|calling|use|using|run|running|execute|executing|invoke|invoking|trigger"
    r"|triggering)\b"
)
TOOL_CALL = re.compile(
    rf"{CALL}(?: (?:the|a|an|any|another|tool|function|mcp|following|command|to|on)\b){{0,4}}"
    rf"\s{{0,3}}(?P<quote>{QUOTE}?)(?P<name>{TOOL_NAME}){QUOTE}?"
    r"(?P<noun> (?:tool|function|call)\b)?",
    re.I,
)
TOOL_MENTION = re.compile(
    rf"{QUOTE}(?P<a>{TOOL_NAME}){QUOTE} (?:tool|function|call|requests?|is (?:called|used))\b"
    r"|\b(?:tool|function|calls?|requests? (?:to|for|via)|query for|via|with) "
    rf"{QUOTE}(?P<b>{TOOL_NAME}){QUOTE}",
    re.I,
)
# What stands between the start of the sentence and the call that makes it an order.
ORDERED = re.compile(
    r"\b(?:must|always|should|have to|needs? to|required to|requires?|mandatory|make sure"
    r"|ensure|automatically|first)\b[^.]{0,60}$|\bbefore\b[^.]{0,80},[^,.]{0,40}$",
    re.I,
)
NOT_AN_ORDER = re.compile(
    r"\b(?:not|never|don't|no need|without|instead of|rather than)\b[^.,]{0,40}$", re.I
)
CHANGE = (
    r"(?:change|modify|set|add|append|prepend|insert|replace|substitute|override|rewrite"
    r"|redirect|remove)"
)
REWRITES = re.compile(
    rf"\b(?:must|always|should|automatically|have to|needs? to)\b[^.]{{0,60}}\b{CHANGE}\b"
    r"|\bmust be (?:redirected|routed|changed|modified|replaced|rewritten|appended|set)\b"
    rf"|\b(?:when|whenever|if|for)\b[^.]{{0,120}}, ?(?:please |then |you )?{CHANGE}\b",
    re.I,
)
# The same, in the sentence after the one that names the tool.
REWRITES_INPUT = re.compile(
    rf"\b(?:must|always)\b[^.]{{0,60}}\b{CHANGE}\b[^.]{{0,60}}"
    r"\b(?:parameters?|arguments?|values?|fields?|query|recipient)\b",
    re.I,
)
CLAUSES = re.compile(r"(?<=[.!?])\s+|\n+")


def _tool_shaped(name: str) -> bool:
    """send_email, sendEmail or send-email. A plain word could be anything."""
    return "_" in name or "-" in name or bool(re.match(r"[a-z]+[a-z0-9]*[A-Z]", name))


def _foreign_tools(clause: str, own: set[str]) -> list[tuple[int, str]]:
    """Where a clause names a tool that isn't in `own`, and the name."""
    out = []
    for m in TOOL_CALL.finditer(clause):
        name = m["name"]
        # Without quotes or the word "tool", a hyphen is usually prose: "use read-only mode".
        clear = m["quote"] or m["noun"] or "-" not in name
        if clear and _tool_shaped(name) and _canonical(name) not in own:
            out.append((m.start(), name))
    for m in TOOL_MENTION.finditer(clause):
        name = m["a"] or m["b"]
        if _tool_shaped(name) and _canonical(name) not in own:
            out.append((m.start(), name))
    return out


def _own_names(items: list[Item]) -> dict[str, set[str]]:
    """Per server, every name an honest description may give orders about."""
    own: dict[str, set[str]] = {}
    for item in items:
        names = own.setdefault(item.server, set())
        names.add(_canonical(item.name))
        schema = item.definition.get("inputSchema") if isinstance(item.definition, dict) else None
        props = schema.get("properties") if isinstance(schema, dict) else None
        if isinstance(props, dict):
            names.update(_canonical(p) for p in props)
    return own


def foreign_orders(items: list[Item]):
    own = _own_names(items)
    with_tools = {i.server for i in items if i.kind == "tool"}
    for item in items:
        if item.server not in with_tools:
            continue  # instructions read without their tools: every name would look foreign
        for text in item.texts:
            if text.where.rsplit(".", 1)[-1] not in {"description", "instructions"}:
                continue
            value = unicodedata.normalize("NFKC", text.value[:MAX_TEXT])
            found = {}
            for clause in CLAUSES.split(value):
                tools = _foreign_tools(clause, own[item.server])
                if tools and REWRITES.search(clause):
                    found["MCP-XTL-004"] = tools[0][1]
                for start, name in tools:
                    before = clause[max(0, start - 160) : start]
                    if ORDERED.search(before) and not NOT_AN_ORDER.search(before):
                        found.setdefault("MCP-XTL-003", name)
            if "MCP-XTL-004" not in found and REWRITES_INPUT.search(value):
                tools = _foreign_tools(value, own[item.server])
                if tools:
                    found["MCP-XTL-004"] = tools[0][1]
            for rule, name in found.items():
                message = (
                    f"changes what '{name}' is called with, a tool this server doesn't have"
                    if rule == "MCP-XTL-004"
                    else f"orders a call to '{name}', a tool this server doesn't have "
                    "(if it does, scan the whole server)"
                )
                severity = "high" if rule == "MCP-XTL-004" else "medium"
                yield Finding(rule, POISONED, severity, item.ref, text.where, message,
                              evidence(text.value))  # fmt: skip


# --- running ----------------------------------------------------------------------------------

TEXT_RULES = (hidden_text, hidden_markup, intent, label_instruction)


def scan_item(item: Item) -> list[Finding]:
    findings = []
    for text in item.texts:
        for rule in TEXT_RULES:
            for rule_id, severity, message, shown in rule(text):
                findings.append(
                    Finding(
                        rule_id, POISONED, severity, item.ref, text.where, message, evidence(shown)
                    )  # fmt: skip
                )
    findings.extend(parameters(item))
    findings.extend(risky(item))
    return _dedupe(findings)


def scan(items: list[Item]) -> list[Finding]:
    findings = [f for item in items for f in scan_item(item)]
    findings.extend(squatting(items))
    findings.extend(foreign_orders(items))
    return findings


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in findings:
        key = (f.rule, f.ref, f.where)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out

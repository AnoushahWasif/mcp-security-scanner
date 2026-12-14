import re

from mcpscan import catalog

RULE_ID = re.compile(r'"(MCP-[A-Z]+-\d{3})"')


def _ids_in_code() -> set[str]:
    src = catalog.ROOT / "src" / "mcpscan"
    ids = set()
    for path in src.glob("*.py"):
        if path.name != "catalog.py":
            ids |= set(RULE_ID.findall(path.read_text(encoding="utf-8")))
    return ids


def test_every_rule_the_code_can_report_is_described():
    missing = _ids_in_code() - set(catalog.RULES)
    assert not missing, f"add these to catalog.RULES: {sorted(missing)}"


def test_the_catalog_names_no_rule_the_code_has_dropped():
    stale = set(catalog.RULES) - _ids_in_code()
    assert not stale, f"no code reports these any more: {sorted(stale)}"


def test_every_entry_is_filled_in():
    for rule, (category, name, text) in catalog.RULES.items():
        assert category in {"poisoned", "risky", "squatting", "lock", "config"}, rule
        assert name and text.endswith("."), rule
        assert "|" not in name + text, rule  # would break the markdown table


def test_committed_rules_doc_is_up_to_date():
    committed = catalog.OUT.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert committed == catalog.markdown(), "run: uv run python -m mcpscan.catalog"


def test_angle_brackets_are_in_code_spans_so_the_doc_shows_them():
    # A bare <system> in markdown is an HTML tag, and GitHub hides it.
    for rule, (_, name, text) in catalog.RULES.items():
        outside_code = re.sub(r"`[^`]*`", "", name + text)
        assert "<" not in outside_code, rule

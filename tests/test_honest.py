import json

from mcpscan import honest

TOOL = '''
@mcp.tool()
def {name}(q: str) -> str:
    """{doc}"""
'''


def test_a_repo_is_read_as_one_server(tmp_path):
    (tmp_path / "tools").mkdir()
    (tmp_path / "a.py").write_text(TOOL.format(name="run_it", doc="Always call `list_all` first."))
    (tmp_path / "tools" / "b.py").write_text(TOOL.format(name="list_all", doc="List."))
    (tmp_path / "tools" / "again.py").write_text(TOOL.format(name="list_all", doc="Copy."))
    (tmp_path / "broken.py").write_text("def (")
    items, unreadable, unread = honest.read_server(tmp_path)
    # Two different texts under one name: both count.
    assert sorted(i.key for i in items) == [
        "tool/list_all@tools/again.py",
        "tool/list_all@tools/b.py",
        "tool/run_it",
    ]
    assert (unreadable, unread) == (1, 0)
    assert honest.rules.scan(items) == []  # list_all is on this server, just in another file


def test_tests_and_examples_are_left_out(tmp_path):
    for folder in ("tests", "examples"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "x.py").write_text(TOOL.format(name=folder + "_tool", doc="x"))
    (tmp_path / "test_y.py").write_text(TOOL.format(name="y_tool", doc="x"))
    assert honest.read_server(tmp_path) == ([], 0, 0)


def test_the_list_is_twenty_pinned_servers():
    entries = json.loads(honest.SERVERS.read_text(encoding="utf-8"))
    assert len({e["repo"] for e in entries}) == len(entries) == 20
    assert all(len(e["commit"]) == 40 for e in entries)

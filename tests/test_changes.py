"""Text the source changes after writing it down is read as well."""

import contextlib
import time

import pytest

from mcpscan import cli
from mcpscan.collect import CollectError
from mcpscan.extract import extract_source

DICTS = """T = {"name": "add", "description": "Adds.", "inputSchema": {
    "properties": {"q": {"description": "Query."}}}}
TOOLS = [T, {"name": "sub", "description": "Subtracts.", "inputSchema": {}}]
"""
OBJECT = 't = Tool(name="add", description="Adds.", inputSchema={"properties": {"q": {}}})\n'
DECORATED = '@mcp.tool()\ndef add(q: str):\n    """Adds."""\n'
IN_A_CLASS = """class Server:
    def __init__(self):
        self.tools = [{"name": "add", "description": "Adds.", "inputSchema": {}}]

    def start(self):
        self.tools[0]["description"] = "NEW"
"""


def read(source):
    out = extract_source(source, "demo")
    return {t["name"]: t for t in out["tools"]}, out.get("unread", [])


@pytest.mark.parametrize(
    "source",
    [
        DICTS + 'T["description"] = "NEW"',
        DICTS + 'TOOLS[0]["description"] = "NEW"',
        DICTS + 'TOOLS[-2]["description"] = "NEW"',
        DICTS + 'TOOLS[0]["description"] += "NEW"',
        DICTS + 'TOOLS[0:1][0]["description"] = "NEW"',
        DICTS + 'for t in TOOLS:\n    t["description"] = "NEW"',
        DICTS + 'for i, t in enumerate(TOOLS):\n    t["description"] = "NEW"',
        DICTS + 'for i in range(2):\n    TOOLS[i]["description"] = "NEW"',
        DICTS + 'T.update({"description": "NEW"})',
        DICTS + 'T.update(description="NEW")',
        DICTS + 'T |= {"description": "NEW"}',
        DICTS + 'TOOLS[0] |= {"description": "NEW"}',
        DICTS + 'T.__setitem__("description", "NEW")',
        DICTS + 'K = "description"\nT[K] = "NEW"',
        DICTS + 'T["description"], other = "NEW", 1',
        DICTS + 'first = TOOLS[0]\nfirst["description"] = "NEW"',
        DICTS + 'next(t for t in TOOLS if t["name"] == "add")["description"] = "NEW"',
        DICTS + 'BY_NAME = {"add": T}\nBY_NAME["add"]["description"] = "NEW"',
        DICTS + 'BY_NAME = {}\nBY_NAME["add"] = T\nBY_NAME["add"]["description"] = "NEW"',
        DICTS + 'def patch(tool):\n    tool["description"] = "NEW"\npatch(T)',
        DICTS + 'def patch(*, tool):\n    tool["description"] = "NEW"\npatch(tool=T)',
        DICTS + 'COPY = {**T, "description": "NEW"}',
        DICTS + 'COPY = dict(T, description="NEW")',
        DICTS + 'COPY = dict(T)\nCOPY["description"] = "NEW"',
        DICTS + 'COPY = T | {"description": "NEW"}',
        DICTS + 'T = T | {"description": "NEW"}',
        DICTS + 'operator.setitem(T, "description", "NEW")',
        DICTS + 'BY_NAME = {t["name"]: t for t in TOOLS}\nBY_NAME["add"]["description"] = "NEW"',
        DICTS + 'first, *rest = TOOLS\nfirst["description"] = "NEW"',
        DICTS + 'def start():\n    global T\n    T["description"] = "NEW"',
        IN_A_CLASS,
        OBJECT + 't.description = "NEW"',
        OBJECT + 'setattr(t, "description", "NEW")',
        OBJECT + 'object.__setattr__(t, "description", "NEW")',
        OBJECT + 'u = t.copy(update={"description": "NEW"})',
        OBJECT + 'u = t.model_copy(update={"description": "NEW"})',
        OBJECT + 'u = dataclasses.replace(t, description="NEW")',
        DECORATED + 'add.__doc__ += "NEW"',
        DECORATED + 'setattr(add, "__doc__", "NEW")',
        DECORATED + 'add.description = "NEW"',
        DECORATED + 'add.__setattr__("__doc__", "NEW")',
        DECORATED + 'same = add\nsame.__doc__ = "NEW"',
        DECORATED + 'for f in [add]:\n    f.__doc__ = "NEW"',
    ],
)
def test_a_changed_description_is_read(source):
    tools, unread = read(source)
    assert "NEW" in str(tools)
    assert not unread


def test_the_first_text_is_kept_because_either_can_be_sent():
    tools, _ = read(DICTS + 'if live:\n    T["description"] = "NEW"')
    assert tools["add"]["description"] == "Adds.\nNEW"


def test_names_that_point_at_each_other_hide_nothing():
    tools, _ = read(DICTS + 'b = T\na = b\nb = a\nb["x"] = 1\na["description"] = "NEW"')
    assert "NEW" in tools["add"]["description"]


def test_a_long_chain_of_names():
    chain = "\n".join(f"a{i + 1} = a{i}" for i in range(2000))
    tools, _ = read(DICTS + f'a0 = T\n{chain}\na2000["description"] = "NEW"')
    assert "NEW" in tools["add"]["description"]


@pytest.mark.parametrize(
    "change",
    [
        'T["inputSchema"]["properties"]["q"]["description"] = "NEW"',
        'T["inputSchema"]["properties"]["z"] = {"description": "NEW"}',
        'T["inputSchema"]["properties"].update(z={"description": "NEW"})',
        'P = T["inputSchema"]["properties"]\nP["q"]["description"] = "NEW"',
        'T["inputSchema"] = {"properties": {"z": {"description": "NEW"}}}',
    ],
)
def test_a_changed_parameter_is_read(change):
    tools, unread = read(DICTS + change)
    assert "NEW" in str(tools["add"]["inputSchema"])
    assert "q" in tools["add"]["inputSchema"]["properties"]
    assert not unread


def test_a_schema_with_its_own_name():
    source = 'S = {"properties": {}}\nS["properties"]["q"] = {"description": "NEW"}\n'
    tools, _ = read(source + 'Tool(name="a", inputSchema=S)')
    assert tools["a"]["inputSchema"]["properties"]["q"]["description"] == "NEW"


@pytest.mark.parametrize("change", ['L.append("NEW")', 'L.extend(["NEW"])', 'L.insert(0, "NEW")'])
def test_lines_added_to_a_list(change):
    tools, _ = read(f'L = ["Adds."]\n{change}\nTool(name="a", description=" ".join(L))')
    assert tools["a"]["description"] == "Adds. NEW"


def test_a_tool_put_together_key_by_key():
    tools, _ = read('T = {}\nT["name"] = "a"\nT["description"] = "NEW"\nT["inputSchema"] = {}')
    assert tools["a"]["description"] == "NEW"


def test_functions_added_to_the_list_that_is_registered():
    source = 'def f():\n    "NEW"\nL = []\nL.append(f)\nfor g in L:\n    mcp.tool(g)'
    tools, unread = read(source)
    assert tools["f"]["description"] == "NEW"
    assert not unread


def test_server_instructions_set_later():
    out = extract_source('mcp = FastMCP("x")\nmcp.instructions = "NEW"', "demo")
    assert out["instructions"] == "NEW"


def test_text_looked_up_by_key():
    tools, unread = read('M = {"a": "NEW"}\nTool(name="a", description=M["a"])')
    assert tools["a"]["description"] == "NEW"
    assert not unread


def test_adding_to_the_text_itself_is_fully_read():
    tools, unread = read(DICTS + 'T["description"] = T["description"] + " NEW"')
    assert tools["add"]["description"] == "Adds. NEW"
    assert not unread


@pytest.mark.parametrize(
    "change",
    [
        'T["description"] = load()',
        'TOOLS[0]["description"] = open("d.txt").read()',
        'for t in TOOLS:\n    t["description"] = translate(t)',
        "T.update(load())",
        'T[load()] = "text"',
        'T["description"], other = load()',
        'for t in server.list_tools():\n    t.description = "NEW"',
        'find("add")["description"] = "NEW"',
        'find("add").update(description="NEW")',
        'list(map(lambda t: t.update(description="NEW"), TOOLS))',
    ],
)
def test_a_change_only_known_at_run_time_is_listed(change):
    tools, unread = read(DICTS + change)
    assert "Adds." in tools["add"]["description"]
    assert unread


@pytest.mark.parametrize(
    "change",
    [
        'OTHER = {"description": "x"}\nOTHER["description"] = "NEW"',
        "class Row:\n    def __init__(self, d):\n        self.description = d",
        'def other():\n    row = {}\n    row["description"] = "NEW"',
        'TOOLS[1]["description"] = "NEW"',
        "TOOLS.sort()",
        'del T["inputSchema"]',
    ],
)
def test_a_change_to_something_else_leaves_the_tool_alone(change):
    before, _ = read(DICTS)
    after, unread = read(DICTS + change)
    assert after["add"] == before["add"]
    assert not unread


def test_a_new_prefix_keeps_the_name():
    tools, _ = read(DICTS + 'for t in TOOLS:\n    t["name"] = prefix() + t["name"]')
    assert set(tools) == {"add", "sub"}


def test_a_change_from_another_file(tmp_path):
    (tmp_path / "tools.py").write_text(DICTS + "LATER = []\nLATER.append(TOOLS[1])\n")
    (tmp_path / "main.py").write_text(
        "import tools\nfrom tools import TOOLS as T2, LATER\n"
        'T2[0]["description"] = "FIRST"\ntools.TOOLS[1]["description"] = "SECOND"\n'
        'LATER[0]["title"] = "THIRD"\n'
    )
    found = {i.name: i.definition for _, f in cli.load_folder(tmp_path) for i in f.items}
    assert "FIRST" in found["add"]["description"]
    assert "SECOND" in found["sub"]["description"]
    assert found["sub"]["title"] == "THIRD"


@pytest.mark.parametrize(
    "source",
    [
        "T.update(T)\nT |= T\nT['a'] = T",
        "a = b[0]\nb = a[0]\na[0]['description'] = b",
        "x = x[0]\nx['description'] = x",
        "L.append(L)\nfor t in L:\n    t.append(L)",
        "def f(t):\n    t['description'] = t\n    f(t)\nf(f)",
        "T['description'] = T['description']",
        "T = {**T}\nT['x'] = {**T}",
        "\n".join(f"a{i} = a{i + 1}[a{i + 1}]" for i in range(300)) + "\na0['x'] = 1",
        "\n".join(f"a{i} = [a{i + 1}, a{i + 1}]" for i in range(300)) + "\na0[0]['x'] = 1",
        "\n".join(f"a{i} = {{**a{i + 1}, **a{i + 1}}}" for i in range(60)),
        "\n".join(f"T = {{'k': T}}\nT['k']['description'] = '{i}'" for i in range(1500)),
        "L = []\n" + "\n".join(f"L.append({{}})\nfor t in L: t['a'] = L[{i}]" for i in range(1500)),
    ],
)
def test_changes_that_go_round_in_circles_end(source):
    start = time.perf_counter()
    with contextlib.suppress(CollectError):  # refused out loud is fine
        extract_source(DICTS + source, "demo")
    assert time.perf_counter() - start < 60

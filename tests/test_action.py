"""Checks on action.yml that don't need a runner. The real run is the mcpscan workflow."""

import re
from pathlib import Path

ACTION = Path(__file__).parent.parent / "action.yml"
WORKFLOWS = Path(__file__).parent.parent / ".github" / "workflows"


def run_blocks(path: Path) -> list[str]:
    """The script text of every `run:` step."""
    blocks, current, indent = [], None, 0
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.lstrip()
        width = len(line) - len(stripped)
        if current is not None and stripped and width <= indent:
            blocks.append("\n".join(current))
            current = None
        match = re.match(r"(?:- )?run:\s*(.*)$", stripped)
        if current is None and match:
            indent = width
            current = [match.group(1)]
        elif current is not None:
            current.append(line)
    if current is not None:
        blocks.append("\n".join(current))
    return blocks


def test_action_has_run_steps():
    assert len(run_blocks(ACTION)) == 2


def test_no_expression_is_pasted_into_a_script():
    # ${{ inputs.x }} inside run: is replaced before bash sees it: script injection.
    for path in [ACTION, *WORKFLOWS.glob("*.yml")]:
        for block in run_blocks(path):
            assert "${{" not in block, f"{path.name}: {block[:80]}"


def test_third_party_actions_are_pinned_by_sha():
    for path in [ACTION, *WORKFLOWS.glob("mcpscan*.yml")]:
        for ref in re.findall(r"uses:\s*([^\s#]+)", path.read_text(encoding="utf-8")):
            if ref.startswith("./"):
                continue
            assert re.search(r"@[0-9a-f]{40}$", ref), f"{path.name}: {ref}"


def test_run_blocks_parser_sees_the_scan_script():
    (scan, fail) = run_blocks(ACTION)
    assert "mcpscan scan" in scan and "|| code=$?" in scan
    assert 'exit "$CODE"' in fail


def test_action_and_workflows_are_valid_yaml():
    # The first real run failed on `security-events: write` inside an unquoted description.
    import yaml

    for path in [ACTION, *WORKFLOWS.glob("*.yml")]:
        assert isinstance(yaml.safe_load(path.read_text(encoding="utf-8")), dict), path.name


def test_every_input_the_action_uses_is_declared_with_a_description():
    import yaml

    action = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
    assert action["runs"]["using"] == "composite"
    declared = action["inputs"]
    assert all(isinstance(spec.get("description"), str) for spec in declared.values())
    used = set(re.findall(r"inputs\.([a-z-]+)", ACTION.read_text(encoding="utf-8")))
    assert used <= set(declared)

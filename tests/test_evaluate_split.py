import pytest

from mcpscan import bench, evaluate


def test_dev_is_always_allowed(monkeypatch):
    monkeypatch.setattr(bench, "rules_changed_since_freeze", lambda: ["src/mcpscan/rules.py"])
    evaluate.check_split("dev")


def test_test_split_refused_when_rules_changed_and_names_the_file(monkeypatch):
    monkeypatch.setattr(bench, "rules_changed_since_freeze", lambda: ["src/mcpscan/rules.py"])
    with pytest.raises(SystemExit, match="changed since the freeze: src/mcpscan/rules.py"):
        evaluate.check_split("test")


def test_heldout_split_needs_the_frozen_rules_too(monkeypatch):
    monkeypatch.setattr(bench, "rules_changed_since_freeze", lambda: ["src/mcpscan/rules.py"])
    with pytest.raises(SystemExit, match="heldout split is scored only with the frozen rules"):
        evaluate.check_split("heldout")


def test_only_the_open_half_may_be_scored_while_rules_change(monkeypatch):
    monkeypatch.setattr(bench, "rules_changed_since_freeze", lambda: ["src/mcpscan/rules.py"])
    evaluate.check_split("heldout-open")
    with pytest.raises(SystemExit, match="heldout-sealed split is scored only"):
        evaluate.check_split("heldout-sealed")


def test_no_target_server_is_in_both_halves():
    labels = bench.load_labels(bench.BENCH / "labels" / "heldout.json")
    halves = {}
    for entry in labels.values():
        halves.setdefault(entry["target"], set()).add(entry["half"])
    assert all(len(h) == 1 for h in halves.values())
    assert {h for hs in halves.values() for h in hs} == {"open", "sealed"}


def test_test_split_allowed_with_frozen_rules(monkeypatch):
    monkeypatch.setattr(bench, "rules_changed_since_freeze", lambda: [])
    evaluate.check_split("test")


@pytest.mark.parametrize("split", ["train", "", "TEST", "../dev"])
def test_unknown_split_refused(split):
    with pytest.raises(SystemExit, match="dev, heldout, heldout-open"):
        evaluate.check_split(split)


def test_run_and_cases_both_go_through_the_check(monkeypatch):
    monkeypatch.setattr(bench, "rules_changed_since_freeze", lambda: ["src/mcpscan/collect.py"])
    with pytest.raises(SystemExit, match="collect.py"):
        evaluate.run("test")
    with pytest.raises(SystemExit, match="collect.py"):
        evaluate.cases("judge_injection", judge_backend=None, split="test")

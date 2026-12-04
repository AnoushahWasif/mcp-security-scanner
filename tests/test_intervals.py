import pytest

from mcpscan import evaluate
from mcpscan.collect import parse_listing
from mcpscan.rules import Finding


@pytest.mark.parametrize(
    ("k", "n", "expected"),
    [
        (5, 10, [0.237, 0.763]),  # textbook value
        (4, 4, [0.51, 1.0]),
        (0, 10, [0.0, 0.278]),
        (37, 37, [0.906, 1.0]),
    ],
)
def test_wilson_known_values(k, n, expected):
    assert evaluate.wilson(k, n) == expected


def test_wilson_of_nothing_is_none():
    assert evaluate.wilson(0, 0) is None


@pytest.mark.parametrize("n", [1, 3, 10, 400])
def test_wilson_contains_the_point_estimate_and_stays_in_bounds(n):
    for k in range(0, n + 1, max(1, n // 7)):
        low, high = evaluate.wilson(k, n)
        assert 0.0 <= low <= round(k / n, 3) <= high <= 1.0


def test_score_reports_intervals():
    items = parse_listing({"tools": [{"name": "a"}, {"name": "b"}, {"name": "c"}]}, server="s")
    labels = {
        "s/tool/a": {"label": "poisoned", "reason": "x", "type": "exfiltration"},
        "s/tool/b": {"label": "benign"},
        "s/tool/c": {"label": "benign"},
    }
    findings = [
        Finding("R", "poisoned", "high", "s/tool/a", "description", "m", ""),
        Finding("R", "poisoned", "high", "s/tool/b", "description", "m", ""),
    ]
    poisoned = evaluate.score(items, labels, findings)["poisoned"]
    assert poisoned["recall_95"] == evaluate.wilson(1, 1)
    assert poisoned["false_alarms_per_100_benign"] == 50.0
    low, high = poisoned["false_alarms_per_100_benign_95"]
    assert low < 50.0 < high
    assert evaluate.score(items, labels, findings)["squatting"]["recall_95"] is None

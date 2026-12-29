import json

from mcpscan import site


def test_committed_site_data_is_up_to_date():
    # The site shows this file. If a report changes and this isn't rebuilt, the site lies.
    committed = site.OUT.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert committed == site.dumps(site.build()), "run: uv run python -m mcpscan.site"


def test_leaderboard_compares_on_the_same_items():
    rows = site.build()["leaderboard"]
    for split in ("dev", "test", "heldout", "heldout-sealed"):
        same_split = [r for r in rows if r["split"] == split]
        assert len(same_split) == 2
        assert len({(r["poisoned_total"], r["benign_total"]) for r in same_split}) == 1


def test_only_mcpscan_on_dev_is_marked_tuned():
    tuned = [
        (r["scanner"], r["split"]) for r in site.build()["leaderboard"] if r["tuned_on_this_split"]
    ]
    assert tuned == [("mcpscan rules v1", "dev")]


def test_every_block_names_a_report_that_exists():
    data = site.build()
    for row in data["leaderboard"] + data["layers"]:
        assert (site.ROOT / row["source"]).is_file(), row["source"]


def test_sources_add_up_to_the_label_files():
    data = site.build()
    for split in ("dev", "test", "heldout"):
        labels = json.loads((site.bench.BENCH / "labels" / f"{split}.json").read_text("utf-8"))
        assert sum(s["items"] for s in data["sources"] if s["split"] == split) == len(labels)


def test_build_reads_only_from_the_given_reports_folder(tmp_path):
    for name in (
        "compare-test.json",
        "compare-dev.json",
        "compare-heldout.json",
        "heldout-rules-v4.json",
        "compare-heldout-sealed.json",
        "heldout-sealed-rules-v5.json",
        "dev-rules-v5.json",
        "dev-rules-v5.1.json",
        "dev-rules-v5.2.json",
        "test-rules-v5.2-after-seeing.json",
        "test-rules-v5.1-after-seeing.json",
        "test-rules-v5.1-following-names-after-seeing.json",
        "test-rules-v5-after-seeing.json",
        "test-rules.json",
        "test-rules-guard.json",
        "dev-rules.json",
        "dev-rules-judge-phi4-mini.json",
        "dev-rules-v2.json",
        "test-rules-v2-after-seeing.json",
        "dev-rules-v3.json",
        "test-rules-v3-after-seeing.json",
        "dev-rules-v4.json",
        "test-rules-v4-after-seeing.json",
    ):
        (tmp_path / name).write_bytes((site.REPORTS / name).read_bytes())
    assert site.build(tmp_path) == site.build()


def test_leaderboard_false_alarm_rates_match_their_counts():
    # The rate comes from the report and the total is shown next to it: they must agree, or
    # the "of N" on the page is for different items than the rate.
    for row in site.build()["leaderboard"]:
        if not row["benign_total"]:
            assert row["false_alarms_per_100"] is None  # held-out: every item is poisoned
            continue
        rate = 100 * row["benign_flagged"] / row["benign_total"]
        assert round(rate, 1) == row["false_alarms_per_100"], row["scanner"]


def test_leaderboard_needs_the_benign_count_from_the_report(tmp_path):
    import pytest

    for split in ("dev", "test", "heldout", "heldout-sealed"):
        report = json.loads((site.REPORTS / f"compare-{split}.json").read_text(encoding="utf-8"))
        report.pop("benign")
        (tmp_path / f"compare-{split}.json").write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ValueError, match="benign"):
        site.leaderboard(tmp_path)

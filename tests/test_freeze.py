import json

from mcpscan import bench


def fake_repo(tmp_path, newline=b"\n"):
    for name in bench.RULES_FILES:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(newline.join([b"RULES = 1", b"def scan(): ...", b""]))
    return tmp_path


def freeze(root, path):
    path.write_text(json.dumps({"files": bench.rules_fingerprint(root)}))


def test_unchanged_files_match_the_freeze(tmp_path):
    root = fake_repo(tmp_path)
    record = tmp_path / "freeze.json"
    freeze(root, record)
    assert bench.rules_changed_since_freeze(record, root) == []


def test_windows_line_endings_hash_the_same(tmp_path):
    lf = bench.rules_fingerprint(fake_repo(tmp_path / "lf"))
    crlf = bench.rules_fingerprint(fake_repo(tmp_path / "crlf", newline=b"\r\n"))
    assert lf == crlf


def test_an_edited_rules_file_is_named(tmp_path):
    root = fake_repo(tmp_path)
    record = tmp_path / "freeze.json"
    freeze(root, record)
    with (root / "src/mcpscan/rules.py").open("ab") as handle:
        handle.write(b"EXTRA = True\n")
    assert bench.rules_changed_since_freeze(record, root) == ["src/mcpscan/rules.py"]


def test_no_freeze_means_nothing_is_frozen(tmp_path):
    root = fake_repo(tmp_path)
    assert bench.rules_changed_since_freeze(tmp_path / "missing.json", root) == list(
        bench.RULES_FILES
    )


def test_a_freeze_missing_a_file_counts_that_file_as_changed(tmp_path):
    root = fake_repo(tmp_path)
    record = tmp_path / "freeze.json"
    fingerprint = bench.rules_fingerprint(root)
    del fingerprint["src/mcpscan/extract.py"]
    record.write_text(json.dumps({"files": fingerprint}))
    assert bench.rules_changed_since_freeze(record, root) == ["src/mcpscan/extract.py"]


def test_committed_freeze_matches_the_rules():
    # Editing the rules after the test split is labelled would quietly tune them on it.
    # If this fails, the change needs a new freeze and a note in the README results.
    assert bench.rules_changed_since_freeze() == []

import json
import os
import pathlib
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import build  # noqa: E402


def test_all_detections_are_valid():
    assert build.validate(build.load()) == []


def test_validator_catches_bad_rules(tmp_path):
    bad = {"id": "DET-1", "name": "x", "technique": "T99", "tactic": "hacking", "severity": "urgent",
           "search": "search * | delete", "false_positives": [], "response": "isolate"}
    p = tmp_path / "wrong_name.yml"
    errs = build.validate([(p, bad)])
    text = "\n".join(errs)
    for expected in ["id 'DET-1'", "not an ATT&CK ID", "not an ATT&CK tactic", "severity must be",
                     "explicit index=", "| delete", "'false_positives' must be", "'response' must be",
                     "missing 'data_source'", "file name must start"]:
        assert expected in text, expected


def test_generated_artifacts_are_up_to_date():
    dets = [d for _, d in build.load()]
    root = pathlib.Path(build.ROOT)
    assert (root / "docs" / "coverage.md").read_text() == build.coverage_md(dets), "run scripts/build.py"
    layer = json.loads((root / "docs" / "attack_layer.json").read_text())
    assert layer == build.navigator_layer(dets), "run scripts/build.py"

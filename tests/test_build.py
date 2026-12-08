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


def _good_rule():
    return {"id": "DET-099", "name": "x", "technique": "T1059.001", "technique_name": "PowerShell",
            "tactic": "execution", "severity": "high", "data_source": "Sysmon", "description": "x",
            "search": "index=sysmon EventCode=1", "false_positives": ["admin scripts"],
            "response": ["isolate"], "test": "lab"}


def test_a_well_formed_rule_passes(tmp_path):
    assert build.validate([(tmp_path / "det-099_example.yml", _good_rule())]) == []


def test_duplicate_ids_are_rejected(tmp_path):
    rule = _good_rule()
    errs = build.validate([(tmp_path / "det-099_a.yml", rule), (tmp_path / "det-099_b.yml", dict(rule))])
    assert any("duplicate id DET-099" in e for e in errs)


def test_search_must_not_start_with_wildcard_index(tmp_path):
    rule = _good_rule() | {"search": "sourcetype=sysmon EventCode=1"}
    errs = build.validate([(tmp_path / "det-099_example.yml", rule)])
    assert any("explicit index=" in e for e in errs)


def test_sub_technique_format_is_accepted_and_bad_suffix_rejected(tmp_path):
    ok = build.validate([(tmp_path / "det-099_example.yml", _good_rule() | {"technique": "T1003"})])
    bad = build.validate([(tmp_path / "det-099_example.yml", _good_rule() | {"technique": "T1003.1"})])
    assert ok == [] and any("not an ATT&CK ID" in e for e in bad)


def test_every_detection_has_a_runbook_and_a_test_method():
    for _, d in build.load():
        assert len(d["response"]) >= 2, d["id"]
        assert d["test"].strip(), d["id"]


def test_layer_scores_follow_severity():
    dets = [d for _, d in build.load()]
    layer = build.navigator_layer(dets)
    by_id = {t["comment"].split(":")[0]: t["score"] for t in layer["techniques"]}
    for d in dets:
        assert by_id[d["id"]] == build.SEVERITIES[d["severity"]]

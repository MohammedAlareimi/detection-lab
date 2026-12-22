"""Checks on the ATT&CK Navigator layer generated from the detections."""

import json

from lab import navigator, validate


def _layer():
    return json.loads(navigator.OUTPUT.read_text(encoding="utf-8"))


def test_layer_file_is_up_to_date():
    assert navigator.is_up_to_date(), "run: python -m lab rules build"


def test_every_detection_technique_is_in_the_layer_with_its_count():
    expected: dict[str, list[str]] = {}
    for path in validate.find_detection_files():
        doc = validate.load_yaml(path)
        if doc.get("status") == "rejected":
            continue
        for t in doc["attack"]["techniques"]:
            expected.setdefault(t, []).append(doc["id"])
    scored = {t["techniqueID"]: t for t in _layer()["techniques"] if "score" in t}
    assert set(scored) == set(expected)
    for technique, ids in expected.items():
        assert scored[technique]["score"] == len(ids)
        assert [link["label"] for link in scored[technique]["links"]] == sorted(ids)


def test_parents_of_covered_subtechniques_are_expanded():
    techniques = {t["techniqueID"]: t for t in _layer()["techniques"]}
    for tid in list(techniques):
        if "." in tid:
            parent = techniques.get(tid.split(".")[0])
            assert parent is not None and (parent.get("showSubtechniques") or "score" in parent), tid


def test_layer_has_the_fields_navigator_needs():
    layer = _layer()
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["layer"] == "4.5"
    assert layer["name"] and layer["techniques"]

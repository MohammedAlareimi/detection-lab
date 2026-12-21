"""Checks on the SOAR triage playbook: its definition and the notes it adds to incidents."""

import json
import re

from lab import sentinel, validate

WORKFLOW = validate.REPO_ROOT / "infra" / "sentinel" / "playbooks" / "triage.workflow.json"


def _workflow():
    return json.loads(WORKFLOW.read_text(encoding="utf-8"))


def _all_actions(actions):
    """Every action in the definition, including those inside If branches."""
    for name, action in actions.items():
        yield name, action, actions
        for branch in (action.get("actions") or {}, (action.get("else") or {}).get("actions") or {}):
            yield from _all_actions(branch)


def test_every_incident_title_maps_to_a_triage_note():
    """The playbook takes the first word of the incident title as the detection ID."""
    triage = sentinel.build_triage()
    for rule in sentinel.build_rules():
        detection_id = rule["displayName"].split(" ")[0]
        assert detection_id in triage, f"no triage note for {detection_id}"


def test_triage_notes_have_steps_labels_and_a_link():
    for detection_id, note in sentinel.build_triage().items():
        assert note["message"].count("<li>") >= 2, detection_id
        assert "detection-lab/blob/main/detections/" in note["message"], detection_id
        names = [label["labelName"] for label in note["labels"]]
        assert "auto-triaged" in names, detection_id
        assert any(re.fullmatch(r"T\d{4}(\.\d{3})?", n) for n in names), detection_id


def test_run_after_only_points_at_sibling_actions():
    for name, action, siblings in _all_actions(_workflow()["actions"]):
        for previous in action.get("runAfter", {}):
            assert previous in siblings, f"{name} runs after unknown action {previous}"


def test_definition_only_uses_declared_parameters():
    workflow = _workflow()
    used = set(re.findall(r"parameters\('([^']+)'\)", json.dumps(workflow)))
    assert used <= set(workflow["parameters"]), used - set(workflow["parameters"])


def test_api_calls_use_the_managed_identity():
    for name, action, _ in _all_actions(_workflow()["actions"]):
        if action["type"] == "Http":
            auth = action["inputs"]["authentication"]
            assert auth == {"type": "ManagedServiceIdentity", "audience": "https://management.azure.com"}, name


def test_response_steps_reads_numbered_list(tmp_path):
    readme = tmp_path / "README.md"
    readme.write_text("## Priority\n1. not this\n\n## Response\n1. First `thing`.\n2. Second,\n   wrapped.\n\n## Additional resources\n- x\n")
    assert sentinel.response_steps(readme) == ["First `thing`.", "Second, wrapped."]

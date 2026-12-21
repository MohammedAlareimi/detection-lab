"""Every Sigma file must load in pySigma, the reference Sigma library.

This catches broken YAML, unknown modifiers and invalid regular expressions,
which would make the rule unusable in any Sigma converter.
"""

import pytest
from sigma.collection import SigmaCollection

from lab import validate

SIGMA_FILES = sorted(validate.DETECTIONS_DIR.glob("*/sigma.yml"))


@pytest.mark.parametrize("path", SIGMA_FILES, ids=lambda p: p.parent.name)
def test_sigma_file_loads(path):
    collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
    assert collection.rules, f"{path} holds no rules"
    for rule in collection.rules:
        assert rule.title, f"{path}: rule without a title"
        # Correlation rules (like the password spray count) refer to other rules
        # instead of having a log source of their own.
        assert getattr(rule, "logsource", None) or getattr(rule, "rules", None), f"{path}: {rule.title}"

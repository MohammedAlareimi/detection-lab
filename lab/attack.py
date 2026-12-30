"""ATT&CK reference data for the techniques in scope.

Kept small on purpose: only the techniques this lab covers. Each technique maps to
the tactics it belongs to in ATT&CK Enterprise, so the validator can catch a rule
tagged with a technique and a tactic that don't go together.
"""

TECHNIQUE_TACTICS: dict[str, set[str]] = {
    "T1003.001": {"CredentialAccess"},
    "T1059.001": {"Execution"},
    "T1053.005": {"Execution", "Persistence", "PrivilegeEscalation"},
    "T1547.001": {"Persistence", "PrivilegeEscalation"},
    "T1547.004": {"Persistence", "PrivilegeEscalation"},
    "T1110": {"CredentialAccess"},
    "T1110.001": {"CredentialAccess"},
    "T1110.003": {"CredentialAccess"},
    "T1136": {"Persistence"},
    "T1136.001": {"Persistence"},
    "T1136.002": {"Persistence"},
    "T1021.002": {"LateralMovement"},
    "T1098": {"Persistence", "PrivilegeEscalation"},
    "T1098.007": {"Persistence", "PrivilegeEscalation"},
    "T1685.002": {"DefenseImpairment"},  # ATT&CK v19; revoked T1562.008 (Defense Evasion)
}

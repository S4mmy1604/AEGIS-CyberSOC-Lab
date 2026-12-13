"""Versioned rule metadata; ATT&CK labels describe behavior, not proof of intrusion."""

RULES = {
    "WIN-PS-001": {"title": "PowerShell with combined suspicious indicators", "score": 40, "kind": "single"},
    "WIN-LOG-001": {"title": "Windows event-log clearing command", "score": 75, "kind": "single"},
    "WIN-RECOVERY-001": {"title": "Windows recovery deletion/disable command", "score": 80, "kind": "single"},
    "WIN-PROC-001": {"title": "Office parent spawning a shell with a suspicious payload", "score": 60, "kind": "single"},
    "LIN-AUTH-001": {"title": "Linux authentication failure observation", "score": 5, "kind": "single"},
    "LIN-AUTH-002": {"title": "Repeated Linux authentication failure records", "score": 45, "kind": "sequence", "threshold": 5, "window_seconds": 300},
    "LIN-SUDO-001": {"title": "Privileged sudo command with a high-risk operation", "score": 65, "kind": "single"},
    "LIN-SSH-001": {"title": "Successful SSH matching explicit source/account policy", "score": 45, "kind": "single"},
    "CORR-AUTH-001": {"title": "Authentication failures followed by SSH success", "score": 70, "kind": "correlation", "threshold": 3, "window_seconds": 300},
    "CORR-ENDPOINT-001": {"title": "Distinct suspicious behaviors on one endpoint/account", "score": 60, "kind": "correlation", "window_seconds": 600},
    "CORR-ACCOUNT-001": {"title": "Suspicious account activity across distinct endpoints", "score": 60, "kind": "correlation", "window_seconds": 900},
}

ATTACK_RELEASE = "Enterprise v19.0"
ATTACK_REVIEW_DATE = "2026-12-13"
LEGACY_ATTACK_IDS = {"T1070.001": "T1685.005", "T1562.001": "T1685"}

ATTACK = {
    "T1059.001": "PowerShell", "T1059.003": "Windows Command Shell",
    "T1059.004": "Unix Shell", "T1685.005": "Clear Windows Event Logs",
    "T1490": "Inhibit System Recovery", "T1110.001": "Password Guessing",
    "T1021.004": "SSH", "T1685.004": "Disable or Modify Linux Audit System Log",
    "T1548.001": "Setuid and Setgid",
}

RULE_TECHNIQUES = {
    "WIN-PS-001": ["T1059.001"], "WIN-LOG-001": ["T1685.005"],
    "WIN-RECOVERY-001": ["T1490"], "WIN-PROC-001": ["T1059.001", "T1059.003"],
    "LIN-AUTH-001": [], "LIN-AUTH-002": ["T1110.001"],
    "LIN-SUDO-001": ["T1059.004", "T1685.004", "T1548.001"],
    "LIN-SSH-001": ["T1021.004"], "CORR-AUTH-001": ["T1110.001", "T1021.004"],
    "CORR-ENDPOINT-001": sorted(ATTACK), "CORR-ACCOUNT-001": sorted(ATTACK),
}
for rule_id, techniques in RULE_TECHNIQUES.items():
    RULES[rule_id]["possible_techniques"] = techniques

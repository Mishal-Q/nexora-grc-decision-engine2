"""
engine/attack_engine.py — Combines individual findings into breach-chain
narratives. This demonstrates systems thinking: the ability to see risk
combinations, not just isolated findings.

Each chain definition lists the rule_ids that must ALL be present for the
chain to fire, plus a narrative explaining how an attacker would exploit
the combination end-to-end.
"""

ATTACK_CHAINS = [
    {
        "chain_id": "CHAIN-001",
        "name": "External exposure to undetected data breach",
        "requires": {"CLOUD-STORAGE-001", "LOG-001"},
        "narrative": (
            "An attacker discovers the publicly accessible storage bucket "
            "(CLOUD-STORAGE-001) through routine internet scanning. Because "
            "logging is disabled entirely (LOG-001), the access, download, or "
            "deletion of data leaves no audit trail. The breach may go "
            "undetected for weeks or months, extending both the scope of data "
            "loss and the eventual incident response cost."
        ),
        "severity": "CRITICAL",
    },
    {
        "chain_id": "CHAIN-002",
        "name": "Credential compromise to full lateral movement",
        "requires": {"IAM-001", "IAM-003"},
        "narrative": (
            "An administrative account without MFA (IAM-001) is compromised via "
            "phishing or credential stuffing. Because cross-account access is "
            "configured without conditional restrictions (IAM-003), the attacker "
            "pivots from the initial account into connected accounts, "
            "escalating from a single-account compromise to full environment "
            "compromise."
        ),
        "severity": "CRITICAL",
    },
    {
        "chain_id": "CHAIN-003",
        "name": "Network exposure to ransomware deployment",
        "requires": {"NET-001", "LOG-001", "ENC-001"},
        "narrative": (
            "The publicly reachable RDP port (NET-001) is brute-forced, giving "
            "the attacker a foothold. With logging disabled (LOG-001), the "
            "intrusion is not detected in time to contain it. Because data at "
            "rest is unencrypted (ENC-001), the attacker can both exfiltrate and "
            "encrypt production data for ransom, and — with no recent recoverable "
            "backup posture confirmed — the business faces a full disruption "
            "event rather than a contained incident."
        ),
        "severity": "CRITICAL",
    },
    {
        "chain_id": "CHAIN-004",
        "name": "Weak perimeter to prolonged unauthorised access",
        "requires": {"NET-002", "LOG-004"},
        "narrative": (
            "SSH exposed to the internet (NET-002) is targeted with automated "
            "credential-stuffing. Because there is no alerting on failed login "
            "attempts (LOG-004), the attack can run for an extended period "
            "without triggering any response, increasing the probability of "
            "eventual success."
        ),
        "severity": "HIGH",
    },
]


def find_attack_chains(findings: list) -> list:
    """Returns the list of attack chain dicts whose required rule_ids are
    all present in the findings list, each annotated with which findings
    triggered it."""
    present_ids = {f.rule_id for f in findings}
    triggered = []
    for chain in ATTACK_CHAINS:
        if chain["requires"].issubset(present_ids):
            triggered.append({
                **chain,
                "requires": sorted(chain["requires"]),
            })
    return triggered

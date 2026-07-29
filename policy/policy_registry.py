"""
policy/policy_registry.py — Maps every policy_id used by a rule to a
human-readable internal policy statement. This is the layer that lets
Nexora say "this violates POL-DATA-001" and then explain what that
policy actually says, not just cite an opaque code.
"""

POLICY_REGISTRY = {
    "POL-DATA-001": "Customer and company data must never be exposed via publicly accessible storage.",
    "POL-DATA-002": "All data at rest must be encrypted using an approved encryption standard.",
    "POL-DATA-003": "Object versioning must be enabled on all buckets holding production data.",
    "POL-DATA-004": "All storage buckets must have a defined lifecycle / retention policy.",

    "POL-IAM-001": "All accounts with administrative privilege must have multi-factor authentication enforced.",
    "POL-IAM-002": "The root/master account must not be used for routine operational activity.",
    "POL-IAM-003": "Cross-account trust relationships must include explicit conditional restrictions.",
    "POL-IAM-004": "IAM policies must follow least-privilege; wildcard action/resource grants are prohibited.",
    "POL-IAM-005": "A minimum-complexity, rotation-enforced password policy must be applied to all accounts.",

    "POL-NET-001": "Remote administration ports (RDP) must never be open to the public internet.",
    "POL-NET-002": "Remote administration ports (SSH) must be restricted to approved network ranges.",
    "POL-NET-003": "Legacy plaintext protocols (Telnet, FTP) are prohibited on all environments.",
    "POL-NET-004": "All production resources must be deployed within a segmented VPC.",
    "POL-NET-005": "Database instances must not be assigned public IP addresses.",

    "POL-LOG-001": "Audit logging must be enabled on all services handling production data.",
    "POL-LOG-002": "Control-plane API activity logging must be active across all regions/accounts.",
    "POL-LOG-003": "Audit logs must be retained for a minimum of 90 days.",
    "POL-LOG-004": "Automated alerting must be configured for repeated authentication failures.",

    "POL-ENC-001": "All data at rest must be encrypted using an approved encryption standard.",
    "POL-ENC-002": "All data in transit must be encrypted using TLS 1.2 or higher.",
    "POL-ENC-003": "Encryption keys must be rotated on a defined schedule, minimum annually.",
    "POL-ENC-004": "TLS certificates must be issued by a trusted certificate authority.",
}


def get_policy(policy_id: str) -> str:
    return POLICY_REGISTRY.get(policy_id, "Policy statement not found.")

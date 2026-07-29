"""rules/iam_rules.py — Identity and Access Management rules."""

from models.findings import Finding
from policy.framework_mapper import get_framework_mapping


def rule_iam_001(config: dict):
    """Admin role without MFA — CRITICAL."""
    iam = config.get("iam", {})
    admin_roles = iam.get("admin_roles", [])
    if admin_roles and iam.get("mfa_enabled") is False:
        return Finding(
            rule_id="IAM-001",
            name="Admin role without MFA",
            severity="CRITICAL",
            explanation=(
                "Administrative accounts can be accessed with a password alone. "
                "A single phished or leaked credential grants full administrative "
                "control of the environment."
            ),
            policy_id="POL-IAM-001",
            framework_mapping=get_framework_mapping("POL-IAM-001"),
            remediation="Enforce MFA on all accounts holding admin or root privileges immediately.",
            category="iam",
            source_field="iam.mfa_enabled",
        )
    return None


def rule_iam_002(config: dict):
    """Root account in active use — CRITICAL."""
    iam = config.get("iam", {})
    if "root" in [r.lower() for r in iam.get("admin_roles", [])]:
        return Finding(
            rule_id="IAM-002",
            name="Root account in use",
            severity="CRITICAL",
            explanation=(
                "The root account has unrestricted, unrevokable access to the "
                "entire environment. Using it for day-to-day operations massively "
                "increases blast radius if compromised."
            ),
            policy_id="POL-IAM-002",
            framework_mapping=get_framework_mapping("POL-IAM-002"),
            remediation="Lock the root account behind hardware MFA and use scoped IAM roles for all operational work.",
            category="iam",
            source_field="iam.admin_roles",
        )
    return None


def rule_iam_003(config: dict):
    """Cross-account access without conditions — HIGH."""
    iam = config.get("iam", {})
    if iam.get("cross_account_access") is True:
        return Finding(
            rule_id="IAM-003",
            name="Cross-account access without conditions",
            severity="HIGH",
            explanation=(
                "External or partner accounts can assume roles into this "
                "environment without conditional restrictions (e.g. source IP, "
                "external ID), enabling lateral movement if the partner account "
                "is compromised."
            ),
            policy_id="POL-IAM-003",
            framework_mapping=get_framework_mapping("POL-IAM-003"),
            remediation="Add explicit trust policy conditions (ExternalId, source IP restriction) to all cross-account roles.",
            category="iam",
            source_field="iam.cross_account_access",
        )
    return None


def rule_iam_004(config: dict):
    """Wildcard permissions — HIGH."""
    iam = config.get("iam", {})
    if iam.get("wildcard_permissions") is True:
        return Finding(
            rule_id="IAM-004",
            name="Wildcard permissions in policy",
            severity="HIGH",
            explanation=(
                "One or more IAM policies grant '*' actions on '*' resources. "
                "This violates least-privilege and means a single compromised "
                "identity can perform any action on any resource."
            ),
            policy_id="POL-IAM-004",
            framework_mapping=get_framework_mapping("POL-IAM-004"),
            remediation="Replace wildcard policies with scoped, resource-specific permissions.",
            category="iam",
            source_field="iam.wildcard_permissions",
        )
    return None


def rule_iam_005(config: dict):
    """No password policy — MEDIUM."""
    iam = config.get("iam", {})
    if iam.get("password_policy_enforced") is False:
        return Finding(
            rule_id="IAM-005",
            name="No password policy enforced",
            severity="MEDIUM",
            explanation=(
                "Without a minimum complexity and rotation policy, weak or reused "
                "passwords are more likely, increasing the odds of credential "
                "stuffing or brute-force success."
            ),
            policy_id="POL-IAM-005",
            framework_mapping=get_framework_mapping("POL-IAM-005"),
            remediation="Enforce a minimum-complexity, rotation-based password policy for all accounts.",
            category="iam",
            source_field="iam.password_policy_enforced",
        )
    return None


ALL_IAM_RULES = [
    rule_iam_001,
    rule_iam_002,
    rule_iam_003,
    rule_iam_004,
    rule_iam_005,
]

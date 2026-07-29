"""
rules/cloud_rules.py — Storage / cloud object rules.

Each rule function takes the full config dict and returns a Finding
(or None if the rule does not fire). Keeping one function per rule_id
keeps the logic auditable — a reviewer can read one function and know
exactly what triggers it.
"""

from models.findings import Finding
from policy.framework_mapper import get_framework_mapping


def rule_cloud_storage_001(config: dict):
    """Public bucket — CRITICAL."""
    storage = config.get("storage", {})
    if storage.get("public") is True:
        return Finding(
            rule_id="CLOUD-STORAGE-001",
            name="Public storage bucket",
            severity="CRITICAL",
            explanation=(
                "Anyone on the internet can read, download, or delete data in this "
                "bucket. This is one of the most common causes of large-scale data "
                "breaches."
            ),
            policy_id="POL-DATA-001",
            framework_mapping=get_framework_mapping("POL-DATA-001"),
            remediation="Set bucket ACL to private. Remove AllUsers / AllAuthenticatedUsers read permission.",
            category="cloud",
            source_field="storage.public",
        )
    return None


def rule_cloud_storage_002(config: dict):
    """Unencrypted bucket — HIGH."""
    storage = config.get("storage", {})
    if storage.get("encrypted") is False:
        return Finding(
            rule_id="CLOUD-STORAGE-002",
            name="Unencrypted storage bucket",
            severity="HIGH",
            explanation=(
                "Data at rest in this bucket is not encrypted. If the underlying "
                "storage media or a backup is ever exposed, the data is readable "
                "without any additional barrier."
            ),
            policy_id="POL-DATA-002",
            framework_mapping=get_framework_mapping("POL-DATA-002"),
            remediation="Enable server-side encryption (SSE-S3, SSE-KMS, or provider equivalent) on the bucket.",
            category="cloud",
            source_field="storage.encrypted",
        )
    return None


def rule_cloud_storage_003(config: dict):
    """No versioning — MEDIUM."""
    storage = config.get("storage", {})
    if storage.get("versioning_enabled") is False:
        return Finding(
            rule_id="CLOUD-STORAGE-003",
            name="No versioning enabled",
            severity="MEDIUM",
            explanation=(
                "Without versioning, accidental or malicious deletion/overwrite of "
                "objects cannot be recovered from, which weakens both resilience "
                "and forensic capability."
            ),
            policy_id="POL-DATA-003",
            framework_mapping=get_framework_mapping("POL-DATA-003"),
            remediation="Enable object versioning on the bucket.",
            category="cloud",
            source_field="storage.versioning_enabled",
        )
    return None


def rule_cloud_storage_004(config: dict):
    """No lifecycle policy — LOW."""
    storage = config.get("storage", {})
    if storage.get("lifecycle_policy_configured") is False:
        return Finding(
            rule_id="CLOUD-STORAGE-004",
            name="No lifecycle policy configured",
            severity="LOW",
            explanation=(
                "Without a lifecycle policy, stale data accumulates indefinitely, "
                "increasing both storage cost and the amount of data exposed in "
                "the event of a breach."
            ),
            policy_id="POL-DATA-004",
            framework_mapping=get_framework_mapping("POL-DATA-004"),
            remediation="Configure a lifecycle policy to archive or delete objects past a defined retention period.",
            category="cloud",
            source_field="storage.lifecycle_policy_configured",
        )
    return None


ALL_CLOUD_RULES = [
    rule_cloud_storage_001,
    rule_cloud_storage_002,
    rule_cloud_storage_003,
    rule_cloud_storage_004,
]

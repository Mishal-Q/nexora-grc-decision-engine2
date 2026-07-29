"""rules/encryption_rules.py — Encryption rules."""

from models.findings import Finding
from policy.framework_mapper import get_framework_mapping


def rule_enc_001(config: dict):
    """Data at rest not encrypted — HIGH."""
    enc = config.get("encryption", {})
    storage = config.get("storage", {})
    if enc.get("at_rest", storage.get("encrypted")) is False:
        return Finding(
            rule_id="ENC-001",
            name="Data at rest not encrypted",
            severity="HIGH",
            explanation=(
                "Stored data is not encrypted. If underlying disks, snapshots, "
                "or backups are ever exposed or stolen, the data is immediately "
                "readable."
            ),
            policy_id="POL-ENC-001",
            framework_mapping=get_framework_mapping("POL-ENC-001"),
            remediation="Enable encryption at rest using a managed or customer-managed key.",
            category="encryption",
            source_field="encryption.at_rest",
        )
    return None


def rule_enc_002(config: dict):
    """Data in transit not encrypted — HIGH."""
    enc = config.get("encryption", {})
    if enc.get("in_transit") is False:
        return Finding(
            rule_id="ENC-002",
            name="Data in transit not encrypted (no TLS)",
            severity="HIGH",
            explanation=(
                "Traffic between clients and this service is not encrypted in "
                "transit. Data — including credentials — can be intercepted by "
                "anyone positioned on the network path."
            ),
            policy_id="POL-ENC-002",
            framework_mapping=get_framework_mapping("POL-ENC-002"),
            remediation="Enforce TLS 1.2+ on all endpoints. Redirect or block plaintext HTTP.",
            category="encryption",
            source_field="encryption.in_transit",
        )
    return None


def rule_enc_003(config: dict):
    """Key rotation disabled — MEDIUM."""
    enc = config.get("encryption", {})
    if enc.get("key_rotation") is False:
        return Finding(
            rule_id="ENC-003",
            name="Encryption key rotation disabled",
            severity="MEDIUM",
            explanation=(
                "Encryption keys are never rotated. If a key is ever compromised, "
                "it remains valid indefinitely, extending the exposure window "
                "for all data it protects."
            ),
            policy_id="POL-ENC-003",
            framework_mapping=get_framework_mapping("POL-ENC-003"),
            remediation="Enable automatic annual (minimum) key rotation.",
            category="encryption",
            source_field="encryption.key_rotation",
        )
    return None


def rule_enc_004(config: dict):
    """Self-signed certificates — LOW."""
    enc = config.get("encryption", {})
    if enc.get("self_signed_certificates") is True:
        return Finding(
            rule_id="ENC-004",
            name="Self-signed certificates in use",
            severity="LOW",
            explanation=(
                "Self-signed certificates cannot be validated by standard trust "
                "chains, training users and systems to ignore certificate "
                "warnings — which undermines TLS protection generally."
            ),
            policy_id="POL-ENC-004",
            framework_mapping=get_framework_mapping("POL-ENC-004"),
            remediation="Replace self-signed certificates with certificates from a trusted CA (e.g. ACM, Let's Encrypt).",
            category="encryption",
            source_field="encryption.self_signed_certificates",
        )
    return None


ALL_ENCRYPTION_RULES = [
    rule_enc_001,
    rule_enc_002,
    rule_enc_003,
    rule_enc_004,
]

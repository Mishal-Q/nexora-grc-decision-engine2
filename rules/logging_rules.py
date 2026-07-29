"""rules/logging_rules.py — Audit and monitoring rules."""

from models.findings import Finding
from policy.framework_mapper import get_framework_mapping


def rule_log_001(config: dict):
    """Logging disabled entirely — HIGH."""
    logging_cfg = config.get("logging", {})
    if logging_cfg.get("enabled") is False:
        return Finding(
            rule_id="LOG-001",
            name="Logging disabled entirely",
            severity="HIGH",
            explanation=(
                "No audit logs are being generated. If a breach occurs, there is "
                "no way to determine what happened, when, or what data was "
                "accessed — turning every incident into a guessing game."
            ),
            policy_id="POL-LOG-001",
            framework_mapping=get_framework_mapping("POL-LOG-001"),
            remediation="Enable logging on all critical services immediately.",
            category="logging",
            source_field="logging.enabled",
        )
    return None


def rule_log_002(config: dict):
    """CloudTrail (or equivalent) not active — HIGH."""
    logging_cfg = config.get("logging", {})
    if logging_cfg.get("cloudtrail_active") is False:
        return Finding(
            rule_id="LOG-002",
            name="CloudTrail not active",
            severity="HIGH",
            explanation=(
                "API-level activity logging is disabled. Even if resource logs "
                "exist, control-plane actions (who created, changed, or deleted "
                "what) are not recorded."
            ),
            policy_id="POL-LOG-002",
            framework_mapping=get_framework_mapping("POL-LOG-002"),
            remediation="Enable CloudTrail (or the provider-equivalent control-plane audit log) across all regions.",
            category="logging",
            source_field="logging.cloudtrail_active",
        )
    return None


def rule_log_003(config: dict):
    """Log retention under 30 days — MEDIUM."""
    logging_cfg = config.get("logging", {})
    retention = logging_cfg.get("log_retention_days", 0)
    if logging_cfg.get("enabled") and retention < 30:
        return Finding(
            rule_id="LOG-003",
            name="Log retention under 30 days",
            severity="MEDIUM",
            explanation=(
                f"Logs are retained for only {retention} day(s). Many breaches "
                "are not discovered for weeks or months, by which point short-"
                "retention logs have already been purged."
            ),
            policy_id="POL-LOG-003",
            framework_mapping=get_framework_mapping("POL-LOG-003"),
            remediation="Increase log retention to at least 90 days, longer if under regulatory scope.",
            category="logging",
            source_field="logging.log_retention_days",
        )
    return None


def rule_log_004(config: dict):
    """No alerting on failed logins — MEDIUM."""
    logging_cfg = config.get("logging", {})
    if logging_cfg.get("failed_login_alerting") is False:
        return Finding(
            rule_id="LOG-004",
            name="No alerting on failed login attempts",
            severity="MEDIUM",
            explanation=(
                "Brute-force and credential-stuffing attempts will not trigger "
                "any alert, meaning an active attack could go unnoticed until "
                "it succeeds."
            ),
            policy_id="POL-LOG-004",
            framework_mapping=get_framework_mapping("POL-LOG-004"),
            remediation="Configure alerting for repeated failed authentication attempts.",
            category="logging",
            source_field="logging.failed_login_alerting",
        )
    return None


ALL_LOGGING_RULES = [
    rule_log_001,
    rule_log_002,
    rule_log_003,
    rule_log_004,
]

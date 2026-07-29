"""
engine/rule_engine.py — Orchestrates every rule file against a config
and returns the full list of Finding objects.

This is intentionally "dumb": it does not score, decide, or estimate
impact. Its only job is detection. Keeping it single-purpose is what
makes the whole pipeline testable in isolation.
"""

from rules.cloud_rules import ALL_CLOUD_RULES
from rules.iam_rules import ALL_IAM_RULES
from rules.network_rules import ALL_NETWORK_RULES
from rules.logging_rules import ALL_LOGGING_RULES
from rules.encryption_rules import ALL_ENCRYPTION_RULES

ALL_RULES = (
    ALL_CLOUD_RULES
    + ALL_IAM_RULES
    + ALL_NETWORK_RULES
    + ALL_LOGGING_RULES
    + ALL_ENCRYPTION_RULES
)


def run_all_rules(config: dict) -> list:
    """Runs every registered rule against the config. Returns Finding list."""
    findings = []
    for rule_fn in ALL_RULES:
        result = rule_fn(config)
        if result is not None:
            findings.append(result)
    return findings

"""
models/findings.py — The Finding data class.

A Finding is the atomic unit of everything Nexora does. Every rule that
fires produces exactly one Finding. Downstream engines (scoring, decision,
impact, attack) all consume lists of Finding objects — never raw dicts —
so the contract stays type-safe end to end.
"""

from dataclasses import dataclass, field
from typing import Dict


@dataclass
class Finding:
    rule_id: str
    name: str
    severity: str                 # CRITICAL / HIGH / MEDIUM / LOW
    explanation: str              # plain English — why this is a risk
    policy_id: str                # links to policy/policy_registry.py
    framework_mapping: Dict[str, str] = field(default_factory=dict)
    remediation: str = ""
    category: str = ""            # cloud / iam / network / logging / encryption
    source_field: str = ""        # which config field triggered this rule

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "severity": self.severity,
            "explanation": self.explanation,
            "policy_id": self.policy_id,
            "framework_mapping": self.framework_mapping,
            "remediation": self.remediation,
            "category": self.category,
            "source_field": self.source_field,
        }

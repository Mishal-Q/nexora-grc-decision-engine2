"""
models/decisions.py — The Decision data class.

Every Finding produces exactly one Decision. This is what separates
Nexora from a linter: a linter tells you severity, Nexora tells you
what to DO about it, who owns it, how urgently, and what happens if
you ignore it — plus, critically, why the alternatives were rejected.
"""

from dataclasses import dataclass, field
from typing import List


@dataclass
class Decision:
    finding_id: str                    # rule_id of the triggering finding
    decision: str                      # BLOCK / MITIGATE / REVIEW / ACCEPT / ESCALATE
    reason: str                        # one sentence: why this decision
    urgency: str                       # IMMEDIATE / URGENT / PLANNED / MONITOR
    consequence_if_ignored: str
    suggested_action: str
    owner: str                         # e.g. "Cloud Platform Team", "CISO"
    rejected_alternatives: List[str] = field(default_factory=list)
    residual_risk: str = ""
    change_condition: str = ""         # what fact, if it changed, would flip this decision

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "decision": self.decision,
            "reason": self.reason,
            "urgency": self.urgency,
            "consequence_if_ignored": self.consequence_if_ignored,
            "suggested_action": self.suggested_action,
            "owner": self.owner,
            "rejected_alternatives": self.rejected_alternatives,
            "residual_risk": self.residual_risk,
            "change_condition": self.change_condition,
        }

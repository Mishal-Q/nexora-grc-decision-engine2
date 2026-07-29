"""
models/impact.py — The ImpactEstimate data class.

Translates a Finding into a business number. This is the layer that
makes an executive lean forward instead of tuning out.
"""

from dataclasses import dataclass, field
from typing import List


@dataclass
class ImpactEstimate:
    finding_id: str
    financial_loss_estimate_low: int
    financial_loss_estimate_high: int
    loss_drivers: List[str] = field(default_factory=list)
    fix_cost_estimate_low: int = 0
    fix_cost_estimate_high: int = 0
    remediation_roi: str = ""          # e.g. "62:1" — potential loss vs fix cost
    justification: str = ""

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "financial_loss_estimate_low": self.financial_loss_estimate_low,
            "financial_loss_estimate_high": self.financial_loss_estimate_high,
            "loss_drivers": self.loss_drivers,
            "fix_cost_estimate_low": self.fix_cost_estimate_low,
            "fix_cost_estimate_high": self.fix_cost_estimate_high,
            "remediation_roi": self.remediation_roi,
            "justification": self.justification,
        }

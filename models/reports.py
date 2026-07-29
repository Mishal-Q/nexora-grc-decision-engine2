"""
models/reports.py — The Report data class.

Aggregates everything into a single object that both the technical
report generator and the executive summary generator consume.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Any


@dataclass
class Report:
    org_name: str
    org_context: Dict[str, Any]
    risk_score: float
    score_band: str
    score_band_meaning: str
    score_explanation: str
    findings: List[Any] = field(default_factory=list)
    decisions: List[Any] = field(default_factory=list)
    impacts: List[Any] = field(default_factory=list)
    attack_chains: List[Any] = field(default_factory=list)
    total_financial_exposure_low: int = 0
    total_financial_exposure_high: int = 0

    def to_dict(self) -> dict:
        return {
            "org_name": self.org_name,
            "org_context": self.org_context,
            "risk_score": self.risk_score,
            "score_band": self.score_band,
            "score_band_meaning": self.score_band_meaning,
            "score_explanation": self.score_explanation,
            "findings": [f.to_dict() for f in self.findings],
            "decisions": [d.to_dict() for d in self.decisions],
            "impacts": [i.to_dict() for i in self.impacts],
            "attack_chains": self.attack_chains,
            "total_financial_exposure_low": self.total_financial_exposure_low,
            "total_financial_exposure_high": self.total_financial_exposure_high,
        }

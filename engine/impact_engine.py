"""
engine/impact_engine.py — Translates a technical Finding into a
business number: financial exposure range, fix cost, and ROI.

IMPORTANT: These are illustrative planning ranges derived from general
published breach-cost research patterns (severity x data sensitivity),
NOT actuarial or legal figures. Real estimates require actual data
volumes, jurisdiction, and legal counsel input. See docs/limitations.md.
"""

from config import IMPACT_MULTIPLIERS, BASE_IMPACT_RANGES, BASE_FIX_COST_RANGES
from models.impact import ImpactEstimate

LOSS_DRIVERS_BY_CATEGORY = {
    "cloud": ["Regulatory fine exposure", "Incident response cost", "Reputational damage", "Customer notification cost"],
    "iam": ["Incident response cost", "Unauthorised access remediation", "Reputational damage"],
    "network": ["Incident response cost", "Ransomware / extortion exposure", "Downtime / business disruption"],
    "logging": ["Extended breach dwell time", "Forensic investigation cost", "Regulatory fine (failure to detect)"],
    "encryption": ["Regulatory fine exposure", "Data recovery / re-encryption cost", "Reputational damage"],
}


def estimate_impact(finding, org_context: dict) -> ImpactEstimate:
    data_class = org_context.get("data_classification", "sensitive")
    multiplier = IMPACT_MULTIPLIERS.get(data_class, 1.0)

    base_low, base_high = BASE_IMPACT_RANGES.get(finding.severity, (1_000, 10_000))
    fix_low, fix_high = BASE_FIX_COST_RANGES.get(finding.severity, (100, 1_000))

    loss_low = int(base_low * multiplier)
    loss_high = int(base_high * multiplier)

    # ROI expressed as potential-loss : fix-cost, using midpoints.
    loss_mid = (loss_low + loss_high) / 2
    fix_mid = (fix_low + fix_high) / 2 or 1
    roi_ratio = round(loss_mid / fix_mid, 1)
    roi = f"{roi_ratio}:1"

    drivers = LOSS_DRIVERS_BY_CATEGORY.get(finding.category, ["Incident response cost", "Reputational damage"])

    justification = (
        f"Based on a {finding.severity} severity finding against '{data_class}' classified data, "
        f"the estimated exposure range reflects likely regulatory, incident-response, and reputational "
        f"cost drivers scaled by data sensitivity (multiplier x{multiplier}). Fix cost reflects the "
        f"typical engineering effort to remediate a finding of this type. These are planning-level "
        f"estimates only — see docs/limitations.md."
    )

    return ImpactEstimate(
        finding_id=finding.rule_id,
        financial_loss_estimate_low=loss_low,
        financial_loss_estimate_high=loss_high,
        loss_drivers=drivers,
        fix_cost_estimate_low=fix_low,
        fix_cost_estimate_high=fix_high,
        remediation_roi=roi,
        justification=justification,
    )


def estimate_all(findings: list, org_context: dict) -> list:
    return [estimate_impact(f, org_context) for f in findings]


def total_exposure(impacts: list) -> tuple:
    low = sum(i.financial_loss_estimate_low for i in impacts)
    high = sum(i.financial_loss_estimate_high for i in impacts)
    return low, high

"""
engine/decision_engine.py — Converts (finding + org context) into a
Decision. This is the single most important module in Nexora: it is
what separates a business decision tool from a technical scanner.

Decision logic table (from the master plan):

Severity  | Org Type   | Data Class        | Decision
CRITICAL  | Enterprise | PII / Regulated   | BLOCK + ESCALATE
CRITICAL  | Enterprise | Sensitive         | BLOCK
CRITICAL  | Startup    | Any               | MITIGATE (URGENT)
HIGH      | Enterprise | Regulated         | BLOCK
HIGH      | Enterprise | Sensitive         | MITIGATE (URGENT)
HIGH      | Startup    | Non-sensitive     | REVIEW
MEDIUM    | Enterprise | Any               | MITIGATE (PLANNED)
MEDIUM    | Startup    | Non-sensitive     | ACCEPT (monitored)
LOW       | Any        | Any               | ACCEPT
"""

from config import (
    HIGH_SENSITIVITY_CLASSES,
    MODERATE_SENSITIVITY_CLASSES,
    ENTERPRISE_TYPES,
    STARTUP_TYPES,
)
from models.decisions import Decision

ALL_DECISIONS = ["BLOCK", "MITIGATE", "REVIEW", "ACCEPT", "ESCALATE"]

OWNER_BY_CATEGORY = {
    "cloud": "Cloud Platform Team",
    "iam": "Identity & Access Team",
    "network": "Network / Infrastructure Team",
    "logging": "Security Operations Team",
    "encryption": "Cloud Platform Team",
}


def _is_enterprise(org_type: str) -> bool:
    return org_type in ENTERPRISE_TYPES


def _is_startup(org_type: str) -> bool:
    return org_type in STARTUP_TYPES


def decide(finding, org_context: dict, financial_high: int = 0) -> Decision:
    org_type = org_context.get("type", "enterprise")
    data_class = org_context.get("data_classification", "sensitive")
    severity = finding.severity
    owner = OWNER_BY_CATEGORY.get(finding.category, "GRC / Security Team")

    decision_value = "REVIEW"
    urgency = "PLANNED"
    reason = ""
    rejected = []
    residual_risk = ""
    change_condition = ""

    if severity == "CRITICAL":
        if _is_enterprise(org_type) and data_class in HIGH_SENSITIVITY_CLASSES:
            decision_value = "BLOCK"
            urgency = "IMMEDIATE"
            reason = (
                f"CRITICAL finding in an enterprise environment handling "
                f"{data_class} data exceeds acceptable risk tolerance outright."
            )
            rejected = [
                "Why not MITIGATE: severity and data sensitivity combined leave no acceptable residual risk while the system remains live.",
                "Why not ACCEPT: accepting a CRITICAL finding against regulated/PII data violates baseline policy and likely regulatory obligation.",
            ]
            if financial_high >= 100_000:
                decision_value = "BLOCK + ESCALATE"
                rejected.append(
                    "Why ESCALATE also applies: potential financial exposure exceeds the leadership escalation threshold (£100,000)."
                )
            residual_risk = "None acceptable while unresolved — service should not operate in this state."
            change_condition = "Decision remains BLOCK until the finding is remediated and independently re-verified."

        elif _is_enterprise(org_type) and data_class in MODERATE_SENSITIVITY_CLASSES:
            decision_value = "BLOCK"
            urgency = "IMMEDIATE"
            reason = "CRITICAL finding in an enterprise context is blocked regardless of moderate data sensitivity — severity alone exceeds tolerance."
            rejected = [
                "Why not MITIGATE: no interim control sufficiently reduces a CRITICAL exposure to an acceptable level.",
                "Why not REVIEW: severity is unambiguous; no further information changes the outcome.",
            ]
            residual_risk = "None acceptable while unresolved."
            change_condition = "Decision remains BLOCK until remediated."

        elif _is_startup(org_type):
            decision_value = "MITIGATE"
            urgency = "URGENT"
            reason = (
                "CRITICAL severity in a startup context is not automatically blocked, but "
                "requires urgent interim mitigation given constrained security resourcing."
            )
            rejected = [
                "Why not BLOCK: full block may be disproportionate to a resource-constrained startup without confirmed sensitive-data exposure.",
                "Why not ACCEPT: CRITICAL severity is too high to accept without any interim control.",
            ]
            residual_risk = "Moderate — mitigated but not eliminated pending full remediation."
            change_condition = "If regulated or PII data is confirmed present, decision escalates to BLOCK immediately."
        else:
            decision_value = "MITIGATE"
            urgency = "URGENT"
            reason = "CRITICAL finding requires urgent interim mitigation pending full remediation."
            residual_risk = "Moderate until remediated."

    elif severity == "HIGH":
        if _is_enterprise(org_type) and data_class == "regulated":
            decision_value = "BLOCK"
            urgency = "IMMEDIATE"
            reason = "HIGH severity against regulated data in an enterprise context exceeds acceptable tolerance."
            rejected = [
                "Why not MITIGATE: regulatory data classification removes the option of an interim-only control.",
            ]
            residual_risk = "None acceptable while unresolved."
            change_condition = "Remains BLOCK until remediated and re-verified."

        elif _is_enterprise(org_type) and data_class in (HIGH_SENSITIVITY_CLASSES | MODERATE_SENSITIVITY_CLASSES):
            decision_value = "MITIGATE"
            urgency = "URGENT"
            reason = f"HIGH severity finding against {data_class} data in an enterprise context requires urgent mitigation."
            rejected = [
                "Why not BLOCK: a bounded, known interim control exists that meaningfully reduces exposure without halting the service.",
                "Why not ACCEPT: HIGH severity against sensitive data is too material to accept without action.",
            ]
            residual_risk = "Low-to-moderate once interim control is applied."
            change_condition = "If exploitation attempts are observed, decision escalates to BLOCK."

        elif _is_startup(org_type) and data_class not in (HIGH_SENSITIVITY_CLASSES | MODERATE_SENSITIVITY_CLASSES):
            decision_value = "REVIEW"
            urgency = "PLANNED"
            reason = "HIGH severity in a startup context with non-sensitive data warrants further review rather than an automatic block."
            rejected = [
                "Why not MITIGATE now: insufficient confirmation yet of real-world exploitability or data exposure to justify immediate resourcing.",
                "Why not ACCEPT: severity is still too high to accept without at least a documented review.",
            ]
            residual_risk = "Unconfirmed until review is complete."
            change_condition = "If review confirms sensitive data or active exposure, decision moves to MITIGATE or BLOCK."
        else:
            decision_value = "MITIGATE"
            urgency = "URGENT"
            reason = "HIGH severity finding requires prompt mitigation."
            residual_risk = "Low-to-moderate once mitigated."

    elif severity == "MEDIUM":
        if _is_enterprise(org_type):
            decision_value = "MITIGATE"
            urgency = "PLANNED"
            reason = "MEDIUM severity in an enterprise context is scheduled for planned remediation."
            rejected = [
                "Why not BLOCK: severity does not warrant halting the service.",
                "Why not ACCEPT: enterprise risk tolerance does not permit silently accepting known MEDIUM findings.",
            ]
            residual_risk = "Low, tracked until scheduled fix lands."
            change_condition = "If combined with other findings into an attack chain, urgency increases to URGENT."
        elif _is_startup(org_type) and data_class not in (HIGH_SENSITIVITY_CLASSES | MODERATE_SENSITIVITY_CLASSES):
            decision_value = "ACCEPT"
            urgency = "MONITOR"
            reason = "MEDIUM severity with non-sensitive data in a startup context is accepted with monitoring, not immediate remediation."
            rejected = [
                "Why not MITIGATE now: resourcing is better spent on CRITICAL/HIGH items first; MEDIUM risk here is bounded.",
            ]
            residual_risk = "Low, actively monitored."
            change_condition = "If data classification changes to sensitive/PII, decision moves to MITIGATE."
        else:
            decision_value = "MITIGATE"
            urgency = "PLANNED"
            reason = "MEDIUM severity finding scheduled for planned remediation given data sensitivity."
            residual_risk = "Low."

    else:  # LOW
        decision_value = "ACCEPT"
        urgency = "MONITOR"
        reason = "LOW severity finding is accepted as routine risk and tracked for future hygiene improvement."
        rejected = ["Why not MITIGATE now: cost of action is not justified against LOW severity impact at this time."]
        residual_risk = "Negligible."
        change_condition = "Reassessed if severity is revised upward in a future scan."

    consequence = _consequence_for(finding, decision_value)

    return Decision(
        finding_id=finding.rule_id,
        decision=decision_value,
        reason=reason,
        urgency=urgency,
        consequence_if_ignored=consequence,
        suggested_action=finding.remediation,
        owner=owner,
        rejected_alternatives=rejected,
        residual_risk=residual_risk,
        change_condition=change_condition,
    )


def _consequence_for(finding, decision_value: str) -> str:
    base = {
        "CRITICAL": "a high-likelihood breach or full-environment compromise",
        "HIGH": "a significant, plausible security incident",
        "MEDIUM": "a slow accumulation of exploitable weaknesses",
        "LOW": "a minor hygiene gap that compounds over time",
    }.get(finding.severity, "unaddressed risk")

    if "BLOCK" in decision_value:
        return f"If deployed anyway, this finding creates {base}. Blocking exists specifically to prevent this outcome."
    return f"If left unaddressed past the stated urgency window, this finding creates {base}."


def decide_all(findings: list, org_context: dict, impacts_by_finding: dict = None) -> list:
    impacts_by_finding = impacts_by_finding or {}
    decisions = []
    for f in findings:
        impact = impacts_by_finding.get(f.rule_id)
        financial_high = impact.financial_loss_estimate_high if impact else 0
        decisions.append(decide(f, org_context, financial_high))
    return decisions

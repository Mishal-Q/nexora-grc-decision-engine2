"""
reports/executive_summary.py — Generates the plain-English, one-page
executive summary. No rule IDs, no framework codes, no jargon. Written
so a CISO or CFO can read it in under 90 seconds.
"""

from engine.explain_engine import explain_top_findings, explain_consequence_summary


def _format_money(low: int, high: int) -> str:
    return f"£{low:,.0f} – £{high:,.0f}"


def build_executive_summary(report) -> dict:
    top_findings = explain_top_findings(report.findings, n=3)
    consequence = explain_consequence_summary(report.decisions)

    priority_actions = []
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    ranked_decisions = sorted(
        zip(report.findings, report.decisions),
        key=lambda pair: severity_order.get(pair[0].severity, 4),
    )
    for finding, decision in ranked_decisions[:5]:
        priority_actions.append({
            "action": decision.suggested_action,
            "owner": decision.owner,
            "urgency": decision.urgency,
        })

    overall_summary = (
        f"This assessment identified {len(report.findings)} finding(s) across the environment, "
        f"producing an overall risk score of {report.risk_score}/100 ({report.score_band}). "
        f"{report.score_explanation}"
    )

    next_30_days = (
        "Address all IMMEDIATE and URGENT items within the stated windows, "
        "assign named owners to each PLANNED item, and re-run this assessment "
        "after remediation to confirm the score and financial exposure have "
        "reduced as expected."
    )

    return {
        "org_name": report.org_name,
        "overall_risk_score": f"{report.risk_score}/100 — {report.score_band}",
        "overall_summary": overall_summary,
        "top_findings": top_findings,
        "total_financial_exposure": _format_money(
            report.total_financial_exposure_low, report.total_financial_exposure_high
        ),
        "priority_actions": priority_actions,
        "consequence_if_ignored": consequence,
        "next_30_days": next_30_days,
    }

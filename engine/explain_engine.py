"""
engine/explain_engine.py — Small helpers that turn structured output
into plain-English sentences for the executive report and UI, ensuring
no raw rule_id or control ID ever appears without human-readable context.
"""


def explain_finding(finding) -> str:
    return f"{finding.name}: {finding.explanation}"


def explain_decision(decision) -> str:
    return (
        f"{decision.decision} ({decision.urgency}) — {decision.reason} "
        f"Owner: {decision.owner}."
    )


def explain_top_findings(findings: list, n: int = 3) -> list:
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    ranked = sorted(findings, key=lambda f: severity_order.get(f.severity, 4))
    return [explain_finding(f) for f in ranked[:n]]


def explain_consequence_summary(decisions: list) -> str:
    blocked = [d for d in decisions if "BLOCK" in d.decision]
    if blocked:
        return (
            f"If no action is taken, {len(blocked)} finding(s) currently blocking "
            f"deployment remain unresolved, and the highest-severity risks "
            f"(including potential full-environment compromise) remain live."
        )
    escalated = [d for d in decisions if "ESCALATE" in d.decision]
    if escalated:
        return "If no action is taken, escalated risks remain unaddressed at the leadership level."
    return "If no action is taken, residual risk accumulates gradually rather than presenting immediate critical exposure."

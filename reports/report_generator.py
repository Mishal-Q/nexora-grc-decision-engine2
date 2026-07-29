"""
reports/report_generator.py — Builds the full technical Report object
from a scenario result (findings, score, decisions, impacts).
"""

from models.reports import Report
from engine.impact_engine import total_exposure
from engine.attack_engine import find_attack_chains


def build_report(org_name: str, scenario_result: dict) -> Report:
    findings = scenario_result["findings"]
    decisions = scenario_result["decisions"]
    impacts = scenario_result["impacts"]
    score = scenario_result["score"]
    org_context = scenario_result["org_context"]

    exposure_low, exposure_high = total_exposure(impacts)
    chains = find_attack_chains(findings)

    return Report(
        org_name=org_name,
        org_context=org_context,
        risk_score=score["normalised_score"],
        score_band=score["band"],
        score_band_meaning=score["band_meaning"],
        score_explanation=score["explanation"],
        findings=findings,
        decisions=decisions,
        impacts=impacts,
        attack_chains=chains,
        total_financial_exposure_low=exposure_low,
        total_financial_exposure_high=exposure_high,
    )

"""
engine/scoring_engine.py — Converts a findings list into a single
normalised 0-100 risk score, with deduplication and a plain-English
explanation of the primary driver.
"""

from config import SEVERITY_WEIGHTS, MAX_PLAUSIBLE_RAW_SCORE, SCORE_BANDS
from validation.deduplication import deduplicate_for_scoring


def get_score_band(score: float):
    for low, high, band, meaning in SCORE_BANDS:
        if low <= score <= high:
            return band, meaning
    return "UNKNOWN", "Score out of expected range."


def calculate_score(findings: list) -> dict:
    """
    Returns:
        {
            "raw_score": int,
            "normalised_score": float,
            "band": str,
            "band_meaning": str,
            "explanation": str,
        }
    """
    scoring_findings = deduplicate_for_scoring(findings)

    raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in scoring_findings)
    normalised = min(100.0, round((raw_score / MAX_PLAUSIBLE_RAW_SCORE) * 100, 1))
    band, band_meaning = get_score_band(normalised)

    explanation = _build_explanation(scoring_findings, normalised, band)

    return {
        "raw_score": raw_score,
        "normalised_score": normalised,
        "band": band,
        "band_meaning": band_meaning,
        "explanation": explanation,
    }


def _build_explanation(findings: list, score: float, band: str) -> str:
    if not findings:
        return "No findings were detected. The configuration reflects a strong baseline security posture."

    critical = [f for f in findings if f.severity == "CRITICAL"]
    high = [f for f in findings if f.severity == "HIGH"]

    if critical:
        top = critical[0]
        driver = f"{len(critical)} CRITICAL finding(s), primarily '{top.name}'"
    elif high:
        top = high[0]
        driver = f"{len(high)} HIGH severity finding(s), primarily '{top.name}'"
    else:
        driver = f"{len(findings)} lower-severity finding(s)"

    return (
        f"The {band} score of {score}/100 is primarily driven by {driver}. "
        f"See the findings and decisions tables for the full breakdown."
    )

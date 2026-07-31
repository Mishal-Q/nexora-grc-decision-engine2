"""
config.py — Global settings for the Nexora Cloud GRC Decision Engine.

All thresholds, weights, and tunable constants live here so the rest of
the engine never contains "magic numbers". If a reviewer asks "why does
a CRITICAL finding weigh 10?" — this is the file that answers it.
"""

# ---------------------------------------------------------------------------
# Severity weighting (used by scoring_engine.py)
# ---------------------------------------------------------------------------
SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 1,
}

# Maximum plausible raw score used to normalise to a 0-100 scale.
# A conservative upper bound chosen to keep risk bands meaningful even when
# many high-severity findings are present. The exact rule set may change
# independently of this normalisation constant.
MAX_PLAUSIBLE_RAW_SCORE = 110

# ---------------------------------------------------------------------------
# Score bands (used by reports + executive summary)
# ---------------------------------------------------------------------------
SCORE_BANDS = [
    (0, 20, "LOW", "Acceptable risk posture. Minor issues present but well-managed."),
    (21, 40, "MEDIUM", "Moderate risk. Several issues require planned remediation."),
    (41, 60, "HIGH", "Significant risk. Immediate attention required on priority findings."),
    (61, 80, "SEVERE", "Critical gaps present. Escalation to leadership recommended."),
    (81, 100, "CRITICAL", "Unacceptable risk. Immediate action required. Consider suspension of affected services."),
]

# ---------------------------------------------------------------------------
# Decision engine thresholds
# ---------------------------------------------------------------------------
# Data classifications considered "sensitive enough" to trigger BLOCK/ESCALATE
# when combined with CRITICAL/HIGH severity in an enterprise context.
HIGH_SENSITIVITY_CLASSES = {"pii", "regulated"}
MODERATE_SENSITIVITY_CLASSES = {"sensitive"}

ENTERPRISE_TYPES = {"enterprise", "regulated_enterprise", "scaleup"}
STARTUP_TYPES = {"startup"}

# Financial threshold (GBP) above which a CRITICAL finding is ESCALATED
# to senior leadership, not just BLOCKED at the team level.
ESCALATION_FINANCIAL_THRESHOLD = 100_000

# ---------------------------------------------------------------------------
# Impact engine — base financial ranges (GBP) by rule category & severity.
# These are illustrative planning ranges, not actuarial figures. See
# docs/limitations.md for the honest caveat on these numbers.
# ---------------------------------------------------------------------------
IMPACT_MULTIPLIERS = {
    # data_classification -> multiplier applied to base range
    "public": 0.2,
    "internal": 0.5,
    "sensitive": 1.0,
    "pii": 1.8,
    "regulated": 2.5,
}

BASE_IMPACT_RANGES = {
    # severity -> (low, high) GBP base range before classification multiplier
    "CRITICAL": (40_000, 250_000),
    "HIGH": (15_000, 90_000),
    "MEDIUM": (3_000, 25_000),
    "LOW": (500, 5_000),
}

BASE_FIX_COST_RANGES = {
    "CRITICAL": (200, 5_000),
    "HIGH": (150, 2_500),
    "MEDIUM": (100, 1_500),
    "LOW": (0, 500),
}

# ---------------------------------------------------------------------------
# App metadata
# ---------------------------------------------------------------------------
APP_NAME = "Nexora"
APP_TAGLINE = "Cloud GRC Decision Engine"
FRAMEWORKS_COVERED = ["NIST CSF", "ISO/IEC 27001:2013"]

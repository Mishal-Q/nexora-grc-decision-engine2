"""
validation/deduplication.py — Prevents duplicate/overlapping findings
from inflating the risk score.

Some findings represent the same underlying vulnerability observed from
two angles (e.g. ENC-001 "data at rest not encrypted" and a hypothetical
storage-level encryption rule). Where two rule_ids are known to overlap,
only the highest-severity one is kept for SCORING purposes. Both are
still shown in the findings list for transparency — nothing is hidden,
only the score calculation is deduplicated.
"""

from config import SEVERITY_WEIGHTS

# Groups of rule_ids that represent overlapping/duplicate underlying risk.
# Only the highest-severity member of each group counts toward the score.
OVERLAP_GROUPS = [
    {"CLOUD-STORAGE-002", "ENC-001"},  # both flag "data at rest not encrypted"
]


def deduplicate_for_scoring(findings: list) -> list:
    """
    Takes the full findings list and returns a new list suitable for
    scoring — i.e. with overlapping findings collapsed to their highest
    -severity representative. The original findings list (for reporting)
    is left untouched by the caller.
    """
    findings_by_id = {f.rule_id: f for f in findings}
    excluded_ids = set()

    for group in OVERLAP_GROUPS:
        present = [rid for rid in group if rid in findings_by_id]
        if len(present) <= 1:
            continue
        # Keep the highest severity, exclude the rest from scoring.
        present.sort(
            key=lambda rid: SEVERITY_WEIGHTS.get(findings_by_id[rid].severity, 0),
            reverse=True,
        )
        for rid in present[1:]:
            excluded_ids.add(rid)

    return [f for f in findings if f.rule_id not in excluded_ids]

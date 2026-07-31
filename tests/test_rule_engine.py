import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from engine.rule_engine import run_all_rules
from engine.scoring_engine import calculate_score
from policy.framework_mapper import get_framework_mapping


def load(path):
    with open(os.path.join(os.path.dirname(__file__), "..", path)) as f:
        return json.load(f)


BAD_ENTERPRISE = load("sample_inputs/bad_config_enterprise.json")
IMPROVED_ENTERPRISE = load("sample_inputs/improved_config_enterprise.json")


def test_public_bucket_detected():
    findings = run_all_rules(BAD_ENTERPRISE)
    ids = {f.rule_id for f in findings}
    assert "CLOUD-STORAGE-001" in ids


def test_public_bucket_not_detected_when_private():
    findings = run_all_rules(IMPROVED_ENTERPRISE)
    ids = {f.rule_id for f in findings}
    assert "CLOUD-STORAGE-001" not in ids


def test_scoring_critical_weight():
    from config import SEVERITY_WEIGHTS
    assert SEVERITY_WEIGHTS["CRITICAL"] == 10


def test_framework_mapping_returns_plain_english():
    mapping = get_framework_mapping("POL-DATA-001")
    assert len(mapping) > 0
    for control_id, meaning in mapping.items():
        assert len(meaning) > 15  # not just an ID, an actual sentence
        assert control_id.startswith("NIST") or control_id.startswith("ISO")


def test_policy_registry_returns_human_readable_statement():
    from policy.policy_registry import get_policy

    statement = get_policy("POL-DATA-001")
    assert statement.startswith("Customer and company data")


def test_what_if_score_improves():
    findings_bad = run_all_rules(BAD_ENTERPRISE)
    findings_good = run_all_rules(IMPROVED_ENTERPRISE)
    score_bad = calculate_score(findings_bad)["normalised_score"]
    score_good = calculate_score(findings_good)["normalised_score"]
    assert score_good < score_bad
 
 
def test_score_band_handles_decimal_scores():
    from engine.scoring_engine import get_score_band

    assert get_score_band(20.5)[0] == "MEDIUM"
    assert get_score_band(40.5)[0] == "HIGH"
 
 
def test_rdp_open_detected():
    findings = run_all_rules(BAD_ENTERPRISE)
    ids = {f.rule_id for f in findings}
    assert "NET-001" in ids


def test_normalised_score_capped_at_100():
    findings = run_all_rules(BAD_ENTERPRISE)
    score = calculate_score(findings)
    assert score["normalised_score"] == 100.0
    assert score["band"] == "CRITICAL"


def test_rule_count_is_22():
    from engine.rule_engine import ALL_RULES
    assert len(ALL_RULES) == 22

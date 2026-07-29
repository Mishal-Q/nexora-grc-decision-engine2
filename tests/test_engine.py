import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from engine.rule_engine import run_all_rules
from engine.decision_engine import decide_all
from engine.impact_engine import estimate_all
from engine.scenario_engine import run_scenario, compare_configs, compare_tradeoff, compare_with_patch, apply_config_patch
from engine.attack_engine import find_attack_chains
from reports.report_generator import build_report
from reports.executive_summary import build_executive_summary


def load(path):
    with open(os.path.join(os.path.dirname(__file__), "..", path)) as f:
        return json.load(f)


BAD_ENTERPRISE = load("sample_inputs/bad_config_enterprise.json")
IMPROVED_ENTERPRISE = load("sample_inputs/improved_config_enterprise.json")
BAD_STARTUP = load("sample_inputs/bad_config_startup.json")


def test_decision_block_enterprise_pii():
    findings = run_all_rules(BAD_ENTERPRISE)
    decisions = decide_all(findings, BAD_ENTERPRISE["org_context"])
    public_bucket_decision = next(d for d in decisions if d.finding_id == "CLOUD-STORAGE-001")
    assert "BLOCK" in public_bucket_decision.decision


def test_decision_startup_less_severe_than_enterprise():
    # Same underlying finding (public bucket, CRITICAL), different org context.
    findings = run_all_rules(BAD_ENTERPRISE)
    public_bucket_finding = next(f for f in findings if f.rule_id == "CLOUD-STORAGE-001")

    from engine.decision_engine import decide
    enterprise_decision = decide(public_bucket_finding, {"type": "enterprise", "data_classification": "pii"})
    startup_decision = decide(public_bucket_finding, {"type": "startup", "data_classification": "internal"})

    assert enterprise_decision.decision != startup_decision.decision
    assert "BLOCK" in enterprise_decision.decision
    assert startup_decision.decision in {"MITIGATE", "ACCEPT", "REVIEW"}


def test_every_decision_has_required_fields():
    findings = run_all_rules(BAD_ENTERPRISE)
    decisions = decide_all(findings, BAD_ENTERPRISE["org_context"])
    for d in decisions:
        assert d.decision in {"BLOCK", "BLOCK + ESCALATE", "MITIGATE", "REVIEW", "ACCEPT", "ESCALATE"}
        assert d.reason
        assert d.urgency in {"IMMEDIATE", "URGENT", "PLANNED", "MONITOR"}
        assert d.consequence_if_ignored
        assert d.suggested_action
        assert d.owner


def test_impact_estimates_present_for_every_finding():
    findings = run_all_rules(BAD_ENTERPRISE)
    impacts = estimate_all(findings, BAD_ENTERPRISE["org_context"])
    assert len(impacts) == len(findings)
    for i in impacts:
        assert i.financial_loss_estimate_high > i.financial_loss_estimate_low >= 0
        assert i.remediation_roi


def test_impact_scales_with_data_sensitivity():
    findings = run_all_rules(BAD_ENTERPRISE)
    pii_impacts = estimate_all(findings, {"type": "enterprise", "data_classification": "pii"})
    public_impacts = estimate_all(findings, {"type": "enterprise", "data_classification": "public"})
    pii_total = sum(i.financial_loss_estimate_high for i in pii_impacts)
    public_total = sum(i.financial_loss_estimate_high for i in public_impacts)
    assert pii_total > public_total


def test_attack_chain_detected_on_bad_config():
    findings = run_all_rules(BAD_ENTERPRISE)
    chains = find_attack_chains(findings)
    assert len(chains) > 0
    chain_ids = {c["chain_id"] for c in chains}
    assert "CHAIN-001" in chain_ids  # public bucket + no logging


def test_what_if_compare_configs_delta():
    comparison = compare_configs(BAD_ENTERPRISE, IMPROVED_ENTERPRISE)
    assert comparison["score_after"] < comparison["score_before"]
    assert comparison["exposure_delta_low"] >= 0
    assert comparison["exposure_delta_high"] >= 0
    assert "CLOUD-STORAGE-001" in comparison["findings_resolved"]


def test_executive_report_no_raw_rule_ids():
    result = run_scenario(BAD_ENTERPRISE)
    report = build_report("Test Org", result)
    summary = build_executive_summary(report)
    full_text = json.dumps(summary)
    # Raw rule IDs should never leak into the executive-facing text.
    assert "CLOUD-STORAGE-001" not in full_text
    assert "IAM-001" not in full_text


def test_governance_style_report_has_org_context():
    result = run_scenario(BAD_STARTUP)
    report = build_report("Startup Test Org", result)
    assert report.org_context["type"] == "startup"
    assert report.risk_score >= 0


def test_apply_config_patch_merges_nested_keys():
    patched = apply_config_patch(BAD_ENTERPRISE, {"storage": {"public": False}, "iam": {"mfa_enabled": True}})
    assert patched["storage"]["public"] is False
    assert patched["storage"]["encrypted"] is False  # untouched sibling key preserved
    assert patched["iam"]["mfa_enabled"] is True


def test_compare_with_patch_resolves_public_bucket():
    comparison = compare_with_patch(BAD_ENTERPRISE, {"storage": {"public": False}})
    assert "CLOUD-STORAGE-001" in comparison["findings_resolved"]
    assert comparison["score_after"] <= comparison["score_before"]


def test_compare_tradeoff_enterprise_vs_startup_decisions():
    tradeoff = compare_tradeoff(
        BAD_ENTERPRISE,
        {"type": "enterprise", "data_classification": "pii"},
        {"type": "startup", "data_classification": "internal"},
    )
    ent_decisions = {d.finding_id: d.decision for d in tradeoff["context_a"]["decisions"]}
    st_decisions = {d.finding_id: d.decision for d in tradeoff["context_b"]["decisions"]}
    assert "BLOCK" in ent_decisions["CLOUD-STORAGE-001"]
    assert st_decisions["CLOUD-STORAGE-001"] == "MITIGATE"


def test_what_if_top_three_fixes_score_delta():
    comparison = compare_with_patch(BAD_ENTERPRISE, {
        "storage": {"public": False},
        "iam": {"mfa_enabled": True},
        "network": {"open_ports": [22, 80, 443]},
    })
    assert comparison["score_before"] == 100.0
    assert 80 <= comparison["score_after"] <= 85
    assert comparison["score_delta"] >= 15
    assert set(comparison["findings_resolved"]) == {"CLOUD-STORAGE-001", "IAM-001", "NET-001"}


def test_full_remediation_zero_score():
    comparison = compare_configs(BAD_ENTERPRISE, IMPROVED_ENTERPRISE)
    assert comparison["score_after"] == 0.0
    assert comparison["exposure_delta_low"] == comparison["before"]["exposure_low"]

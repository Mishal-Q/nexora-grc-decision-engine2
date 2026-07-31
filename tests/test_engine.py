import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from engine.rule_engine import run_all_rules
from engine.decision_engine import decide_all
from engine.impact_engine import estimate_all
from engine.scenario_engine import run_scenario, compare_configs, compare_tradeoff
from engine.attack_engine import find_attack_chains
from reports.report_generator import build_report
from reports.executive_summary import build_executive_summary
from validation.input_validator import validate_config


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
 
 
def test_validate_config_normalises_unrecognised_org_context_values():
    config = {
        "storage": {"public": True, "encrypted": False, "versioning_enabled": False, "lifecycle_policy_configured": False},
        "iam": {"admin_roles": ["admin"], "mfa_enabled": True, "cross_account_access": False, "wildcard_permissions": False, "password_policy_enforced": True},
        "network": {"open_ports": [443], "public_ip": False, "firewall_rules": ["10.0.0.0/16"], "vpc_configured": True, "resource_type": "database"},
        "logging": {"enabled": True, "log_retention_days": 90, "cloudtrail_active": True, "failed_login_alerting": True},
        "encryption": {"in_transit": True, "key_rotation": True, "at_rest": True, "self_signed_certificates": False},
        "org_context": {"type": "unknown", "data_classification": "mystery"},
    }
    warnings = validate_config(config)
    assert any("defaulting decision logic to 'enterprise'" in w for w in warnings)
    assert any("defaulting to 'sensitive'" in w for w in warnings)
    assert config["org_context"]["type"] == "enterprise"
    assert config["org_context"]["data_classification"] == "sensitive"
 
 
def test_validate_config_warns_on_nested_schema_errors():
    config = {
        "storage": {"public": "yes", "encrypted": "no", "versioning_enabled": "false", "lifecycle_policy_configured": "false"},
        "iam": {"admin_roles": "admin", "mfa_enabled": "maybe", "cross_account_access": "no", "wildcard_permissions": "no", "password_policy_enforced": "no"},
        "network": {"open_ports": "22,3389", "public_ip": "true", "firewall_rules": "0.0.0.0/0", "vpc_configured": "false", "resource_type": 123},
        "logging": {"enabled": "false", "log_retention_days": "30", "cloudtrail_active": "false", "failed_login_alerting": "false"},
        "encryption": {"in_transit": "false", "key_rotation": "false", "at_rest": "false", "self_signed_certificates": "true"},
        "org_context": {"type": "enterprise", "data_classification": "pii"},
    }
    warnings = validate_config(config)
    assert any("'storage.public' should be a boolean" in w for w in warnings)
    assert any("'network.open_ports' should be a list of int" in w for w in warnings)
    assert config["storage"]["public"] is False
    assert config["network"]["open_ports"] == []
 
 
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


def test_decision_accept_startup():
    # Named test from the master plan checklist: confirms ACCEPT for a
    # MEDIUM finding in a startup + non-sensitive-data context, while the
    # SAME finding in an enterprise context is MITIGATED, not accepted.
    from engine.decision_engine import decide
    from models.findings import Finding

    medium_finding = Finding(
        rule_id="CLOUD-STORAGE-003",
        name="No versioning enabled",
        severity="MEDIUM",
        explanation="test",
        policy_id="POL-DATA-003",
        remediation="Enable versioning.",
        category="cloud",
    )
    startup_decision = decide(medium_finding, {"type": "startup", "data_classification": "internal"})
    enterprise_decision = decide(medium_finding, {"type": "enterprise", "data_classification": "sensitive"})

    assert startup_decision.decision == "ACCEPT"
    assert startup_decision.urgency == "MONITOR"
    assert enterprise_decision.decision == "MITIGATE"


def test_no_finding_has_empty_framework_mapping():
    # Regression test: every single rule, across every rule file, must map to
    # at least one NIST CSF or ISO 27001 control with a plain-English meaning.
    # Catches silent policy_registry / framework_mapper gaps before they ship.
    from engine.rule_engine import ALL_RULES
    # Build a config that trips every rule at once so we test the full rule set.
    all_true_config = {
        "storage": {"public": True, "encrypted": False, "versioning_enabled": False, "lifecycle_policy_configured": False},
        "iam": {"admin_roles": ["admin", "root"], "mfa_enabled": False, "cross_account_access": True,
                "wildcard_permissions": True, "password_policy_enforced": False},
        "network": {"open_ports": [22, 23, 3389], "public_ip": True, "firewall_rules": ["0.0.0.0/0"],
                    "vpc_configured": False, "resource_type": "database"},
        "logging": {"enabled": False, "log_retention_days": 0, "cloudtrail_active": False, "failed_login_alerting": False},
        "encryption": {"in_transit": False, "key_rotation": False, "at_rest": False, "self_signed_certificates": True},
        "org_context": {"type": "enterprise", "data_classification": "pii"},
    }
    findings = run_all_rules(all_true_config)
    assert len(findings) >= 18  # sanity check most rules fired
    for f in findings:
        assert len(f.framework_mapping) > 0, f"{f.rule_id} has NO framework mapping — non-negotiable violated"
        for control_id, meaning in f.framework_mapping.items():
            assert len(meaning) > 10, f"{f.rule_id} -> {control_id} has no real plain-English meaning"


def test_governance_style_report_has_org_context():
    result = run_scenario(BAD_STARTUP)
    report = build_report("Startup Test Org", result)
    assert report.org_context["type"] == "startup"
    assert report.risk_score >= 0

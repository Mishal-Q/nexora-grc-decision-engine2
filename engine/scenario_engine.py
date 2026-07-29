"""
engine/scenario_engine.py — Tradeoff / what-if logic.

Two responsibilities:
1. run_scenario(): run the full pipeline (rules -> score -> decisions ->
   impact) for a given config + org_context override, so the SAME
   underlying findings can be evaluated under different organisational
   contexts (startup vs enterprise) to prove the tradeoff engine works.
2. compare_configs(): the what-if simulation — run a "before" config and
   an "after" (patched) config through the full pipeline and return the
   delta: score change, findings resolved, and financial impact delta.
"""

import copy

from engine.rule_engine import run_all_rules
from engine.scoring_engine import calculate_score
from engine.decision_engine import decide_all
from engine.impact_engine import estimate_all, total_exposure


def run_scenario(config: dict, org_context_override: dict = None) -> dict:
    """Runs the full pipeline. If org_context_override is provided, it is
    merged over the config's own org_context — this is what powers the
    startup-vs-enterprise tradeoff comparison without needing two
    physically different config files."""
    working_config = copy.deepcopy(config)
    if org_context_override:
        working_config["org_context"] = {
            **working_config.get("org_context", {}),
            **org_context_override,
        }

    findings = run_all_rules(working_config)
    score = calculate_score(findings)
    impacts = estimate_all(findings, working_config["org_context"])
    impacts_by_finding = {i.finding_id: i for i in impacts}
    decisions = decide_all(findings, working_config["org_context"], impacts_by_finding)
    exposure_low, exposure_high = total_exposure(impacts)

    return {
        "org_context": working_config["org_context"],
        "findings": findings,
        "score": score,
        "decisions": decisions,
        "impacts": impacts,
        "exposure_low": exposure_low,
        "exposure_high": exposure_high,
    }


def compare_tradeoff(config: dict, context_a: dict, context_b: dict) -> dict:
    """Runs the SAME technical findings under two different org contexts
    and returns both decision sets side by side — this is the core proof
    that Nexora understands risk tolerance, not just severity."""
    result_a = run_scenario(config, context_a)
    result_b = run_scenario(config, context_b)
    return {"context_a": result_a, "context_b": result_b}


def _deep_merge(base: dict, patch: dict) -> dict:
    """Recursively merge patch into a deep copy of base."""
    result = copy.deepcopy(base)
    for key, value in patch.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def apply_config_patch(config: dict, patch: dict) -> dict:
    """Return a new config with a nested patch applied (what-if / sandbox use).

    Example:
        apply_config_patch(config, {"storage": {"public": False}, "iam": {"mfa_enabled": True}})
    """
    return _deep_merge(config, patch)


def compare_with_patch(before_config: dict, patch: dict) -> dict:
    """What-if simulation via a config patch rather than a full second config file."""
    after_config = apply_config_patch(before_config, patch)
    result = compare_configs(before_config, after_config)
    result["patch_applied"] = patch
    return result


def compare_configs(before_config: dict, after_config: dict) -> dict:
    """The what-if simulation. Runs a 'before' and 'after' config through
    the identical pipeline and returns the delta."""
    before = run_scenario(before_config)
    after = run_scenario(after_config)

    before_ids = {f.rule_id for f in before["findings"]}
    after_ids = {f.rule_id for f in after["findings"]}
    resolved_ids = before_ids - after_ids
    new_ids = after_ids - before_ids

    score_delta = round(before["score"]["normalised_score"] - after["score"]["normalised_score"], 1)
    exposure_delta_low = before["exposure_low"] - after["exposure_low"]
    exposure_delta_high = before["exposure_high"] - after["exposure_high"]

    return {
        "before": before,
        "after": after,
        "score_before": before["score"]["normalised_score"],
        "score_after": after["score"]["normalised_score"],
        "score_delta": score_delta,
        "findings_resolved": sorted(resolved_ids),
        "findings_newly_introduced": sorted(new_ids),
        "exposure_delta_low": exposure_delta_low,
        "exposure_delta_high": exposure_delta_high,
        "remaining_findings": sorted(after_ids),
    }

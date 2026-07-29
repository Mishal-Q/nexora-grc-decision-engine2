"""
main.py — Nexora entry point.

Runs the full pipeline end to end for a single config file:
    input JSON -> validate -> rules -> score -> decisions -> impact
    -> attack chains -> Report -> executive summary

Usage:
    python main.py sample_inputs/bad_config_enterprise.json
    python main.py sample_inputs/bad_config_enterprise.json --org-name "Acme Corp"
    python main.py sample_inputs/bad_config_enterprise.json --compare sample_inputs/improved_config_enterprise.json
    python main.py sample_inputs/bad_config_enterprise.json --patch '{"storage":{"public":false},"iam":{"mfa_enabled":true}}'
"""

import argparse
import json
import sys

from validation.input_validator import validate_config, ConfigValidationError
from engine.scenario_engine import run_scenario, compare_configs, compare_with_patch
from reports.report_generator import build_report
from reports.executive_summary import build_executive_summary


def load_config(path: str) -> dict:
    with open(path, "r") as f:
        return json.load(f)


def run_pipeline(config: dict, org_name: str = "Sample Organisation"):
    warnings = validate_config(config)
    scenario_result = run_scenario(config)
    report = build_report(org_name, scenario_result)
    exec_summary = build_executive_summary(report)
    return report, exec_summary, warnings


def print_human_readable(report, exec_summary, warnings):
    print("=" * 78)
    print(f"NEXORA CLOUD GRC DECISION ENGINE — {report.org_name}")
    print("=" * 78)
    if warnings:
        print("\n[VALIDATION WARNINGS]")
        for w in warnings:
            print(f"  - {w}")

    print(f"\nRISK SCORE: {report.risk_score}/100 — {report.score_band}")
    print(f"  {report.score_band_meaning}")
    print(f"\n{report.score_explanation}")

    print(f"\nFINDINGS ({len(report.findings)}):")
    for f in report.findings:
        print(f"  [{f.severity:>8}] {f.rule_id:<18} {f.name}")

    print(f"\nDECISIONS:")
    for d in report.decisions:
        print(f"  {d.finding_id:<18} -> {d.decision:<15} ({d.urgency}) — owner: {d.owner}")

    print(f"\nTOTAL FINANCIAL EXPOSURE: £{report.total_financial_exposure_low:,} – £{report.total_financial_exposure_high:,}")

    if report.attack_chains:
        print(f"\nATTACK CHAINS DETECTED ({len(report.attack_chains)}):")
        for c in report.attack_chains:
            print(f"  {c['chain_id']}: {c['name']}")

    print("\n" + "=" * 78)
    print("EXECUTIVE SUMMARY")
    print("=" * 78)
    print(exec_summary["overall_summary"])
    print(f"\nTotal financial exposure: {exec_summary['total_financial_exposure']}")
    print("\nTop findings:")
    for tf in exec_summary["top_findings"]:
        print(f"  - {tf}")
    print("\nPriority actions:")
    for pa in exec_summary["priority_actions"]:
        print(f"  - [{pa['urgency']}] {pa['action']} (Owner: {pa['owner']})")
    print(f"\nIf ignored: {exec_summary['consequence_if_ignored']}")
    print(f"\nNext 30 days: {exec_summary['next_30_days']}")


def main():
    parser = argparse.ArgumentParser(description="Run the Nexora GRC decision engine on a cloud config.")
    parser.add_argument("config_path", help="Path to a cloud config JSON file")
    parser.add_argument("--org-name", default="Sample Organisation", help="Organisation name for the report")
    parser.add_argument("--json", action="store_true", help="Output raw JSON instead of human-readable text")
    parser.add_argument(
        "--compare",
        metavar="AFTER_CONFIG",
        help="Run what-if simulation: compare CONFIG_PATH against a second (remediated) config file",
    )
    parser.add_argument(
        "--patch",
        metavar="PATCH_JSON",
        help='Run what-if simulation via inline patch JSON, e.g. \'{"storage":{"public":false}}\'',
    )
    args = parser.parse_args()

    try:
        config = load_config(args.config_path)
    except FileNotFoundError:
        print(f"ERROR: file not found: {args.config_path}", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"ERROR: invalid JSON in {args.config_path}: {e}", file=sys.stderr)
        sys.exit(1)

    if args.compare and args.patch:
        print("ERROR: use either --compare or --patch, not both", file=sys.stderr)
        sys.exit(1)

    if args.compare:
        try:
            after_config = load_config(args.compare)
            validate_config(after_config)
        except FileNotFoundError:
            print(f"ERROR: file not found: {args.compare}", file=sys.stderr)
            sys.exit(1)
        except json.JSONDecodeError as e:
            print(f"ERROR: invalid JSON in {args.compare}: {e}", file=sys.stderr)
            sys.exit(1)
        except ConfigValidationError as e:
            print(f"ERROR: after-config validation failed: {e}", file=sys.stderr)
            sys.exit(1)

        try:
            validate_config(config)
        except ConfigValidationError as e:
            print(f"ERROR: config validation failed: {e}", file=sys.stderr)
            sys.exit(1)

        comparison = compare_configs(config, after_config)
        if args.json:
            print(json.dumps(comparison, indent=2, default=str))
        else:
            print("=" * 78)
            print("NEXORA WHAT-IF SIMULATION")
            print("=" * 78)
            print(f"Score: {comparison['score_before']}/100 -> {comparison['score_after']}/100  (delta: -{comparison['score_delta']})")
            print(f"Financial exposure removed: £{comparison['exposure_delta_low']:,} – £{comparison['exposure_delta_high']:,}")
            if comparison["findings_resolved"]:
                print(f"Findings resolved: {', '.join(comparison['findings_resolved'])}")
            if comparison["remaining_findings"]:
                print(f"Findings remaining: {', '.join(comparison['remaining_findings'])}")
        return

    if args.patch:
        try:
            patch = json.loads(args.patch)
            validate_config(config)
        except json.JSONDecodeError as e:
            print(f"ERROR: invalid patch JSON: {e}", file=sys.stderr)
            sys.exit(1)
        except ConfigValidationError as e:
            print(f"ERROR: config validation failed: {e}", file=sys.stderr)
            sys.exit(1)

        comparison = compare_with_patch(config, patch)
        if args.json:
            print(json.dumps(comparison, indent=2, default=str))
        else:
            print("=" * 78)
            print("NEXORA WHAT-IF SIMULATION (PATCH)")
            print("=" * 78)
            print(f"Patch applied: {json.dumps(patch)}")
            print(f"Score: {comparison['score_before']}/100 -> {comparison['score_after']}/100  (delta: -{comparison['score_delta']})")
            print(f"Financial exposure removed: £{comparison['exposure_delta_low']:,} – £{comparison['exposure_delta_high']:,}")
            if comparison["findings_resolved"]:
                print(f"Findings resolved: {', '.join(comparison['findings_resolved'])}")
        return

    try:
        report, exec_summary, warnings = run_pipeline(config, args.org_name)
    except ConfigValidationError as e:
        print(f"ERROR: config validation failed: {e}", file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps({
            "report": report.to_dict(),
            "executive_summary": exec_summary,
            "warnings": warnings,
        }, indent=2))
    else:
        print_human_readable(report, exec_summary, warnings)


if __name__ == "__main__":
    main()

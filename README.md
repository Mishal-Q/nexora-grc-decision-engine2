# Nexora — Cloud GRC Decision Engine

> Most cloud security tools tell you what is wrong. They don't tell you what to do about it, who should own it, or what it costs the business if nothing happens. Nexora does.

[![Tests](https://img.shields.io/badge/tests-22%20passing-brightgreen)]()
[![Frameworks](https://img.shields.io/badge/frameworks-NIST%20CSF%20%7C%20ISO%2027001-blue)]()
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)]()

---

## 1. Problem

Existing cloud security scanners produce **findings**: a list of misconfigurations tagged CRITICAL, HIGH, MEDIUM, or LOW. That is where most tools stop. In practice, a severity label answers "is this bad?" — it does not answer the three questions a GRC analyst is actually paid to answer:

- What should be done about this, specifically?
- Why this action, and not a less disruptive alternative?
- What does it cost the business — in dollars, not just risk — if we act, or if we don't?

Nexora exists to close that gap: it converts cloud misconfigurations into **business decisions**.

## 2. Why This Project Exists

A student project produces findings. A professional GRC tool produces decisions. Every module in this repository was built to serve that distinction — the rule engine detects, but the decision engine, impact engine, and scenario engine are what turn detection into something an executive can act on in under two minutes.

## 3. Who It Is For

- GRC analysts and cloud security teams triaging findings
- CISO offices needing executive-ready reporting, not raw scan output
- Anyone evaluating cloud risk who needs to justify a decision to a non-technical stakeholder

## 4. What It Does

Nexora takes a structured cloud configuration (JSON) and runs it through five rule categories (storage, IAM, network, logging, encryption). Each finding is scored, mapped to specific NIST CSF and ISO 27001 controls with plain-English explanations, and converted into one of five decisions — **BLOCK, MITIGATE, REVIEW, ACCEPT, or ESCALATE** — with a stated reason, urgency, owner, and the alternatives that were explicitly rejected. A business impact layer translates each finding into an estimated financial exposure range and fix cost. A what-if simulator shows exactly how much risk and financial exposure disappear when specific fixes are applied. Everything rolls up into a plain-English executive report.

## 5. Demo Screenshots

> Screenshots are captured by running `streamlit run streamlit_app.py` locally and are not embedded in this generated copy of the README — see [How to Run](#12-how-to-run) below. Recommended shots to capture and drop into `screenshots/`: the Findings page (severity badges + framework tags visible), the Decisions page (BLOCK/MITIGATE/ACCEPT colour-coded with reasons), the Business Impact page (financial exposure chart), the What-If Simulation page (before/after score delta), and the Executive Report page.

## 6. Example Input

```json
{
  "storage": { "public": true, "encrypted": false },
  "iam": { "admin_roles": ["admin", "root"], "mfa_enabled": false },
  "network": { "open_ports": [22, 80, 443, 3389], "firewall_rules": ["0.0.0.0/0"] },
  "logging": { "enabled": false, "cloudtrail_active": false },
  "encryption": { "in_transit": false, "at_rest": false },
  "org_context": { "type": "enterprise", "data_classification": "pii", "compliance_required": ["gdpr"] }
}
```

## 7. Example Output

```
RISK SCORE: 100.0/100 — CRITICAL

CLOUD-STORAGE-001 -> BLOCK + ESCALATE (IMMEDIATE) — owner: Cloud Platform Team
  Reason: CRITICAL finding in an enterprise environment handling pii data
          exceeds acceptable risk tolerance outright.
  Why not MITIGATE: severity and data sensitivity combined leave no
          acceptable residual risk while the system remains live.
  Consequence if ignored: a high-likelihood breach or full-environment
          compromise.

TOTAL FINANCIAL EXPOSURE: £581,400 – £3,618,000
```

The **same finding**, run through the identical rule against a startup context with unconfirmed sensitive data, returns `MITIGATE (URGENT)` instead — see [docs/case_study.md](docs/case_study.md) for the full walkthrough of why.

## 8. Architecture

See [docs/architecture.md](docs/architecture.md) for the full pipeline diagram. In short:

```
config.json → input_validator → rule_engine → [scoring_engine, decision_engine, impact_engine]
            → attack_engine + scenario_engine → report_generator → executive_summary
            → main.py (CLI) / streamlit_app.py (interactive demo)
```

Both the CLI and the Streamlit demo call the exact same `engine.scenario_engine.run_scenario()` function — there is no separate "demo-only" logic.

## 9. Framework Mapping

Every finding maps to specific control IDs, not just framework names:

- **NIST Cybersecurity Framework (CSF):** PR.AC-1, PR.AC-3, PR.AC-4, PR.AC-5, PR.AC-6, PR.DS-1, PR.DS-2, PR.IP-4, DE.AE-3, RS.MI-1
- **ISO/IEC 27001:2013:** A.9.1.2, A.9.2.3, A.9.4.2, A.9.4.3, A.10.1.1, A.10.1.2, A.12.3.1, A.12.4.1, A.12.4.3, A.13.1.1, A.13.1.3

Each control ID returned by `policy/framework_mapper.py` is paired with a one-sentence plain-English meaning — never an ID alone.

## 10. Case Study

**"Cloud Storage Exposure and Account Takeover Risk in a Regulated Enterprise Environment"** — a fintech startup 5 days from launch discovers a public storage bucket of uncertain sensitivity, no MFA on admin accounts, and an open RDP port. Walks through Nexora's findings, the BLOCK+ESCALATE decision and its rejected alternatives, the financial exposure calculation, and what changes when the same finding is re-run under startup vs. enterprise context.

Full write-up: [docs/case_study.md](docs/case_study.md)

## 11. Limitations

Nexora evaluates structured configuration files, not live cloud accounts; financial estimates are illustrative planning ranges, not actuarial figures; the tradeoff engine uses a simplified organisational context model; attack path logic covers common patterns, not full threat modelling. Full, honest list: [docs/limitations.md](docs/limitations.md)

## 12. How to Run

Requires Python 3.10+.

```bash
git clone <this-repo-url>
cd nexora-grc-decision-engine
pip install -r requirements.txt

# Run the CLI pipeline on a sample config
python main.py sample_inputs/bad_config_enterprise.json --org-name "Acme Fintech Ltd"

# Run the same pipeline and get raw JSON output
python main.py sample_inputs/bad_config_enterprise.json --json

# Launch the interactive 6-page demo
streamlit run streamlit_app.py

# Run the test suite (22 tests)
pytest tests/ -v

# What-if simulation via CLI (compare two configs or apply an inline patch)
python main.py sample_inputs/bad_config_enterprise.json --compare sample_inputs/improved_config_enterprise.json
python main.py sample_inputs/bad_config_enterprise.json --patch '{"storage":{"public":false},"iam":{"mfa_enabled":true}}'
```

## 13. Future Improvements

- Live cloud provider API integration (AWS Config / Azure Resource Graph / GCP Asset Inventory) instead of static JSON input
- Ticketing system integration (Jira, ServiceNow) so decisions become tracked work items automatically
- Continuous re-assessment on config change, with trend tracking over time
- A learned/tunable organisational risk-tolerance profile instead of the current fixed decision table
- Optional integration bridge with an AI-system governance module for organisations running AI workloads on the scanned cloud infrastructure

---

## Repository Structure

```
nexora-grc-decision-engine/
├── main.py                        # CLI entry point — full pipeline
├── streamlit_app.py                # Interactive 6-page demo
├── config.py                       # Weights, thresholds, financial ranges
├── engine/
│   ├── rule_engine.py               # Orchestrates all rules -> Finding[]
│   ├── scoring_engine.py            # Weighted, normalised 0-100 score
│   ├── decision_engine.py           # Finding + context -> Decision
│   ├── impact_engine.py             # Finding -> financial exposure
│   ├── scenario_engine.py           # Tradeoff + what-if simulation
│   ├── attack_engine.py             # Breach-chain narratives
│   └── explain_engine.py            # Plain-English helpers
├── rules/                           # cloud, iam, network, logging, encryption
├── policy/                          # policy_registry.py, framework_mapper.py
├── validation/                      # input_validator.py, deduplication.py
├── models/                          # Finding, Decision, ImpactEstimate, Report
├── reports/                         # report_generator.py, executive_summary.py
├── sample_inputs/                   # 3 sample configs (bad/improved/startup)
├── tests/                           # 22 pytest tests
└── docs/                            # architecture, case study, validation, limitations
```

## Test Coverage

22 tests across `tests/test_rule_engine.py` and `tests/test_engine.py`, covering: rule detection (22 rules), framework mapping plain-English output, score improvement on remediation, decision-by-org-context divergence, mandatory decision fields, impact scaling by data sensitivity, attack chain detection, config-patch what-if simulation, tradeoff comparison, and executive-report jargon exclusion.

```bash
pytest tests/ -v
# 22 passed
```

# Architecture

## Pipeline flow

```
                 ┌─────────────────────┐
   cloud config  │  validation/         │
   (JSON) ─────► │  input_validator.py  │
                 └──────────┬───────────┘
                            │ validated config
                            ▼
                 ┌─────────────────────┐
                 │  engine/             │
                 │  rule_engine.py      │◄── rules/cloud_rules.py
                 │  (orchestrator)      │◄── rules/iam_rules.py
                 └──────────┬───────────┘◄── rules/network_rules.py
                            │            ◄── rules/logging_rules.py
                            │ Finding[]  ◄── rules/encryption_rules.py
                            │            (each rule pulls its framework
                            │             mapping from policy/framework_mapper.py
                            │             and policy/policy_registry.py)
                            ▼
        ┌───────────────────┼───────────────────┐
        ▼                   ▼                   ▼
┌───────────────┐  ┌────────────────┐  ┌──────────────────┐
│ scoring_engine │  │ decision_engine │  │  impact_engine    │
│ .py            │  │ .py             │  │  .py               │
│ -> score 0-100 │  │ -> Decision[]   │  │  -> ImpactEstimate[]│
└───────┬────────┘  └────────┬────────┘  └─────────┬──────────┘
        │                    │                       │
        └────────────────────┼───────────────────────┘
                              ▼
                 ┌─────────────────────┐
                 │ attack_engine.py     │  -> breach-chain narratives
                 │ scenario_engine.py   │  -> tradeoff + what-if delta
                 └──────────┬───────────┘
                            ▼
                 ┌─────────────────────┐
                 │ reports/              │
                 │ report_generator.py   │  -> Report object
                 │ executive_summary.py  │  -> plain-English summary
                 └──────────┬───────────┘
                            ▼
              ┌─────────────┴─────────────┐
              ▼                           ▼
      main.py (CLI output)      streamlit_app.py (interactive demo,
                                 6 pages, same pipeline, no separate logic)
```

## Design principles

- **Single source of truth for logic.** `streamlit_app.py` and `main.py` both call the exact same `engine.scenario_engine.run_scenario()` function — the demo UI never re-implements or mocks engine behaviour.
- **Rules are pure functions.** Every rule in `rules/*.py` takes a config dict and returns a `Finding` or `None`. No rule has side effects or depends on execution order.
- **Models are the contract.** `models/findings.py`, `models/decisions.py`, `models/impact.py`, `models/reports.py` define dataclasses that every downstream engine consumes — nothing passes raw dicts between modules.
- **Config-driven constants.** Severity weights, score bands, financial ranges, and thresholds all live in `config.py`, not scattered as magic numbers through the engine.
- **The decision engine is explicit, not a black box.** The full org-context × severity × data-classification decision table is documented directly in the `engine/decision_engine.py` docstring.

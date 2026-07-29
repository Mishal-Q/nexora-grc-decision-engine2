# Limitations

Writing limitations is not admitting weakness — it is demonstrating professional maturity. A practitioner who cannot articulate the limits of their own tool is dangerous; one who can is trustworthy. The following are honest, specific statements about what Nexora cannot currently do.

1. **Nexora does not connect to live cloud accounts.** It evaluates structured configuration files (JSON) only. A production-grade version would require direct integration with cloud provider APIs (AWS Config, Azure Resource Graph, GCP Asset Inventory) to assess a live environment rather than a point-in-time export.

2. **Financial impact estimates are illustrative planning ranges, not actuarial or legal figures.** They are derived from severity and data-classification multipliers defined in `config.py`, based on general patterns from published breach-cost research. Actual costs depend on real data volumes, regulatory jurisdiction, breach extent, contractual obligations, and legal counsel input — none of which Nexora has access to.

3. **The tradeoff engine uses a simplified organisational context model** (`type`, `data_classification`, `compliance_required`, `maturity_level`). Real-world risk decisions require additional inputs Nexora does not model, including specific contractual SLAs, cyber insurance coverage and exclusions, and actual board-level risk appetite.

4. **Attack path logic identifies common, pre-defined chain patterns** (`engine/attack_engine.py`) rather than performing genuine threat modelling or emulating real attacker tradecraft. It demonstrates systems thinking about how findings compound, but it is not a substitute for a red-team exercise or formal threat model.

5. **The rule set covers common, high-frequency misconfigurations** across five categories (storage, IAM, network, logging, encryption). It does not cover every possible cloud security control, provider-specific edge cases, novel attack vectors, or zero-day exploits.

6. **Deduplication logic is deliberately narrow.** Only explicitly registered overlap groups (see `validation/deduplication.py`) are collapsed for scoring purposes. A more sophisticated version would need semantic overlap detection rather than a hand-maintained list.

7. **Nexora assesses configuration state, not runtime behaviour.** A resource can pass every static rule and still be misused at runtime (e.g. a correctly-scoped IAM role whose credentials are exfiltrated via an application vulnerability) — that class of risk is outside this tool's scope entirely.

8. **The decision engine's org-context logic is rule-based, not learned.** It reflects a defensible, explicit policy (see `engine/decision_engine.py` docstring for the full table) but is not adaptive to an individual organisation's actual historical risk tolerance or past decisions.

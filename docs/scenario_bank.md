Limitations

Writing limitations is not admitting weakness — it is demonstrating professional maturity. A practitioner who cannot articulate the limits of their own tool is dangerous; one who can is trustworthy. The following are honest, specific statements about what Nexora cannot currently do.





Nexora does not connect to live cloud accounts. It evaluates structured configuration files (JSON) only. A production-grade version would require direct integration with cloud provider APIs (AWS Config, Azure Resource Graph, GCP Asset Inventory) to assess a live environment rather than a point-in-time export.



Financial impact estimates are illustrative planning ranges, not actuarial or legal figures. They are derived from severity and data-classification multipliers defined in config.py, based on general patterns from published breach-cost research. Actual costs depend on real data volumes, regulatory jurisdiction, breach extent, contractual obligations, and legal counsel input — none of which Nexora has access to.



The tradeoff engine uses a simplified organisational context model (type, data_classification, compliance_required, maturity_level). Real-world risk decisions require additional inputs Nexora does not model, including specific contractual SLAs, cyber insurance coverage and exclusions, and actual board-level risk appetite.



Attack path logic identifies common, pre-defined chain patterns (engine/attack_engine.py) rather than performing genuine threat modelling or emulating real attacker tradecraft. It demonstrates systems thinking about how findings compound, but it is not a substitute for a red-team exercise or formal threat model.



The rule set covers common, high-frequency misconfigurations across five categories (storage, IAM, network, logging, encryption). It does not cover every possible cloud security control, provider-specific edge cases, novel attack vectors, or zero-day exploits.



Deduplication logic is deliberately narrow. Only explicitly registered overlap groups (see validation/deduplication.py) are collapsed for scoring purposes. A more sophisticated version would need semantic overlap detection rather than a hand-maintained list.



Nexora assesses configuration state, not runtime behaviour. A resource can pass every static rule and still be misused at runtime (e.g. a correctly-scoped IAM role whose credentials are exfiltrated via an application vulnerability) — that class of risk is outside this tool's scope entirely.



The decision engine's org-context logic is rule-based, not learned. It reflects a defensible, explicit policy (see engine/decision_engine.py docstring for the full table) but is not adaptive to an individual organisation's actual historical risk tolerance or past decisions.



Where This Tool Can Fail (pushed further, deliberately)

Writing "no known bugs" is not the same as writing limitations. The following are specific failure modes, not general caveats:





False positives are possible on legitimate architecture. For example, NET-005 (public IP on a database instance) will fire even if that "database" is intentionally public-facing (e.g. a managed read-replica behind its own auth layer, or a deliberately public reference dataset). Nexora has no way to distinguish "misconfigured" from "unusual but intentional" — a human reviewer must make that call, which is why every decision includes a rejected_alternatives and change_condition field rather than a silent auto-fix.



Financial impact estimates can systematically underestimate cost for high-profile or repeat-offender organisations. The impact engine's ranges assume a single, first-time incident. They do not account for compounding reputational damage from a second breach within a short window, contractual penalty clauses with enterprise customers, or class-action litigation risk in regulated sectors — all of which can push real costs well above the modelled upper bound.



The tool cannot see business nuance that isn't in the config. A BLOCK decision on a public bucket assumes blocking is operationally safe. In reality, blocking might break a live customer-facing feature, trigger an SLA breach with a paying customer, or conflict with a contractual data-sharing agreement — none of which appears anywhere in a cloud configuration file. This is precisely why the case study and scenario bank (docs/scenario_bank.md) exist: to make explicit that a GRC analyst must weigh Nexora's output against context Nexora cannot see, not treat its decision as final.


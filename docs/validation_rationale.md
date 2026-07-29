# Validation Rationale

For each major rule in Nexora, this document explains **why the rule exists**, **what framework support backs it**, **what happens if it's ignored**, and **when the decision might differ**. This is the document to reference in an interview when asked "why did you build it this way?" — it demonstrates GRC reasoning, not just code.

---

### CLOUD-STORAGE-001 — Public storage bucket

**Why this rule exists:** Object storage buckets with public access allow any internet user to read, enumerate, or download data. This is one of the most common root causes of large-scale data breaches (e.g. Capital One 2019, numerous unsecured S3 bucket incidents).

**Framework support:** NIST CSF PR.AC-3 (remote access management); ISO 27001 A.13.1.1 (network security).

**Consequence if ignored:** Data exfiltration, regulatory breach notification obligation (GDPR Article 5 — data confidentiality), reputational damage, potential regulator fine.

**When the decision might differ:** In a startup demo environment with explicitly non-sensitive synthetic data and a documented, time-limited exception, this may be temporarily accepted rather than blocked — see the tradeoff logic in `engine/decision_engine.py`.

---

### IAM-001 — Admin role without MFA

**Why this rule exists:** Password-only authentication on privileged accounts means a single phished, leaked, or brute-forced credential grants full administrative control — no second factor stands in the way.

**Framework support:** NIST CSF PR.AC-1 (identity and credential management); ISO 27001 A.9.4.2 (secure log-on procedures).

**Consequence if ignored:** Account takeover leading to full environment compromise, data exfiltration, or destructive action (e.g. resource deletion, ransomware deployment).

**When the decision might differ:** Rarely — MFA on privileged accounts is treated as a near-universal baseline regardless of org size. Even in the startup tradeoff path, this finding is MITIGATED urgently rather than accepted, because the fix cost is effectively zero (a policy toggle) relative to the risk it closes.

---

### NET-001 — RDP (3389) open to 0.0.0.0/0

**Why this rule exists:** Remote Desktop Protocol is one of the most actively scanned and brute-forced ports on the public internet, and is a common initial access vector for ransomware operators.

**Framework support:** NIST CSF PR.AC-5 (network integrity / segregation); ISO 27001 A.13.1.3 (information transfer protection).

**Consequence if ignored:** Brute-force compromise of the exposed host, frequently followed by lateral movement and/or ransomware deployment (see attack chain CHAIN-003).

**When the decision might differ:** If the organisation can demonstrate the port is genuinely required (e.g. legacy Windows infrastructure with no bastion available) *and* the source is restricted to a narrow, documented IP range rather than 0.0.0.0/0, severity would be reassessed — the rule as written specifically targets unrestricted exposure, not RDP use in general.

---

### LOG-001 — Logging disabled entirely

**Why this rule exists:** Without logging, an organisation has no way to determine whether a breach occurred, what was accessed, or when — every incident becomes a guessing game rather than an investigation.

**Framework support:** NIST CSF DE.AE-3 (event data aggregation and correlation); ISO 27001 A.12.4.1 (event logging).

**Consequence if ignored:** Extended breach dwell time, inability to meet regulatory breach-notification obligations (which typically require organisations to state what data was accessed), and inability to scope the true extent of an incident.

**When the decision might differ:** This finding is never accepted outright in Nexora's current logic — even in the startup path it is mitigated urgently, because logging is cheap to enable and its absence directly undermines every other control's effectiveness (this is why it appears in 3 of 4 attack chains in `engine/attack_engine.py`).

---

### ENC-001 — Data at rest not encrypted

**Why this rule exists:** Without encryption at rest, any exposure of the underlying storage media, a snapshot, or a misconfigured backup makes data immediately readable with no additional barrier.

**Framework support:** NIST CSF PR.DS-1 (data-at-rest protection); ISO 27001 A.10.1.1 (cryptographic controls policy).

**Consequence if ignored:** Any secondary exposure (backup leak, snapshot misconfiguration, decommissioned-disk resale) becomes a full data breach rather than a contained incident.

**When the decision might differ:** For genuinely public, non-sensitive data (e.g. a public documentation bucket), this finding would still fire but the impact estimate — and therefore urgency — would be materially lower under Nexora's data-classification multiplier, which is the intended behaviour rather than an exception to the rule.

---

## General note on rule scope

This rule set covers common, high-frequency cloud misconfigurations. It intentionally does not attempt to cover every possible cloud security control — see `docs/limitations.md` for an explicit statement of what is out of scope.

---

## Limitations (explicit)

Nexora evaluates **static configuration files**, not live cloud provider APIs. A production deployment would require direct integration with AWS Config, Azure Resource Graph, or GCP Asset Inventory to confirm findings against the current state of an account.

Financial exposure ranges (ALE) are **illustrative planning estimates** derived from severity × data-classification multipliers. They are not actuarial figures, legal assessments, or jurisdiction-specific GDPR fine calculations. Real estimates require actual data volumes, contractual obligations, and legal counsel input.

The organisational context model (`startup` vs `enterprise`, `data_classification`) is deliberately simplified. Real GRC decisions also weigh board risk appetite, cyber insurance terms, contractual SLAs, and active threat intelligence — none of which Nexora currently ingests.

Attack path logic (`engine/attack_engine.py`) covers four common breach-chain patterns. It does not replace formal threat modelling, red-team exercises, or MITRE ATT&CK mapping.

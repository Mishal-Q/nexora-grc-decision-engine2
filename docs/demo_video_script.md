# 2-Minute Demo Video Script — Nexora

Record with `streamlit run streamlit_app.py` open, sample config = "Bad Enterprise Config", org name = "Acme Fintech Ltd". All numbers below are pulled directly from a real run of the engine, not placeholders — say them exactly as written.

---

**[0:00–0:15] Open with the problem**
*(Upload page on screen)*
> "Most cloud security tools tell you what is wrong. They stop there. Nexora is different — for every finding, it tells you what to do, why, and what it costs the business if you don't."

**[0:15–0:35] Show the input**
*(Sidebar — select "Bad Enterprise Config", click through to Findings page)*
> "I'm loading a cloud configuration for a fintech company — public storage, no MFA on admin accounts, an open RDP port, logging disabled. Nexora finds twenty issues across five categories: storage, IAM, network, logging, and encryption."

**[0:35–1:05] Show the findings and decisions**
*(Findings page, then Decisions page)*
> "Overall risk score: 100 out of 100 — CRITICAL. But Nexora doesn't stop at severity. Look at the public bucket finding: the decision is BLOCK plus ESCALATE, immediate urgency, owned by the Cloud Platform Team. And it tells you *why* — why not mitigate, why not accept — not just what the rule is."

**[1:05–1:25] Show the business impact**
*(Business Impact page)*
> "Total financial exposure across all twenty findings: five hundred eighty-one thousand to three point six million pounds. Total fix cost to remediate everything: a few thousand pounds. That's the number that gets a CFO's attention."

**[1:25–1:50] Show the what-if simulation**
*(What-If page — toggle "Apply ALL fixes")*
> "Here's the part that makes this a decision tool, not just a scanner. If I apply full remediation, the score drops from 100 to zero, and the entire £3.6 million exposure range disappears. And critically — the exact same public-bucket finding, run against a startup with unconfirmed sensitive data instead of an enterprise with confirmed PII, gets a different decision: MITIGATE instead of BLOCK. Same technical risk, different business context, different call — because risk tolerance isn't the same everywhere."

**[1:50–2:00] Close with the executive report**
*(Executive Report page)*
> "Finally, Nexora generates a one-page executive report — no rule IDs, no jargon — that any CISO can hand straight to their CFO. That's Nexora: from technical finding to business decision, end to end."

---

### Recording notes
- Keep cursor movements slow and deliberate — pause 1–2 seconds on each page before talking.
- Zoom browser to ~110% before recording so text is legible on a compressed video export.
- Record audio separately if possible and sync in editing — cleaner than talking live over clicks.
- Export at 1080p, keep total runtime under 2:15 including the cold open.

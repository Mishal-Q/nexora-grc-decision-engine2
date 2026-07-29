# Portfolio Page Copy — Nexora Section

Use this as the copy block for the Nexora section of your portfolio landing page (GitHub Pages / Notion / plain HTML).

---

## Nexora — Cloud GRC Decision Engine

*A cloud misconfiguration scanner that produces business decisions, not just findings.*

Nexora takes a cloud configuration and runs it through five rule categories — storage, IAM, network, logging, encryption — mapping every finding to specific NIST CSF and ISO 27001 controls. Instead of stopping at a severity label, it produces one of five decisions (BLOCK, MITIGATE, REVIEW, ACCEPT, ESCALATE), each with a stated reason, a named owner, an urgency window, and — critically — an explanation of *why the alternatives were rejected*. A business impact layer converts every finding into an estimated financial exposure range, and a what-if simulator shows exactly how much risk disappears when specific fixes are applied.

The same underlying technical finding produces different decisions depending on organisational context: a public storage bucket in an enterprise handling confirmed PII is BLOCKED immediately; the identical finding in a resource-constrained startup with unconfirmed data sensitivity is MITIGATED urgently instead — because risk tolerance isn't the same everywhere, and a GRC tool that can't reflect that isn't modelling risk, it's modelling a checklist.

**Frameworks covered:** NIST CSF, ISO/IEC 27001
**Stack:** Python, Streamlit
**Test coverage:** 15 passing tests

[GitHub Repo](#) · [2-Minute Demo Video](#) · [Full Case Study](#)

---

### Suggested layout on the page
- Hero: one annotated screenshot of the Decisions page (score + BLOCK badge visible)
- One paragraph (above) + the three link buttons
- Below the fold: a downloadable sample executive report (PDF or the JSON export from the app's "Download report" button)

"""
streamlit_app.py — Nexora interactive demo.

Six pages: Upload -> Findings -> Decisions -> Business Impact ->
What-If Simulation -> Executive Report. This is the file a reviewer or
recruiter will actually click through, so every page renders directly
from the same engine pipeline used by main.py — nothing here is mocked.

Run with:  streamlit run streamlit_app.py
"""

import json
import copy

import streamlit as st
import pandas as pd

from validation.input_validator import validate_config, ConfigValidationError
from engine.scenario_engine import run_scenario, compare_configs, compare_with_patch, apply_config_patch
from reports.report_generator import build_report
from reports.executive_summary import build_executive_summary
from config import APP_NAME, APP_TAGLINE, FRAMEWORKS_COVERED

st.set_page_config(page_title=f"{APP_NAME} — {APP_TAGLINE}", page_icon="🛡️", layout="wide")

SEVERITY_COLORS = {"CRITICAL": "#7A0C0C", "HIGH": "#C1440E", "MEDIUM": "#B8860B", "LOW": "#2E6B4F"}
DECISION_COLORS = {
    "BLOCK": "#7A0C0C", "BLOCK + ESCALATE": "#4A0505", "ESCALATE": "#4A0505",
    "MITIGATE": "#C1440E", "REVIEW": "#B8860B", "ACCEPT": "#2E6B4F",
}

SAMPLE_FILES = {
    "Bad Enterprise Config (main demo)": "sample_inputs/bad_config_enterprise.json",
    "Improved Enterprise Config (post-remediation)": "sample_inputs/improved_config_enterprise.json",
    "Bad Startup Config (tradeoff demo)": "sample_inputs/bad_config_startup.json",
}


def badge(text: str, color: str) -> str:
    return (
        f'<span style="background-color:{color};color:white;padding:3px 10px;'
        f'border-radius:12px;font-size:0.78em;font-weight:600;">{text}</span>'
    )


def load_sample(path: str) -> dict:
    with open(path, "r") as f:
        return json.load(f)


@st.cache_data(show_spinner=False)
def _run_scenario_cached(config_json_str: str):
    config = json.loads(config_json_str)
    validate_config(config)
    return run_scenario(config)


def get_scenario_result(config: dict):
    return _run_scenario_cached(json.dumps(config, sort_keys=True))


# ---------------------------------------------------------------------------
# Sidebar — global input selection (drives every page)
# ---------------------------------------------------------------------------
st.sidebar.title(f"🛡️ {APP_NAME}")
st.sidebar.caption(APP_TAGLINE)
st.sidebar.markdown("---")

page = st.sidebar.radio(
    "Navigate",
    ["1. Upload", "2. Findings", "3. Decisions", "4. Business Impact", "5. What-If Simulation", "6. Executive Report"],
)

st.sidebar.markdown("---")
st.sidebar.markdown("**Input configuration**")
input_mode = st.sidebar.radio("Source", ["Sample config", "Upload JSON"], label_visibility="collapsed")

if input_mode == "Sample config":
    choice = st.sidebar.selectbox("Choose a sample", list(SAMPLE_FILES.keys()))
    config = load_sample(SAMPLE_FILES[choice])
    org_name = st.sidebar.text_input("Organisation name", value="Acme Fintech Ltd")
else:
    uploaded = st.sidebar.file_uploader("Upload cloud config (.json)", type=["json"])
    org_name = st.sidebar.text_input("Organisation name", value="Uploaded Organisation")
    if uploaded is not None:
        config = json.loads(uploaded.read())
    else:
        st.sidebar.info("No file uploaded — showing the bad enterprise sample.")
        config = load_sample(SAMPLE_FILES["Bad Enterprise Config (main demo)"])

st.sidebar.markdown("---")
st.sidebar.caption(f"Frameworks: {', '.join(FRAMEWORKS_COVERED)}")

# Run pipeline once for the current config
try:
    scenario_result = get_scenario_result(config)
    report = build_report(org_name, scenario_result)
    exec_summary = build_executive_summary(report)
    validation_error = None
except ConfigValidationError as e:
    validation_error = str(e)
    report = None
    exec_summary = None

# ---------------------------------------------------------------------------
# PAGE 1 — Upload
# ---------------------------------------------------------------------------
if page == "1. Upload":
    st.title(f"🛡️ {APP_NAME}")
    st.markdown(f"### {APP_TAGLINE}")
    st.markdown(
        "Most cloud security tools tell you **what is wrong**. They stop there. "
        "Nexora goes further — it tells you **what to do about it, why, and what "
        "it costs the business if you don't.**"
    )
    st.markdown("---")

    col1, col2, col3 = st.columns(3)
    col1.metric("Frameworks mapped", "NIST CSF + ISO 27001")
    col2.metric("Decision types", "5 (BLOCK / MITIGATE / REVIEW / ACCEPT / ESCALATE)")
    col3.metric("Rule categories", "5 (Cloud, IAM, Network, Logging, Encryption)")

    st.markdown("### Current input")
    if validation_error:
        st.error(f"Config validation failed: {validation_error}")
    else:
        st.success(f"Loaded config for **{org_name}** — {len(report.findings)} finding(s) detected.")
        st.json(config, expanded=False)

    st.markdown("---")
    st.markdown(
        "**How it works:** a cloud configuration is run through five rule categories "
        "→ a weighted, normalised risk score → a decision engine that factors in "
        "organisational context and data sensitivity → a financial impact estimate "
        "→ an executive-ready report. Use the sidebar to change the input, then "
        "step through the pages in order."
    )

# ---------------------------------------------------------------------------
# PAGE 2 — Findings
# ---------------------------------------------------------------------------
elif page == "2. Findings":
    st.title("Findings")
    if validation_error:
        st.error(validation_error)
    else:
        c1, c2, c3 = st.columns(3)
        c1.metric("Overall Risk Score", f"{report.risk_score}/100", report.score_band)
        c2.metric("Total Findings", len(report.findings))
        c3.metric("Attack Chains Detected", len(report.attack_chains))

        st.markdown(f"**Score explanation:** {report.score_explanation}")
        st.markdown("---")

        severity_filter = st.multiselect(
            "Filter by severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        )

        for f in report.findings:
            if f.severity not in severity_filter:
                continue
            with st.container(border=True):
                top = st.columns([5, 2, 2])
                top[0].markdown(f"**{f.name}**  \n`{f.rule_id}`")
                top[1].markdown(badge(f.severity, SEVERITY_COLORS[f.severity]), unsafe_allow_html=True)
                top[2].markdown(f"*{f.category}*")
                st.write(f.explanation)
                fw = "  \n".join([f"- **{k}** — {v}" for k, v in f.framework_mapping.items()])
                st.markdown(f"**Framework mapping:**  \n{fw}" if fw else "**Framework mapping:** none")
                st.markdown(f"**Remediation:** {f.remediation}")

        if report.attack_chains:
            st.markdown("---")
            st.subheader("⚠️ Attack Path Chains Detected")
            for c in report.attack_chains:
                with st.container(border=True):
                    st.markdown(f"**{c['name']}** — `{c['chain_id']}`")
                    st.caption(f"Combines: {', '.join(c['requires'])}")
                    st.write(c["narrative"])

# ---------------------------------------------------------------------------
# PAGE 3 — Decisions
# ---------------------------------------------------------------------------
elif page == "3. Decisions":
    st.title("Decisions")
    if validation_error:
        st.error(validation_error)
    else:
        st.caption(
            "Every finding produces a decision — not just a severity label. "
            "Each decision states why it was chosen, why the alternatives were "
            "rejected, and what condition would change it."
        )
        findings_by_id = {f.rule_id: f for f in report.findings}

        for d in report.decisions:
            f = findings_by_id[d.finding_id]
            color = DECISION_COLORS.get(d.decision, "#555")
            with st.container(border=True):
                top = st.columns([4, 2, 2, 2])
                top[0].markdown(f"**{f.name}**  \n`{d.finding_id}`")
                top[1].markdown(badge(d.decision, color), unsafe_allow_html=True)
                top[2].markdown(f"⏱ {d.urgency}")
                top[3].markdown(f"👤 {d.owner}")
                st.markdown(f"**Reason:** {d.reason}")
                if d.rejected_alternatives:
                    for alt in d.rejected_alternatives:
                        st.markdown(f"- {alt}")
                st.markdown(f"**Consequence if ignored:** {d.consequence_if_ignored}")
                st.markdown(f"**Residual risk:** {d.residual_risk}")
                st.markdown(f"**Change condition:** {d.change_condition}")

# ---------------------------------------------------------------------------
# PAGE 4 — Business Impact
# ---------------------------------------------------------------------------
elif page == "4. Business Impact":
    st.title("Business Impact & ROI")
    if validation_error:
        st.error(validation_error)
    else:
        c1, c2 = st.columns(2)
        c1.metric("Total Financial Exposure",
                   f"£{report.total_financial_exposure_low:,} – £{report.total_financial_exposure_high:,}")
        total_fix_low = sum(i.fix_cost_estimate_low for i in report.impacts)
        total_fix_high = sum(i.fix_cost_estimate_high for i in report.impacts)
        c2.metric("Total Estimated Fix Cost", f"£{total_fix_low:,} – £{total_fix_high:,}")

        rows = []
        findings_by_id = {f.rule_id: f for f in report.findings}
        for i in report.impacts:
            f = findings_by_id[i.finding_id]
            rows.append({
                "Finding": f.name,
                "Severity": f.severity,
                "Loss Estimate (Low)": i.financial_loss_estimate_low,
                "Loss Estimate (High)": i.financial_loss_estimate_high,
                "Fix Cost (Low)": i.fix_cost_estimate_low,
                "Fix Cost (High)": i.fix_cost_estimate_high,
                "ROI (Loss:Fix)": i.remediation_roi,
            })
        df = pd.DataFrame(rows).sort_values("Loss Estimate (High)", ascending=False)
        st.dataframe(df, use_container_width=True, hide_index=True)

        st.bar_chart(df.set_index("Finding")[["Loss Estimate (High)", "Fix Cost (High)"]])

        st.info(
            "Estimates are illustrative planning ranges based on severity and data "
            "classification, not actuarial figures. See docs/limitations.md."
        )

# ---------------------------------------------------------------------------
# PAGE 5 — What-If Simulation
# ---------------------------------------------------------------------------
elif page == "5. What-If Simulation":
    st.title("What-If Simulation")
    st.caption(
        "Toggle fixes below to see the risk score, findings, and financial exposure "
        "change in real time — this is the same compare_configs() function used in "
        "the case study and the automated tests."
    )

    if validation_error:
        st.error(validation_error)
    else:
        patched = copy.deepcopy(config)
        st.markdown("#### Apply fixes")
        cols = st.columns(3)
        fix_public = cols[0].checkbox("Make storage private", value=False)
        fix_mfa = cols[1].checkbox("Enable MFA on admin roles", value=False)
        fix_ports = cols[2].checkbox("Lock down open ports (RDP/SSH)", value=False)
        fix_logging = cols[0].checkbox("Enable logging + CloudTrail", value=False)
        fix_encryption = cols[1].checkbox("Enable encryption (at rest + in transit)", value=False)
        fix_all = cols[2].checkbox("✅ Apply ALL fixes (full remediation)", value=False)

        if fix_all:
            fix_public = fix_mfa = fix_ports = fix_logging = fix_encryption = True

        if fix_public:
            patched["storage"]["public"] = False
            patched["storage"]["encrypted"] = True
            patched["storage"]["versioning_enabled"] = True
        if fix_mfa:
            patched["iam"]["mfa_enabled"] = True
            patched["iam"]["wildcard_permissions"] = False
            patched["iam"]["cross_account_access"] = False
            patched["iam"]["admin_roles"] = ["admin"]
        if fix_ports:
            patched["network"]["open_ports"] = [443]
            patched["network"]["firewall_rules"] = ["10.0.0.0/16"]
            patched["network"]["vpc_configured"] = True
            patched["network"]["public_ip"] = False
        if fix_logging:
            patched["logging"]["enabled"] = True
            patched["logging"]["cloudtrail_active"] = True
            patched["logging"]["log_retention_days"] = 90
            patched["logging"]["failed_login_alerting"] = True
        if fix_encryption:
            patched["encryption"]["at_rest"] = True
            patched["encryption"]["in_transit"] = True
            patched["encryption"]["key_rotation"] = True

        comparison = compare_configs(config, patched)

        st.markdown("---")
        c1, c2, c3 = st.columns(3)
        c1.metric("Score Before", f"{comparison['score_before']}/100")
        c2.metric("Score After", f"{comparison['score_after']}/100",
                   delta=f"-{comparison['score_delta']}" if comparison['score_delta'] else "0")
        c3.metric("Findings Resolved", len(comparison["findings_resolved"]))

        st.metric(
            "Financial Exposure Removed",
            f"£{comparison['exposure_delta_low']:,} – £{comparison['exposure_delta_high']:,}",
        )

        if comparison["findings_resolved"]:
            st.markdown("**Findings resolved by these fixes:**")
            st.write(", ".join(comparison["findings_resolved"]))

        if comparison["remaining_findings"]:
            st.markdown("**Findings still remaining:**")
            st.write(", ".join(comparison["remaining_findings"]))
        else:
            st.success("No findings remain — configuration is fully remediated.")

# ---------------------------------------------------------------------------
# PAGE 6 — Executive Report
# ---------------------------------------------------------------------------
elif page == "6. Executive Report":
    st.title("Executive Report")
    if validation_error:
        st.error(validation_error)
    else:
        st.caption("Written for a CISO or CFO — no rule IDs, no jargon, under 90 seconds to read.")
        st.markdown(
            """
            <style>
            @media print {
                [data-testid="stSidebar"], [data-testid="stToolbar"], footer { display: none !important; }
                .exec-report { border: 1px solid #ccc !important; page-break-inside: avoid; }
            }
            .exec-report { padding: 1.5rem; border-radius: 8px; background: #fafafa; }
            .exec-report h2 { margin-top: 0; color: #1a1a2e; }
            .exec-report h3 { color: #333; border-bottom: 1px solid #ddd; padding-bottom: 0.3rem; }
            </style>
            """,
            unsafe_allow_html=True,
        )
        with st.container(border=True):
            st.markdown(
                f'<div class="exec-report">'
                f'<h2>{exec_summary["org_name"]}</h2>'
                f'<h3>Overall Risk: {exec_summary["overall_risk_score"]}</h3>'
                f'<p>{exec_summary["overall_summary"]}</p>'
                f'<h3>Total Estimated Financial Exposure</h3>'
                f'<p>{exec_summary["total_financial_exposure"]}</p>'
                f'<h3>Top Findings</h3>'
                + "".join(f"<li>{tf}</li>" for tf in exec_summary["top_findings"])
                + f'<h3>Priority Actions</h3><ul>'
                + "".join(
                    f'<li><strong>[{pa["urgency"]}]</strong> {pa["action"]} — <em>Owner: {pa["owner"]}</em></li>'
                    for pa in exec_summary["priority_actions"]
                )
                + f'</ul><h3>If Nothing Is Done</h3><p>{exec_summary["consequence_if_ignored"]}</p>'
                f'<h3>Next 30 Days</h3><p>{exec_summary["next_30_days"]}</p>'
                f'</div>',
                unsafe_allow_html=True,
            )

        report_text = json.dumps(exec_summary, indent=2)
        st.download_button("Download report (JSON)", report_text, file_name="nexora_executive_report.json")
        st.caption("Tip: use your browser's Print (⌘P / Ctrl+P) on this page for a clean one-pager.")

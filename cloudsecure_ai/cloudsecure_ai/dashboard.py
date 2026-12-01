"""Streamlit presentation helpers and dashboard rendering."""

from __future__ import annotations

import os
from collections import Counter
from typing import Sequence

import pandas as pd
import plotly.express as px
import streamlit as st

from cloudsecure_ai.scan import ScanResult
from cloudsecure_ai.report import build_assessment_pdf
from cloudsecure_ai.security_checks import Finding, Severity

_SEVERITY_ORDER = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
_SEVERITY_COLORS = {
    Severity.CRITICAL: "#FF4B4B",
    Severity.HIGH: "#FF8700",
    Severity.MEDIUM: "#F5C542",
    Severity.LOW: "#36C98F",
}


def findings_dataframe(findings: Sequence[Finding]) -> pd.DataFrame:
    """Create a safe, display-oriented table from normalized findings."""

    columns = [
        "Severity",
        "Finding",
        "Resource",
        "Resource type",
        "Resource group",
        "Location",
        "Check ID",
    ]
    rows = [
        {
            "Severity": finding.severity.value,
            "Finding": finding.title,
            "Resource": finding.resource_name,
            "Resource type": finding.resource_type,
            "Resource group": _resource_group_from_id(finding.resource_id),
            "Location": finding.location or "—",
            "Check ID": finding.check_id,
        }
        for finding in findings
    ]
    return pd.DataFrame(rows, columns=columns)


def severity_counts(findings: Sequence[Finding]) -> pd.DataFrame:
    counts = Counter(finding.severity for finding in findings)
    return pd.DataFrame(
        [{"Severity": severity.value, "Findings": counts.get(severity, 0)} for severity in _SEVERITY_ORDER]
    )


def _resource_group_from_id(resource_id: str) -> str:
    parts = resource_id.strip("/").split("/")
    for index, part in enumerate(parts[:-1]):
        if part.casefold() == "resourcegroups":
            return parts[index + 1]
    return "—"


def render_dashboard() -> None:
    st.set_page_config(
        page_title="CloudSecure AI | Azure Health Check",
        page_icon="☁",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(
        """
        <style>
        .stApp { background: linear-gradient(155deg, #0b1220 0%, #111b2d 55%, #101827 100%); }
        [data-testid="stMetric"] {
            background: rgba(25, 39, 61, 0.78);
            border: 1px solid rgba(111, 145, 190, 0.24);
            border-radius: 12px;
            padding: 16px 18px;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )

    st.title("CloudSecure AI")
    st.caption("CLOUD SECURITY HEALTH CHECK  /  READ-ONLY ASSESSMENT")

    with st.sidebar:
        st.subheader("Assessment mode")
        scan_mode = st.radio(
            "Choose scan mode",
            options=("Offline demo", "Live Azure"),
            index=0,
            key="scan_mode",
            help="Offline demo uses synthetic sample data and needs no cloud account.",
        )
        if st.session_state.get("active_scan_mode") != scan_mode:
            st.session_state.pop("scan_result", None)
            st.session_state["active_scan_mode"] = scan_mode

        if scan_mode == "Offline demo":
            st.info("Synthetic sample data only. No Azure credentials or subscription are used.")
            required_tag_text = st.text_input(
                "Required tags",
                placeholder="owner, environment",
                help="Optional comma-separated tag keys for the sample assessment.",
            )
            required_tags = tuple(tag.strip() for tag in required_tag_text.split(",") if tag.strip())
            scan_requested = st.button(
                "Load offline demo",
                type="primary",
                use_container_width=True,
            )
            subscription_id = ""
        else:
            st.caption("Connect with the identity already signed in through Azure CLI.")
            subscription_id = st.text_input(
                "Azure subscription ID",
                value=os.getenv("AZURE_SUBSCRIPTION_ID", ""),
                placeholder="00000000-0000-0000-0000-000000000000",
            ).strip()
            required_tag_text = st.text_input(
                "Required tags",
                placeholder="owner, environment",
                help="Comma-separated tag keys. Leave blank to flag only resources with no tags.",
            )
            required_tags = tuple(tag.strip() for tag in required_tag_text.split(",") if tag.strip())
            scan_requested = st.button(
                "Run read-only Azure scan",
                type="primary",
                use_container_width=True,
                disabled=not subscription_id,
            )

    if scan_requested:
        st.session_state.pop("scan_result", None)
        if scan_mode == "Offline demo":
            from cloudsecure_ai.sample_data import build_demo_scan

            st.session_state["scan_result"] = build_demo_scan(required_tags=required_tags)
            st.success("Offline demo loaded. These are synthetic sample findings, not live results.")
        else:
            from azure.core.exceptions import AzureError

            with st.spinner("Discovering resources and evaluating available controls..."):
                try:
                    from cloudsecure_ai.scan import scan_azure

                    st.session_state["scan_result"] = scan_azure(
                        subscription_id,
                        required_tags=required_tags,
                    )
                    st.success("Scan completed. Azure resources were not modified.")
                except AzureError as exc:
                    st.error(f"Azure scan failed: {exc}")
                except ValueError as exc:
                    st.error(f"Scan configuration error: {exc}")

    result = st.session_state.get("scan_result")
    if result is None:
        if scan_mode == "Offline demo":
            st.info("Load the offline demo to explore sample findings and export a sample PDF.")
        else:
            st.info("Enter a subscription ID and run a scan to view the security assessment.")
        _render_coverage()
        return

    _render_results(result)


def _render_results(result: ScanResult) -> None:
    findings = result.findings
    critical_count = sum(finding.severity == Severity.CRITICAL for finding in findings)
    high_count = sum(finding.severity == Severity.HIGH for finding in findings)

    if result.is_demo:
        st.warning(
            "DEMO DATA — synthetic sample resources and findings. "
            "This is not a scan of any real Azure environment."
        )
    st.caption(f"Last scan completed: {result.completed_at.astimezone().strftime('%Y-%m-%d %H:%M %Z')}")
    metric_columns = st.columns(4)
    metric_columns[0].metric("Resources assessed", f"{len(result.resources):,}")
    metric_columns[1].metric("Findings", f"{len(findings):,}")
    metric_columns[2].metric("Critical", f"{critical_count:,}")
    metric_columns[3].metric("High", f"{high_count:,}")

    st.download_button(
        "Download PDF assessment",
        data=build_assessment_pdf(result),
        file_name=(
            "cloudsecure-ai-demo-assessment.pdf"
            if result.is_demo
            else "cloudsecure-ai-assessment.pdf"
        ),
        mime="application/pdf",
        type="primary",
    )

    st.subheader("Risk overview")
    chart_column, status_column = st.columns([1.2, 1])
    counts = severity_counts(findings)
    with chart_column:
        chart = px.bar(
            counts,
            x="Findings",
            y="Severity",
            color="Severity",
            category_orders={"Severity": [severity.value for severity in reversed(_SEVERITY_ORDER)]},
            color_discrete_map={severity.value: color for severity, color in _SEVERITY_COLORS.items()},
            text="Findings",
            orientation="h",
        )
        chart.update_layout(
            showlegend=False,
            margin=dict(l=0, r=8, t=12, b=0),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            xaxis_title="Number of findings",
            yaxis_title="",
        )
        chart.update_traces(textposition="outside", cliponaxis=False)
        st.plotly_chart(chart, use_container_width=True)
    with status_column:
        if findings:
            st.warning(
                f"{len(findings)} finding(s) need review. Prioritize Critical and High items."
            )
        else:
            st.success("No findings in the evaluated controls.")
        st.caption(
            f"Checks evaluated against collected settings: {len(result.resources)} resource record(s)."
        )
        _render_coverage()

    st.subheader("Findings")
    if not findings:
        st.info("No findings to display. Controls not yet collected are listed separately above.")
        return

    available_severities = [severity.value for severity in _SEVERITY_ORDER if any(
        finding.severity == severity for finding in findings
    )]
    severity_filter = st.multiselect(
        "Filter by severity",
        options=[severity.value for severity in _SEVERITY_ORDER],
        default=available_severities,
    )
    check_filter = st.multiselect(
        "Filter by check",
        options=sorted({finding.check_id for finding in findings}),
    )
    filtered = [
        finding
        for finding in findings
        if finding.severity.value in severity_filter
        and (not check_filter or finding.check_id in check_filter)
    ]
    st.dataframe(
        findings_dataframe(filtered),
        use_container_width=True,
        hide_index=True,
    )
    st.caption(f"Showing {len(filtered)} of {len(findings)} finding(s).")
    with st.expander("Finding details and remediation", expanded=bool(filtered)):
        for finding in filtered:
            st.markdown(f"**{finding.severity.value} · {finding.title}**")
            st.write(finding.description)
            st.markdown(f"**Resource:** `{finding.resource_name}` · `{finding.resource_type}`")
            st.markdown(f"**Evidence:** {finding.evidence}")
            st.markdown(f"**Remediation:** {finding.remediation}")
            st.divider()


def _render_coverage() -> None:
    with st.expander("Control coverage and limitations", expanded=False):
        st.markdown(
            """
            **Collected by this MVP:** storage account public-access and secure-transfer
            settings, discovered blob-container public ACLs, NSG inbound rules, and
            Key Vault network ACL default action.

            **Not yet evaluated on live Azure scans:** diagnostic logging, subscription
            or resource-scope RBAC assignments, and Defender for Cloud monitoring.
            These require dedicated read adapters. Missing data is not treated as a
            pass or a finding.
            """
        )

from pathlib import Path
import tempfile

import pandas as pd
import streamlit as st

from rtl_triage.cli import format_console_summary, format_regression_summary
from rtl_triage.ingestion import LogIngestionError
from rtl_triage.models import ComparisonReliability, Severity
from rtl_triage.parsers import VcsLogParser
from rtl_triage.regression import compare_runs
from rtl_triage.report_html import (
    ReportWriteError,
    write_html_report,
    write_regression_html_report,
)
from rtl_triage.spi import SpiMetrics, extract_spi_metrics
from rtl_triage.status import evaluate_run_status


st.set_page_config(
    page_title="RTLens | RTL Log Triage",
    layout="wide",
)

st.title("RTLens")
st.caption("RTL Regression & Failure Triage | Local VCS 2025.06 log analysis")
st.info("Analysis runs locally using the existing deterministic RTLens engine.")

mode = st.sidebar.radio(
    "Choose workflow",
    ["Analyze a log", "Compare regression logs"],
)

parser = VcsLogParser()

_SEVERITY_ORDER: tuple[str, ...] = (
    Severity.FATAL.value,
    Severity.ERROR.value,
    Severity.WARNING.value,
    Severity.INFO.value,
)


def save_uploaded_file(uploaded_file, folder, label):
    path = Path(folder) / f"{label}_{Path(uploaded_file.name).name}"
    path.write_bytes(uploaded_file.getvalue())
    return path


def _format_metric(value: int | float | None, suffix: str = "") -> str:
    if value is None:
        return "Unavailable"
    return f"{value}{suffix}"


def _show_spi_section(spi_metrics: SpiMetrics) -> None:
    st.subheader("SPI transaction results")
    st.caption(
        "Extracted deterministically from `[SPI_SCOREBOARD]` and `[SPI_COVERAGE]` log lines."
    )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Passed transactions", _format_metric(spi_metrics.passed_transactions))
    c2.metric("Failed transactions", _format_metric(spi_metrics.failed_transactions))
    c3.metric("Master transactions", _format_metric(spi_metrics.master_transactions))
    c4.metric("Slave transactions", _format_metric(spi_metrics.slave_transactions))

    c5, c6, c7 = st.columns(3)
    c5.metric("Unmatched master", _format_metric(spi_metrics.unmatched_master))
    c6.metric("Unmatched slave", _format_metric(spi_metrics.unmatched_slave))
    cov_text = (
        f"{spi_metrics.functional_coverage_pct:.2f}%"
        if spi_metrics.functional_coverage_pct is not None
        else "Unavailable"
    )
    c7.metric("Functional coverage", cov_text)

    if spi_metrics.warnings:
        for warn in spi_metrics.warnings:
            st.warning(warn)

    if (
        spi_metrics.passed_transactions is not None
        and spi_metrics.failed_transactions is not None
    ):
        tx_df = pd.DataFrame(
            {
                "Outcome": ["Passed", "Failed"],
                "Transactions": [
                    spi_metrics.passed_transactions,
                    spi_metrics.failed_transactions,
                ],
            }
        ).set_index("Outcome")
        st.caption("Passed vs. failed SPI transactions")
        st.bar_chart(tx_df, horizontal=True, sort=False, height=160)
    else:
        st.info(
            "Passed vs. failed transaction chart is unavailable because one or both "
            "counters are missing or conflicting."
        )


def show_result(result, spi_metrics: SpiMetrics | None = None):
    status = result.status.value
    if status == "PASS":
        st.success(f"Run status: {status}")
    elif status == "FAIL":
        st.error(f"Run status: {status}")
    else:
        st.warning(f"Run status: {status}")

    a, b, c, d = st.columns(4)
    a.metric("Findings", len(result.findings))
    b.metric("Unknown messages", len(result.unknown_messages))
    c.metric("Warnings", len(result.parser_warnings))
    d.metric("Log lines", result.metadata.line_count)

    sim_display = (
        " ".join(
            part
            for part in (
                result.metadata.simulator_name,
                result.metadata.simulator_version,
            )
            if part
        )
        or "Unknown"
    )
    st.write("**Status reason:**", result.status_reason)
    meta_col1, meta_col2 = st.columns(2)
    meta_col1.write(f"**Simulator:** {sim_display}")
    meta_col2.write(
        f"**Simulation time:** {result.metadata.sim_time or 'Unavailable'}"
    )

    st.subheader("Findings by severity")
    sev_df = pd.DataFrame(
        {
            "Severity": list(_SEVERITY_ORDER),
            "Finding count": [
                result.counts_by_severity.get(sev, 0) for sev in _SEVERITY_ORDER
            ],
        }
    ).set_index("Severity")
    st.bar_chart(sev_df, horizontal=True, sort=False, height=220)
    st.caption(
        "Counts reflect extracted log findings by severity, not unique root-cause bugs."
    )

    if spi_metrics is not None:
        _show_spi_section(spi_metrics)

    if result.findings:
        st.subheader("Findings")
        st.dataframe(
            [
                {
                    "Severity": item.severity.value,
                    "Rule": item.rule_id,
                    "Category": item.category.value,
                    "Message": item.message,
                    "Log line": item.line_number,
                    "Source file": item.source_file or "",
                    "Source line": item.source_line or "",
                    "Confidence": item.confidence.value,
                    "Provisional": item.provisional,
                }
                for item in result.findings
            ],
            use_container_width=True,
            hide_index=True,
        )

    if result.unknown_messages:
        with st.expander("Unknown suspicious messages"):
            for item in result.unknown_messages:
                st.text(f"Line {item.line_number}: {item.raw_line}")

    if result.parser_warnings or result.limitations:
        with st.expander("Parser warnings and limitations"):
            for item in result.parser_warnings:
                st.write(f"- {item}")
            for item in result.limitations:
                st.write(f"- {item}")

    with st.expander("Full console summary"):
        st.code(format_console_summary(result), language="text")


if mode == "Analyze a log":
    uploaded = st.file_uploader(
        "Upload a VCS simulation log",
        type=["log", "txt"],
        key="single_log",
    )

    if uploaded and st.button("Analyze log", type="primary"):
        with tempfile.TemporaryDirectory(prefix="rtlens_") as folder:
            try:
                log_path = save_uploaded_file(uploaded, folder, "current")
                parsed = parser.parse(log_path)
                result = evaluate_run_status(parsed)
                spi_metrics = extract_spi_metrics(log_path)

                show_result(result, spi_metrics=spi_metrics)

                report_path = Path(folder) / "rtlens_report.html"
                write_html_report(
                    result,
                    report_path,
                    source_log_path=log_path,
                )
                st.download_button(
                    "Download standalone HTML report",
                    data=report_path.read_bytes(),
                    file_name="rtlens_report.html",
                    mime="text/html",
                )
            except (LogIngestionError, ReportWriteError, OSError, ValueError) as exc:
                st.error(f"Analysis failed: {exc}")


else:
    col1, col2 = st.columns(2)
    with col1:
        baseline = st.file_uploader(
            "Baseline log",
            type=["log", "txt"],
            key="baseline",
        )
    with col2:
        current = st.file_uploader(
            "Current log",
            type=["log", "txt"],
            key="current",
        )

    if baseline and current and st.button("Compare regression", type="primary"):
        with tempfile.TemporaryDirectory(prefix="rtlens_") as folder:
            try:
                baseline_path = save_uploaded_file(
                    baseline, folder, "baseline"
                )
                current_path = save_uploaded_file(
                    current, folder, "current"
                )

                baseline_result = evaluate_run_status(parser.parse(baseline_path))
                current_result = evaluate_run_status(parser.parse(current_path))
                comparison = compare_runs(baseline_result, current_result)

                st.subheader("Regression summary")
                st.write("**Status transition:**", comparison.status_transition)
                st.write(
                    "**Comparison reliability:**",
                    comparison.reliability.value,
                )
                if comparison.reliability != ComparisonReliability.RELIABLE:
                    st.warning(
                        "Comparison reliability is "
                        f"{comparison.reliability.value}; absent baseline "
                        "failures should not be treated as definitively resolved."
                    )

                a, b, c, d = st.columns(4)
                a.metric("New failures", len(comparison.new_failures))
                b.metric("Resolved failures", len(comparison.resolved_failures))
                c.metric("Persistent failures", len(comparison.persistent_failures))
                d.metric(
                    "Unverified absent",
                    len(comparison.unverified_absent_failures),
                )

                st.subheader("Regression failure comparison")
                reg_df = pd.DataFrame(
                    {
                        "Category": [
                            "New failures",
                            "Resolved failures",
                            "Persistent failures",
                            "Unverified absent failures",
                        ],
                        "Count": [
                            len(comparison.new_failures),
                            len(comparison.resolved_failures),
                            len(comparison.persistent_failures),
                            len(comparison.unverified_absent_failures),
                        ],
                    }
                ).set_index("Category")
                st.bar_chart(reg_df)
                st.caption(
                    "Counts reflect classified ERROR/FATAL findings matched across baseline and current logs."
                )

                st.code(format_regression_summary(comparison), language="text")

                report_path = Path(folder) / "rtlens_regression.html"
                write_regression_html_report(
                    comparison,
                    report_path,
                    baseline_log_path=baseline_path,
                    current_log_path=current_path,
                )
                st.download_button(
                    "Download regression HTML report",
                    data=report_path.read_bytes(),
                    file_name="rtlens_regression.html",
                    mime="text/html",
                )
            except (LogIngestionError, ReportWriteError, OSError, ValueError) as exc:
                st.error(f"Comparison failed: {exc}")

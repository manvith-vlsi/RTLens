"""Command-line interface for RTLens (Phase 3A)."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

from rtl_triage.ingestion import LogIngestionError
from rtl_triage.models import AnalysisResult, RegressionComparison, RunStatus
from rtl_triage.parsers import VcsLogParser
from rtl_triage.regression import compare_runs
from rtl_triage.report_html import (
    ReportWriteError,
    write_html_report,
    write_regression_html_report,
)
from rtl_triage.status import evaluate_run_status


def build_parser() -> argparse.ArgumentParser:
    """Build the single-log CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="rtl_triage",
        description="Analyze a Synopsys VCS 2025.06 simulation log deterministically (or use 'compare').",
    )
    parser.add_argument(
        "log_path",
        type=Path,
        help="Path to the VCS simulation log file.",
    )
    parser.add_argument(
        "--html-report",
        type=Path,
        default=None,
        help="Optional path to write a standalone HTML triage report.",
    )
    return parser


def build_compare_parser() -> argparse.ArgumentParser:
    """Build the `compare` subcommand argument parser."""
    parser = argparse.ArgumentParser(
        prog="rtl_triage compare",
        description="Compare baseline and current VCS simulation logs.",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        required=True,
        help="Path to the baseline simulation log file.",
    )
    parser.add_argument(
        "--current",
        type=Path,
        required=True,
        help="Path to the current simulation log file.",
    )
    parser.add_argument(
        "--html-report",
        type=Path,
        default=None,
        help="Optional path to write a standalone HTML regression comparison report.",
    )
    return parser


def format_console_summary(result: AnalysisResult) -> str:
    """Format an AnalysisResult as a human-readable terminal summary."""
    sim_parts = [
        part
        for part in (result.metadata.simulator_name, result.metadata.simulator_version)
        if part
    ]
    sim_display = " ".join(sim_parts) if sim_parts else "Unknown"
    sim_time_display = result.metadata.sim_time or "Unavailable"

    sev_summary = (
        ", ".join(f"{k}={v}" for k, v in sorted(result.counts_by_severity.items()))
        if result.counts_by_severity
        else "None"
    )
    cat_summary = (
        ", ".join(f"{k}={v}" for k, v in sorted(result.counts_by_category.items()))
        if result.counts_by_category
        else "None"
    )

    lines: list[str] = [
        f"RTLens Triage Summary",
        f"=====================",
        f"Run Status      : {result.status.value}",
        f"Log File        : {result.metadata.log_file}",
        f"Simulator       : {sim_display}",
        f"Simulation Time : {sim_time_display}",
        f"Status Reason   : {result.status_reason}",
        f"By Severity     : {sev_summary}",
        f"By Category     : {cat_summary}",
    ]

    findings_to_show = result.key_evidence or result.findings
    if findings_to_show:
        lines.append("")
        lines.append("Key Findings:")
        for finding in findings_to_show:
            src_loc = ""
            if finding.source_file is not None:
                src_loc = f" | src={finding.source_file}"
                if finding.source_line is not None:
                    src_loc += f":{finding.source_line}"
            lines.append(
                f"  - [{finding.severity.value}] {finding.rule_id} "
                f"(log line {finding.line_number}{src_loc}): {finding.message}"
            )

    if result.conflicts:
        lines.append("")
        lines.append("Conflicts:")
        for conflict in result.conflicts:
            lines.append(f"  - {conflict}")

    if result.limitations or result.parser_warnings:
        lines.append("")
        lines.append("Limitations & Parser Warnings:")
        for item in result.limitations:
            lines.append(f"  - {item}")
        for warn in result.parser_warnings:
            if warn not in result.limitations:
                lines.append(f"  - {warn}")

    if result.unknown_messages:
        lines.append("")
        lines.append("Unknown Suspicious Messages:")
        for unk in result.unknown_messages:
            lines.append(f"  - (log line {unk.line_number}): {unk.raw_line}")

    return "\n".join(lines)


def format_regression_summary(comparison: RegressionComparison) -> str:
    """Format a RegressionComparison as a human-readable terminal summary."""
    lines: list[str] = [
        "RTLens Regression Comparison",
        "==========================",
        f"Status Transition : {comparison.status_transition}",
        f"Reliability       : {comparison.reliability.value}",
        f"Baseline Log      : {comparison.baseline.log_file} ({comparison.baseline.status.value})",
        f"Current Log       : {comparison.current.log_file} ({comparison.current.status.value})",
        f"New Failures      : {len(comparison.new_failures)}",
        f"Resolved Failures : {len(comparison.resolved_failures)}",
        f"Unverified Absent : {len(comparison.unverified_absent_failures)}",
        f"Persistent Fails  : {len(comparison.persistent_failures)}",
        f"New Warnings      : {len(comparison.new_warnings)}",
        f"Resolved Warnings : {len(comparison.resolved_warnings)}",
        f"Persistent Warns  : {len(comparison.persistent_warnings)}",
    ]

    if comparison.reliability_reasons:
        lines.append("")
        lines.append("Reliability Reasons:")
        for reason in comparison.reliability_reasons:
            lines.append(f"  - {reason}")

    if comparison.ambiguous_matches:
        lines.append("")
        lines.append("Ambiguous Matches:")
        for item in comparison.ambiguous_matches:
            lines.append(f"  - {item}")

    if comparison.comparison_warnings:
        lines.append("")
        lines.append("Comparison Warnings:")
        for warn in comparison.comparison_warnings:
            lines.append(f"  - {warn}")

    return "\n".join(lines)


def _run_compare(argv: Sequence[str]) -> int:
    parser = build_compare_parser()
    args = parser.parse_args(argv)

    vcs_parser = VcsLogParser()
    try:
        base_parsed = vcs_parser.parse(args.baseline)
        curr_parsed = vcs_parser.parse(args.current)
    except LogIngestionError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    base_result = evaluate_run_status(base_parsed)
    curr_result = evaluate_run_status(curr_parsed)
    comparison = compare_runs(base_result, curr_result)
    print(format_regression_summary(comparison))

    if args.html_report is not None:
        try:
            written_path = write_regression_html_report(
                comparison,
                args.html_report,
                baseline_log_path=args.baseline,
                current_log_path=args.current,
            )
        except ReportWriteError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(f"\nHTML Report       : {written_path}")

    return 0 if (curr_result.status == RunStatus.PASS and not comparison.new_failures) else 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint.

    Exit codes:
      0: RunStatus.PASS (or compare with current PASS and no new failures)
      1: RunStatus.FAIL, INCOMPLETE, or INCONCLUSIVE (or compare with non-PASS/new failures)
      2: Invalid arguments, LogIngestionError, or ReportWriteError
    """
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "compare":
        return _run_compare(raw_argv[1:])

    parser = build_parser()
    args = parser.parse_args(raw_argv)

    try:
        parsed = VcsLogParser().parse(args.log_path)
    except LogIngestionError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    result = evaluate_run_status(parsed)
    print(format_console_summary(result))

    if args.html_report is not None:
        try:
            written_path = write_html_report(
                result,
                args.html_report,
                source_log_path=args.log_path,
            )
        except ReportWriteError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(f"\nHTML Report     : {written_path}")

    return 0 if result.status == RunStatus.PASS else 1

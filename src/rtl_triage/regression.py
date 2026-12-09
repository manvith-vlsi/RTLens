"""Deterministic Phase 4 regression comparison engine.

Compares two AnalysisResult objects (baseline vs. current) without re-parsing
raw logs or altering either run's RunStatus.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
import re

from rtl_triage.models import (
    AnalysisResult,
    ComparisonReliability,
    Finding,
    RegressionComparison,
    RunStatus,
    RunSummary,
    Severity,
)

_SIM_TIME_PHRASE_RE = re.compile(
    r"\b(?:at\s+(?:simulation\s+)?time\s+\d+(?:\.\d+)?(?:\s*[munpf]?s)?)\b",
    re.IGNORECASE,
)
_AT_TIME_RE = re.compile(r"@\s*\d+(?:\.\d+)?(?:\s*[munpf]?s)?\b", re.IGNORECASE)
_WHITESPACE_RE = re.compile(r"\s+")

StrongFingerprint = tuple[str, str, str, str | None, int | None, str]
WeakFingerprint = tuple[str, str, str, str | None, str]


def normalize_message(message: str) -> str:
    """Conservatively normalize volatile simulation-time text while preserving identifiers."""
    text = _SIM_TIME_PHRASE_RE.sub("at time <TIME>", message)
    text = _AT_TIME_RE.sub("@ <TIME>", text)
    return _WHITESPACE_RE.sub(" ", text).strip()


def strong_fingerprint(finding: Finding) -> StrongFingerprint:
    """Stage-1 fingerprint including source_file and source_line."""
    return (
        finding.rule_id,
        finding.category.value,
        finding.severity.value,
        finding.source_file,
        finding.source_line,
        normalize_message(finding.message),
    )


def weak_fingerprint(finding: Finding) -> WeakFingerprint:
    """Stage-2 fingerprint excluding source_line for unique shifted-line matching."""
    return (
        finding.rule_id,
        finding.category.value,
        finding.severity.value,
        finding.source_file,
        normalize_message(finding.message),
    )


def _summarize_run(result: AnalysisResult) -> RunSummary:
    m = result.metadata
    return RunSummary(
        log_file=m.log_file,
        status=result.status,
        simulator_name=m.simulator_name,
        simulator_version=m.simulator_version,
        test_name=m.test_name,
        sim_time=m.sim_time,
        appears_complete=m.appears_complete,
        line_count=m.line_count,
        unknown_message_count=len(result.unknown_messages),
    )


def _match_findings(
    baseline_findings: list[Finding],
    current_findings: list[Finding],
) -> tuple[list[Finding], list[Finding], list[Finding], list[str], list[str]]:
    """Two-stage occurrence-count-aware matching.

    Returns:
        (persistent, absent_from_current, new_in_current, ambiguous_notes, shift_notes)
    """
    # Stage 1: Exact strong-fingerprint occurrence matching
    curr_by_strong: dict[StrongFingerprint, list[Finding]] = defaultdict(list)
    for cf in current_findings:
        curr_by_strong[strong_fingerprint(cf)].append(cf)

    persistent: list[Finding] = []
    unmatched_base: list[Finding] = []

    for bf in baseline_findings:
        fp = strong_fingerprint(bf)
        bucket = curr_by_strong.get(fp)
        if bucket:
            matched_cf = bucket.pop(0)
            persistent.append(matched_cf)
        else:
            unmatched_base.append(bf)

    unmatched_curr: list[Finding] = []
    for bucket in curr_by_strong.values():
        unmatched_curr.extend(bucket)

    # Stage 2: Unique 1-to-1 weak-fingerprint matching (excluding source_line)
    base_by_weak: dict[WeakFingerprint, list[Finding]] = defaultdict(list)
    curr_by_weak: dict[WeakFingerprint, list[Finding]] = defaultdict(list)
    for bf in unmatched_base:
        base_by_weak[weak_fingerprint(bf)].append(bf)
    for cf in unmatched_curr:
        curr_by_weak[weak_fingerprint(cf)].append(cf)

    absent_from_current: list[Finding] = []
    new_in_current: list[Finding] = []
    ambiguous_notes: list[str] = []
    shift_notes: list[str] = []

    all_weak_keys = list(dict.fromkeys([*base_by_weak.keys(), *curr_by_weak.keys()]))
    for wfp in all_weak_keys:
        b_list = base_by_weak.get(wfp, [])
        c_list = curr_by_weak.get(wfp, [])

        if len(b_list) == 1 and len(c_list) == 1:
            bf, cf = b_list[0], c_list[0]
            persistent.append(cf)
            if bf.source_line != cf.source_line:
                shift_notes.append(
                    f"Matched {cf.rule_id} with shifted source line "
                    f"({cf.source_file or 'unknown'}: {bf.source_line} -> {cf.source_line})."
                )
        else:
            if b_list and c_list:
                ambiguous_notes.append(
                    f"Ambiguous Stage-2 match for {wfp[0]} ({wfp[3] or 'no file'}): "
                    f"{len(b_list)} baseline vs {len(c_list)} current unmatched occurrences; "
                    "left unmatched rather than guessing."
                )
            absent_from_current.extend(b_list)
            new_in_current.extend(c_list)

    return persistent, absent_from_current, new_in_current, ambiguous_notes, shift_notes


def _same_log_path(path_a: str, path_b: str) -> bool:
    try:
        return Path(path_a).resolve() == Path(path_b).resolve()
    except OSError:
        return path_a == path_b


def compare_runs(
    baseline: AnalysisResult,
    current: AnalysisResult,
) -> RegressionComparison:
    """Compare a baseline AnalysisResult against a current AnalysisResult."""
    base_summary = _summarize_run(baseline)
    curr_summary = _summarize_run(current)
    status_transition = f"{baseline.status.value} -> {current.status.value}"

    base_failures = [
        f for f in baseline.findings if f.severity in (Severity.FATAL, Severity.ERROR)
    ]
    curr_failures = [
        f for f in current.findings if f.severity in (Severity.FATAL, Severity.ERROR)
    ]
    base_warnings = [
        f for f in baseline.findings if f.severity == Severity.WARNING
    ]
    curr_warnings = [
        f for f in current.findings if f.severity == Severity.WARNING
    ]

    (
        persistent_failures,
        absent_failures,
        new_failures,
        ambig_fail,
        shift_fail,
    ) = _match_findings(base_failures, curr_failures)
    (
        persistent_warnings,
        absent_warnings,
        new_warnings,
        ambig_warn,
        shift_warn,
    ) = _match_findings(base_warnings, curr_warnings)

    ambiguous_matches = ambig_fail + ambig_warn
    comparison_warnings: list[str] = shift_fail + shift_warn

    if _same_log_path(baseline.metadata.log_file, current.metadata.log_file):
        comparison_warnings.append(
            "Baseline and current refer to the same log file."
        )

    # Metadata differences
    metadata_diffs: dict[str, tuple[str | None, str | None]] = {}
    for field_name, b_val, c_val in (
        ("simulator_name", baseline.metadata.simulator_name, current.metadata.simulator_name),
        ("simulator_version", baseline.metadata.simulator_version, current.metadata.simulator_version),
        ("test_name", baseline.metadata.test_name, current.metadata.test_name),
    ):
        if b_val != c_val:
            metadata_diffs[field_name] = (b_val, c_val)
            comparison_warnings.append(
                f"Metadata differs for {field_name}: {b_val!r} -> {c_val!r}."
            )

    if baseline.unknown_messages:
        comparison_warnings.append(
            f"Baseline contains {len(baseline.unknown_messages)} unrecognized suspicious message(s)."
        )
    if current.unknown_messages:
        comparison_warnings.append(
            f"Current run contains {len(current.unknown_messages)} unrecognized suspicious message(s)."
        )

    # Reliability & resolved-claim safety
    reliability_reasons: list[str] = []
    current_incomplete_or_inconclusive = current.status in (
        RunStatus.INCOMPLETE,
        RunStatus.INCONCLUSIVE,
    )

    if current_incomplete_or_inconclusive:
        reliability = ComparisonReliability.UNRELIABLE
        reliability_reasons.append(
            f"Current run status is {current.status.value}; absent baseline findings "
            "cannot be verified as resolved and are placed in unverified_absent_*."
        )
        resolved_failures: list[Finding] = []
        unverified_absent_failures = absent_failures
        resolved_warnings: list[Finding] = []
        unverified_absent_warnings = absent_warnings
    else:
        resolved_failures = absent_failures
        unverified_absent_failures = []
        resolved_warnings = absent_warnings
        unverified_absent_warnings = []

        partial_reasons: list[str] = []
        if baseline.status in (RunStatus.INCOMPLETE, RunStatus.INCONCLUSIVE):
            partial_reasons.append(
                f"Baseline run status is {baseline.status.value}; baseline evidence may be incomplete."
            )
        if metadata_diffs:
            partial_reasons.append(
                "Simulator or test metadata differs between baseline and current runs."
            )
        if baseline.unknown_messages or current.unknown_messages:
            partial_reasons.append(
                "One or both runs contain unrecognized suspicious messages."
            )
        if ambiguous_matches:
            partial_reasons.append(
                "Some repeated findings had ambiguous Stage-2 matches and were left unmatched."
            )

        if partial_reasons:
            reliability = ComparisonReliability.PARTIAL
            reliability_reasons.extend(partial_reasons)
        else:
            reliability = ComparisonReliability.RELIABLE
            reliability_reasons.append(
                "Both runs completed with compatible metadata and no unrecognized suspicious messages."
            )

    all_severities = set(baseline.counts_by_severity) | set(current.counts_by_severity)
    severity_deltas = {
        sev: current.counts_by_severity.get(sev, 0) - baseline.counts_by_severity.get(sev, 0)
        for sev in sorted(all_severities)
    }

    return RegressionComparison(
        baseline=base_summary,
        current=curr_summary,
        status_transition=status_transition,
        reliability=reliability,
        reliability_reasons=reliability_reasons,
        new_failures=new_failures,
        resolved_failures=resolved_failures,
        unverified_absent_failures=unverified_absent_failures,
        persistent_failures=persistent_failures,
        new_warnings=new_warnings,
        resolved_warnings=resolved_warnings,
        unverified_absent_warnings=unverified_absent_warnings,
        persistent_warnings=persistent_warnings,
        ambiguous_matches=ambiguous_matches,
        severity_deltas=severity_deltas,
        metadata_diffs=metadata_diffs,
        comparison_warnings=comparison_warnings,
    )

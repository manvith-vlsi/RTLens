"""Deterministic RunStatus classification engine (Phase 2).

Consumes structured ParsedLog evidence and applies explicit precedence rules to
determine RunStatus (FAIL -> INCOMPLETE -> INCONCLUSIVE -> PASS) without
re-parsing raw log files or calling an LLM.
"""

from __future__ import annotations

from collections import Counter

from rtl_triage.models import (
    AnalysisResult,
    Finding,
    ParsedLog,
    RunStatus,
    Severity,
)


CONFIRMED_FAILURE_RULE_IDS: frozenset[str] = frozenset(
    {
        "VCS_COMP_ERROR",
        "VCS_RUNTIME_FATAL",
        "RUNNER_EXIT_CODE",
        "TEST_EXPLICIT_FAIL",
    }
)

VERIFIED_PASS_RULE_IDS: frozenset[str] = frozenset(
    {
        "TEST_EXPLICIT_PASS",
        "SPI_SCOREBOARD_PASS",
    }
)


def _is_verified_failure(finding: Finding) -> bool:
    return (
        (not finding.provisional)
        and finding.severity in (Severity.FATAL, Severity.ERROR)
        and finding.rule_id in CONFIRMED_FAILURE_RULE_IDS
    )


def _is_unscoped_error(finding: Finding) -> bool:
    return finding.severity in (Severity.FATAL, Severity.ERROR) and (
        finding.provisional or finding.rule_id not in CONFIRMED_FAILURE_RULE_IDS
    )


def _is_verified_pass_marker(finding: Finding) -> bool:
    return (not finding.provisional) and finding.rule_id in VERIFIED_PASS_RULE_IDS


def evaluate_run_status(parsed: ParsedLog) -> AnalysisResult:
    """Evaluate a ParsedLog into an AnalysisResult with a deterministic RunStatus.

    Precedence:
    1. FAIL: Any verified (non-provisional) FATAL or ERROR finding.
    2. INCOMPLETE: No verified failure, and run lacks completion markers
       (metadata.appears_complete is False) with no provisional failure signals.
    3. INCONCLUSIVE: Insufficient evidence (empty log), unvalidated provisional
       error/fatal findings, unrecognized suspicious messages, or completed run
       without an explicit verified pass marker.
    4. PASS: Normal completion markers present, at least one verified
       TEST_EXPLICIT_PASS finding, no ERROR/FATAL findings, and no unknown messages.
    """
    sev_counts = dict(Counter(f.severity.value for f in parsed.findings))
    cat_counts = dict(Counter(f.category.value for f in parsed.findings))

    verified_failures = [f for f in parsed.findings if _is_verified_failure(f)]
    unscoped_errors = [f for f in parsed.findings if _is_unscoped_error(f)]
    verified_passes = [f for f in parsed.findings if _is_verified_pass_marker(f)]

    conflicts: list[str] = []
    limitations: list[str] = []

    if parsed.parser_warnings:
        limitations.extend(parsed.parser_warnings)

    # 1. FAIL: Confirmed failure evidence overrides completion and pass markers.
    if verified_failures:
        if verified_passes:
            conflicts.append(
                "Explicit pass marker (TEST_EXPLICIT_PASS) is present alongside "
                "verified failure evidence; failure takes precedence."
            )
        if parsed.metadata.appears_complete:
            limitations.append(
                "Simulation emitted completion markers ($finish / report), which "
                "do not override confirmed failure diagnostics."
            )

        rule_ids = ", ".join(sorted({f.rule_id for f in verified_failures}))
        status = RunStatus.FAIL
        reason = (
            f"Confirmed failure: {len(verified_failures)} verified error/fatal "
            f"finding(s) detected ({rule_ids})."
        )
        key_evidence = verified_failures

    # 2. INCONCLUSIVE if provisional or unscoped error/fatal findings exist without verified failure.
    elif unscoped_errors:
        rule_ids = ", ".join(sorted({f.rule_id for f in unscoped_errors}))
        if verified_passes:
            conflicts.append(
                "Explicit pass marker is present alongside unvalidated or unscoped "
                f"error/fatal finding(s) ({rule_ids})."
            )
        status = RunStatus.INCONCLUSIVE
        reason = (
            f"Inconclusive: {len(unscoped_errors)} provisional or non-failure-scoped "
            f"error/fatal finding(s) ({rule_ids}) cannot establish confirmed PASS or FAIL."
        )
        key_evidence = unscoped_errors

    # 3. INCOMPLETE: Non-empty log without normal VCS completion markers.
    elif parsed.metadata.appears_complete is False:
        if verified_passes:
            conflicts.append(
                "Explicit pass marker (TEST_EXPLICIT_PASS) found, but the log "
                "lacks normal VCS completion markers."
            )
        status = RunStatus.INCOMPLETE
        reason = (
            "Incomplete run: log ended without VCS completion markers "
            "($finish or VCS Simulation Report)."
        )
        key_evidence = list(verified_passes)

    # 4. INCONCLUSIVE: Empty log / no completion state determined.
    elif parsed.metadata.line_count == 0 or parsed.metadata.appears_complete is None:
        status = RunStatus.INCONCLUSIVE
        reason = "Inconclusive: log contains no meaningful simulation evidence."
        key_evidence = []

    # 5. INCONCLUSIVE: Unrecognized suspicious lines cannot be ignored for PASS.
    elif parsed.unknown_messages:
        if verified_passes:
            conflicts.append(
                f"Explicit pass marker found, but {len(parsed.unknown_messages)} "
                "unrecognized error-like line(s) require inspection."
            )
        status = RunStatus.INCONCLUSIVE
        reason = (
            f"Inconclusive: {len(parsed.unknown_messages)} unrecognized "
            "error/failure-like message(s) remain in the log."
        )
        key_evidence = list(verified_passes)

    # 6. INCONCLUSIVE: Completed normally, but no explicit pass evidence.
    elif not verified_passes:
        status = RunStatus.INCONCLUSIVE
        reason = (
            "Inconclusive: run completed without errors, but no explicit "
            "verified pass marker (TEST_EXPLICIT_PASS) was found."
        )
        key_evidence = []

    # 7. PASS: Explicit pass marker + normal completion + no errors/unknowns.
    else:
        pass_rule_ids = ", ".join(sorted({f.rule_id for f in verified_passes}))
        status = RunStatus.PASS
        reason = (
            f"Passed: explicit pass marker ({pass_rule_ids}) and normal VCS "
            "completion markers present with no error/fatal findings or unknown failure-like lines."
        )
        key_evidence = verified_passes

    return AnalysisResult(
        metadata=parsed.metadata,
        status=status,
        status_reason=reason,
        findings=parsed.findings,
        unknown_messages=parsed.unknown_messages,
        parser_warnings=parsed.parser_warnings,
        completion_markers=parsed.completion_markers,
        uvm_summary_counts=parsed.uvm_summary_counts,
        counts_by_severity=sev_counts,
        counts_by_category=cat_counts,
        conflicts=conflicts,
        limitations=limitations,
        key_evidence=key_evidence,
        parser_version=parsed.parser_version,
    )

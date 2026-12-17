"""Deterministic, context-aware classification rules for VCS simulation logs."""

from __future__ import annotations

from dataclasses import dataclass
import re

from rtl_triage.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
    UnknownMessage,
)


@dataclass(frozen=True, slots=True)
class ClassificationRule:
    """A single deterministic log-line classification rule."""

    rule_id: str
    category: FindingCategory
    severity: Severity
    description: str
    pattern: re.Pattern[str]
    confidence: Confidence = Confidence.PROVISIONAL
    provisional: bool = True
    message_group: int | None = None
    source_file_group: int | None = None
    source_line_group: int | None = None


# Note: All VCS 2025.06 rules below are marked provisional=True until validated
# against genuine Synopsys VCS 2025.06 logs captured from EDA Playground.
VCS_RULES: tuple[ClassificationRule, ...] = (
    # --- Elaboration errors (more specific Error-[CODE] prefixes first) ---
    ClassificationRule(
        rule_id="VCS_ELAB_ERROR",
        category=FindingCategory.ELABORATION,
        severity=Severity.ERROR,
        description="VCS elaboration error (e.g. unresolved module, port mismatch, illegal connection).",
        pattern=re.compile(
            r"^Error-\[(?P<code>UM|IPC|TPO|MRD|IPDW|NUP|ELAB[A-Z0-9_]*)\]\s*"
        ),
    ),
    # --- General VCS compilation / tool errors and warnings ---
    ClassificationRule(
        rule_id="VCS_COMP_ERROR",
        category=FindingCategory.COMPILATION,
        severity=Severity.ERROR,
        description="VCS compilation or tool error tagged with Error-[CODE].",
        pattern=re.compile(r"^Error-\[(?P<code>[A-Z0-9_-]+)\]\s*"),
        confidence=Confidence.HIGH,
        provisional=False,
    ),
    ClassificationRule(
        rule_id="VCS_COMP_WARNING",
        category=FindingCategory.COMPILATION,
        severity=Severity.WARNING,
        description="VCS compilation or tool warning tagged with Warning-[CODE].",
        pattern=re.compile(r"^Warning-\[(?P<code>[A-Z0-9_-]+)\]\s*"),
        confidence=Confidence.HIGH,
        provisional=False,
    ),
    # --- UVM diagnostics (match header span so secondary signals in body can also match) ---
    ClassificationRule(
        rule_id="UVM_FATAL",
        category=FindingCategory.UVM,
        severity=Severity.FATAL,
        description="UVM_FATAL report message.",
        pattern=re.compile(
            r"^UVM_FATAL\s+(?P<src>[^\s@(]+)\((?P<line>\d+)\)\s*@\s*\S+:\s*"
        ),
        source_file_group=1,
        source_line_group=2,
    ),
    ClassificationRule(
        rule_id="UVM_FATAL_NOSRC",
        category=FindingCategory.UVM,
        severity=Severity.FATAL,
        description="UVM_FATAL report message without file(line) location.",
        pattern=re.compile(r"^UVM_FATAL\s+@\s*\S+:\s*"),
    ),
    ClassificationRule(
        rule_id="UVM_ERROR",
        category=FindingCategory.UVM,
        severity=Severity.ERROR,
        description="UVM_ERROR report message.",
        pattern=re.compile(
            r"^UVM_ERROR\s+(?P<src>[^\s@(]+)\((?P<line>\d+)\)\s*@\s*\S+:\s*"
        ),
        source_file_group=1,
        source_line_group=2,
    ),
    ClassificationRule(
        rule_id="UVM_ERROR_NOSRC",
        category=FindingCategory.UVM,
        severity=Severity.ERROR,
        description="UVM_ERROR report message without file(line) location.",
        pattern=re.compile(r"^UVM_ERROR\s+@\s*\S+:\s*"),
    ),
    ClassificationRule(
        rule_id="UVM_WARNING",
        category=FindingCategory.UVM,
        severity=Severity.WARNING,
        description="UVM_WARNING report message.",
        pattern=re.compile(
            r"^UVM_WARNING\s+(?P<src>[^\s@(]+)\((?P<line>\d+)\)\s*@\s*\S+:\s*"
        ),
        source_file_group=1,
        source_line_group=2,
    ),
    ClassificationRule(
        rule_id="UVM_WARNING_NOSRC",
        category=FindingCategory.UVM,
        severity=Severity.WARNING,
        description="UVM_WARNING report message without file(line) location.",
        pattern=re.compile(r"^UVM_WARNING\s+@\s*\S+:\s*"),
    ),
    # --- Assertion failures ---
    ClassificationRule(
        rule_id="SVA_ASSERT_FAIL",
        category=FindingCategory.ASSERTION,
        severity=Severity.ERROR,
        description="SystemVerilog assertion failure with optional file and line.",
        pattern=re.compile(
            r'^"(?P<src>[^"]+)",\s*(?P<line>\d+):\s*(?P<msg>.*\bAssertion\b.*\bfailed\b.*)$'
        ),
        message_group=3,
        source_file_group=1,
        source_line_group=2,
    ),
    ClassificationRule(
        rule_id="SVA_ASSERT_FAIL_GENERIC",
        category=FindingCategory.ASSERTION,
        severity=Severity.ERROR,
        description="Assertion failure line without quoted source prefix.",
        pattern=re.compile(r"\bAssertion\b\s+\S+.*\bfailed\b"),
    ),
    # --- Fatal runtime errors & timeouts ---
    ClassificationRule(
        rule_id="VCS_RUNTIME_FATAL",
        category=FindingCategory.RUNTIME,
        severity=Severity.FATAL,
        description="VCS runtime $fatal diagnostic with source file and line.",
        pattern=re.compile(
            r'^Fatal:\s*"(?P<src>[^"]+)",\s*(?P<line>\d+):\s*(?P<msg>.+)$'
        ),
        confidence=Confidence.HIGH,
        provisional=False,
        message_group=3,
        source_file_group=1,
        source_line_group=2,
    ),
    ClassificationRule(
        rule_id="RUNTIME_FATAL",
        category=FindingCategory.RUNTIME,
        severity=Severity.FATAL,
        description="Generic simulator fatal runtime error or $fatal invocation.",
        pattern=re.compile(
            r"^(?:Fatal:\s*(?P<msg>.+)|\$fatal\b.*|Segmentation fault.*)$",
            re.IGNORECASE,
        ),
    ),
    ClassificationRule(
        rule_id="SIM_TIMEOUT",
        category=FindingCategory.TIMEOUT,
        severity=Severity.ERROR,
        description="Simulation watchdog or testbench timeout message.",
        pattern=re.compile(
            r"\b(?:watchdog\s+timeout|simulation\s+timed?\s*out|test\s+timed?\s*out)\b",
            re.IGNORECASE,
        ),
    ),
    # --- Explicit test outcome markers (evidence only; not final RunStatus) ---
    ClassificationRule(
        rule_id="TEST_EXPLICIT_FAIL",
        category=FindingCategory.TEST_RESULT,
        severity=Severity.ERROR,
        description="Explicit test failure marker emitted by testbench.",
        pattern=re.compile(r"\b(?:TEST_FAILED|UVM_TEST_FAILED|TEST\s+FAILED)\b"),
    ),
    ClassificationRule(
        rule_id="TEST_EXPLICIT_PASS",
        category=FindingCategory.TEST_RESULT,
        severity=Severity.INFO,
        description="Explicit test pass marker emitted by testbench (evidence only).",
        pattern=re.compile(r"\b(?:TEST_PASSED|UVM_TEST_PASSED|TEST\s+PASSED)\b"),
        confidence=Confidence.MEDIUM,
        provisional=False,
    ),
    ClassificationRule(
        rule_id="SPI_SCOREBOARD_PASS",
        category=FindingCategory.TEST_RESULT,
        severity=Severity.INFO,
        description="SPI UVM scoreboard explicit pass summary banner (evidence only).",
        pattern=re.compile(
            r"\[SPI_SCOREBOARD\]\s*=*\s*SPI\s+SCOREBOARD\s+PASSED\s*=*"
        ),
        confidence=Confidence.MEDIUM,
        provisional=False,
    ),
    # --- Runner / harness exit-code line (e.g., EDA Playground wrapper) ---
    ClassificationRule(
        rule_id="RUNNER_EXIT_CODE",
        category=FindingCategory.SIMULATOR,
        severity=Severity.ERROR,
        description=(
            "Non-zero runner or harness exit code reported in log "
            "(may be emitted by wrapper such as EDA Playground rather than VCS directly)."
        ),
        pattern=re.compile(r"^Exit code expected:\s*(\d+),\s*received:\s*(?!\1\b)(\d+)\s*$"),
        confidence=Confidence.MEDIUM,
        provisional=False,
    ),
)

_SUSPICIOUS_KEYWORD_RE = re.compile(
    r"\b(?:error|fatal|failed|failure|exception|abort(?:ed)?|segmentation\s+fault|timed?\s*out|watchdog)\b",
    re.IGNORECASE,
)

_BENIGN_SUMMARY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*UVM_(?:FATAL|ERROR|WARNING|INFO)\s*:\s*0\s*$"),
    re.compile(r"\b0\s+(?:errors?|warnings?|failures?|fatals?)\b", re.IGNORECASE),
    re.compile(r"\b(?:error|fail|warning)_(?:count|cnt|flag|en|mask|inj\w*)\b", re.IGNORECASE),
    re.compile(
        r"(?:^|[\s\]])(?:failed|failures?|errors?|fatals?|warnings?)\s*[:=]\s*0\s*$",
        re.IGNORECASE,
    ),
)


def _spans_overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def classify_line(
    line: str,
    log_file: str,
    line_number: int,
    rules: tuple[ClassificationRule, ...] = VCS_RULES,
) -> tuple[list[Finding], UnknownMessage | None]:
    """Classify a single log line using deterministic rules.

    Supports multiple non-overlapping matches on a single line while preventing
    overlapping rules from producing duplicate findings. Preserves unrecognized
    lines that look suspicious for manual inspection.
    """
    findings: list[Finding] = []
    matched_spans: list[tuple[int, int]] = []

    for rule in rules:
        match = rule.pattern.search(line)
        if match is None:
            continue
        span = match.span()
        if any(_spans_overlap(span, prev) for prev in matched_spans):
            continue

        matched_spans.append(span)
        if rule.message_group is not None and match.group(rule.message_group):
            message = match.group(rule.message_group).strip()
        elif span[0] == 0 and span[1] < len(line):
            message = line[span[1]:].strip() or line.strip()
        else:
            message = line.strip()
        source_file = (
            match.group(rule.source_file_group)
            if rule.source_file_group is not None
            else None
        )
        source_line_raw = (
            match.group(rule.source_line_group)
            if rule.source_line_group is not None
            else None
        )
        source_line = int(source_line_raw) if source_line_raw is not None else None

        findings.append(
            Finding(
                rule_id=rule.rule_id,
                category=rule.category,
                severity=rule.severity,
                message=message,
                raw_line=line,
                log_file=log_file,
                line_number=line_number,
                confidence=rule.confidence,
                provisional=rule.provisional,
                source_file=source_file,
                source_line=source_line,
            )
        )

    if findings:
        return findings, None

    if _SUSPICIOUS_KEYWORD_RE.search(line) and not any(
        benign.search(line) for benign in _BENIGN_SUMMARY_PATTERNS
    ):
        return [], UnknownMessage(
            raw_line=line,
            log_file=log_file,
            line_number=line_number,
            reason="Contains error/failure-like keyword without matching a known VCS rule.",
        )

    return [], None

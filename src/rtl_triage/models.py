"""Structured data models for RTL simulation log parsing and analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import json
from typing import Any


class RunStatus(str, Enum):
    """Formal run outcome states (assigned by Phase 2 analysis policy, not the parser)."""

    PASS = "PASS"
    FAIL = "FAIL"
    INCOMPLETE = "INCOMPLETE"
    INCONCLUSIVE = "INCONCLUSIVE"


class Severity(str, Enum):
    """Severity of an extracted log finding."""

    FATAL = "FATAL"
    ERROR = "ERROR"
    WARNING = "WARNING"
    INFO = "INFO"


class FindingCategory(str, Enum):
    """Domain category of an extracted log finding."""

    COMPILATION = "COMPILATION"
    ELABORATION = "ELABORATION"
    UVM = "UVM"
    ASSERTION = "ASSERTION"
    RUNTIME = "RUNTIME"
    TIMEOUT = "TIMEOUT"
    TEST_RESULT = "TEST_RESULT"
    SIMULATOR = "SIMULATOR"
    UNKNOWN = "UNKNOWN"


class Confidence(str, Enum):
    """Certainty of a rule match.

    HIGH: Unambiguous simulator-formatted diagnostic validated against real logs.
    MEDIUM: Structured pattern with strong context, minor format variation possible.
    LOW: Heuristic match that may require human inspection.
    PROVISIONAL: Pattern not yet validated against genuine VCS 2025.06 output.
    """

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    PROVISIONAL = "PROVISIONAL"


@dataclass(slots=True)
class Finding:
    """A single classified piece of evidence extracted from a simulation log."""

    rule_id: str
    category: FindingCategory
    severity: Severity
    message: str
    raw_line: str
    log_file: str
    line_number: int
    confidence: Confidence
    provisional: bool = True
    source_file: str | None = None
    source_line: int | None = None
    context_before: list[str] = field(default_factory=list)
    context_after: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return _enum_aware_dict(asdict(self))


@dataclass(slots=True)
class UnknownMessage:
    """An unrecognized but potentially important log line preserved for inspection."""

    raw_line: str
    log_file: str
    line_number: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class RunMetadata:
    """Metadata extracted from a simulation log without fabricating missing fields."""

    log_file: str
    simulator_name: str | None = None
    simulator_version: str | None = None
    test_name: str | None = None
    start_time: str | None = None
    finish_time: str | None = None
    sim_time: str | None = None
    run_id: str | None = None
    appears_complete: bool | None = None
    line_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ParsedLog:
    """Raw structured output produced by a simulator log parser (Phase 1).

    Note: The parser extracts evidence and metadata only. It does not declare
    an overall PASS/FAIL status; that responsibility belongs to Phase 2.
    """

    metadata: RunMetadata
    findings: list[Finding] = field(default_factory=list)
    unknown_messages: list[UnknownMessage] = field(default_factory=list)
    parser_warnings: list[str] = field(default_factory=list)
    completion_markers: list[str] = field(default_factory=list)
    uvm_summary_counts: dict[str, int] = field(default_factory=dict)
    parser_version: str = "vcs-parser-0.1.0"

    def to_dict(self) -> dict[str, Any]:
        return _enum_aware_dict(asdict(self))

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


@dataclass(slots=True)
class AnalysisResult:
    """Structured Phase 2 analysis output combining ParsedLog evidence with RunStatus."""

    metadata: RunMetadata
    status: RunStatus
    status_reason: str
    findings: list[Finding] = field(default_factory=list)
    unknown_messages: list[UnknownMessage] = field(default_factory=list)
    parser_warnings: list[str] = field(default_factory=list)
    completion_markers: list[str] = field(default_factory=list)
    uvm_summary_counts: dict[str, int] = field(default_factory=dict)
    counts_by_severity: dict[str, int] = field(default_factory=dict)
    counts_by_category: dict[str, int] = field(default_factory=dict)
    conflicts: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    key_evidence: list[Finding] = field(default_factory=list)
    parser_version: str = "vcs-parser-0.1.0"

    def to_dict(self) -> dict[str, Any]:
        return _enum_aware_dict(asdict(self))

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


class ComparisonReliability(str, Enum):
    """Reliability of regression comparison conclusions."""

    RELIABLE = "RELIABLE"
    PARTIAL = "PARTIAL"
    UNRELIABLE = "UNRELIABLE"


@dataclass(slots=True)
class RunSummary:
    """Compact summary of one run participating in a regression comparison."""

    log_file: str
    status: RunStatus
    simulator_name: str | None = None
    simulator_version: str | None = None
    test_name: str | None = None
    sim_time: str | None = None
    appears_complete: bool | None = None
    line_count: int = 0
    unknown_message_count: int = 0


@dataclass(slots=True)
class RegressionComparison:
    """Structured Phase 4 regression comparison between baseline and current runs."""

    baseline: RunSummary
    current: RunSummary
    status_transition: str
    reliability: ComparisonReliability
    reliability_reasons: list[str] = field(default_factory=list)
    new_failures: list[Finding] = field(default_factory=list)
    resolved_failures: list[Finding] = field(default_factory=list)
    unverified_absent_failures: list[Finding] = field(default_factory=list)
    persistent_failures: list[Finding] = field(default_factory=list)
    new_warnings: list[Finding] = field(default_factory=list)
    resolved_warnings: list[Finding] = field(default_factory=list)
    unverified_absent_warnings: list[Finding] = field(default_factory=list)
    persistent_warnings: list[Finding] = field(default_factory=list)
    ambiguous_matches: list[str] = field(default_factory=list)
    severity_deltas: dict[str, int] = field(default_factory=dict)
    metadata_diffs: dict[str, tuple[str | None, str | None]] = field(default_factory=dict)
    comparison_warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return _enum_aware_dict(asdict(self))

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


def _enum_aware_dict(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, dict):
        return {k: _enum_aware_dict(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_enum_aware_dict(v) for v in obj]
    return obj

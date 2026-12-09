"""Deterministic Synopsys VCS 2025.06 log parser."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
import re

from rtl_triage import PARSER_VERSION
from rtl_triage.ingestion import IngestionStats, stream_log_lines
from rtl_triage.models import Finding, ParsedLog, RunMetadata
from rtl_triage.parsers.base import BaseLogParser
from rtl_triage.rules import ClassificationRule, VCS_RULES, classify_line

_VCS_VERSION_RE = re.compile(
    r"(?:Compiler version|Runtime version|^\s*Version)\s+([A-Za-z]-?\d{4}\.\d{2}(?:-SP\d+)?(?:_[A-Za-z0-9]+)?|\d{4}\.\d{2}(?:-SP\d+)?(?:_[A-Za-z0-9]+)?)",
)
_VCS_BANNER_RE = re.compile(r"\b(?:Chronologic VCS|V C S\s+S i m u l a t i o n\s+R e p o r t)\b")
_TESTNAME_RE = re.compile(r"\+UVM_TESTNAME=([^\s]+)")
_FINISH_RE = re.compile(r"\$finish(?:\s+called|\s+at\s+simulation\s+time|\b)")
_VCS_REPORT_RE = re.compile(r"V C S\s+S i m u l a t i o n\s+R e p o r t")
_SIM_TIME_RE = re.compile(r"^\s*Time:\s*(.+?)\s*$")
_UVM_SUMMARY_COUNT_RE = re.compile(r"^\s*(UVM_(?:FATAL|ERROR|WARNING|INFO))\s*:\s*(\d+)\s*$")
_VCS_INDENTED_LOC_RE = re.compile(r'^\s+"(?P<src>[^"]+)",\s*(?P<line>\d+):\s*(?P<detail>.*)$')


@dataclass(slots=True)
class _PendingContext:
    """Tracks a finding waiting for up to `context_lines` trailing lines."""

    finding: Finding
    remaining: int


@dataclass(slots=True)
class VcsLogParser(BaseLogParser):
    """Streaming parser for Synopsys VCS simulation logs.

    Separates evidence extraction from final PASS/FAIL status determination.
    """

    simulator_name: str = "Synopsys VCS"
    context_lines: int = 2
    rules: tuple[ClassificationRule, ...] = field(default=VCS_RULES)

    def parse(self, log_path: str | Path) -> ParsedLog:
        path = Path(log_path)
        log_file_str = str(path)
        stats = IngestionStats()
        metadata = RunMetadata(log_file=log_file_str)

        findings: list[Finding] = []
        unknown_messages = []
        completion_markers: list[str] = []
        uvm_summary_counts: dict[str, int] = {}

        before_buffer: deque[str] = deque(maxlen=self.context_lines)
        pending_after: list[_PendingContext] = []
        active_vcs_finding: Finding | None = None

        for entry in stream_log_lines(path, stats=stats):
            line = entry.text

            # Attach trailing context to recent findings
            still_pending: list[_PendingContext] = []
            for item in pending_after:
                item.finding.context_after.append(line)
                item.remaining -= 1
                if item.remaining > 0:
                    still_pending.append(item)
            pending_after = still_pending

            # Extract metadata
            self._extract_metadata(line, metadata, completion_markers, uvm_summary_counts)

            # Classify line
            line_findings, unknown = classify_line(
                line=line,
                log_file=log_file_str,
                line_number=entry.line_number,
                rules=self.rules,
            )

            if line_findings:
                active_vcs_finding = None
                for finding in line_findings:
                    finding.context_before = list(before_buffer)
                    findings.append(finding)
                    if finding.rule_id in {"VCS_COMP_ERROR", "VCS_ELAB_ERROR", "VCS_COMP_WARNING"}:
                        active_vcs_finding = finding
                    if self.context_lines > 0:
                        pending_after.append(
                            _PendingContext(finding=finding, remaining=self.context_lines)
                        )
            else:
                is_continuation = active_vcs_finding is not None and line.startswith("  ")
                if is_continuation:
                    loc_match = _VCS_INDENTED_LOC_RE.match(line)
                    if loc_match and active_vcs_finding.source_file is None:
                        active_vcs_finding.source_file = loc_match.group("src")
                        active_vcs_finding.source_line = int(loc_match.group("line"))
                        detail = loc_match.group("detail").strip()
                        if detail:
                            active_vcs_finding.message = (
                                f"{active_vcs_finding.message} ({detail})"
                            )
                else:
                    active_vcs_finding = None
                    if unknown is not None:
                        unknown_messages.append(unknown)

            if self.context_lines > 0:
                before_buffer.append(line)

        metadata.line_count = stats.line_count
        if completion_markers:
            metadata.appears_complete = True
        elif stats.line_count > 0:
            metadata.appears_complete = False

        parser_warnings = list(stats.warnings or [])
        if metadata.simulator_name is None and stats.line_count > 0:
            parser_warnings.append(
                "No Synopsys VCS banner or version string was identified in the log."
            )

        return ParsedLog(
            metadata=metadata,
            findings=findings,
            unknown_messages=unknown_messages,
            parser_warnings=parser_warnings,
            completion_markers=completion_markers,
            uvm_summary_counts=uvm_summary_counts,
            parser_version=PARSER_VERSION,
        )

    def _extract_metadata(
        self,
        line: str,
        metadata: RunMetadata,
        completion_markers: list[str],
        uvm_summary_counts: dict[str, int],
    ) -> None:
        if metadata.simulator_name is None and _VCS_BANNER_RE.search(line):
            metadata.simulator_name = self.simulator_name

        if metadata.simulator_version is None:
            ver_match = _VCS_VERSION_RE.search(line)
            if ver_match:
                metadata.simulator_name = self.simulator_name
                metadata.simulator_version = ver_match.group(1)

        if metadata.test_name is None:
            test_match = _TESTNAME_RE.search(line)
            if test_match:
                metadata.test_name = test_match.group(1)

        if _FINISH_RE.search(line) or _VCS_REPORT_RE.search(line):
            completion_markers.append(line.strip())

        time_match = _SIM_TIME_RE.match(line)
        if time_match:
            metadata.sim_time = time_match.group(1)

        uvm_match = _UVM_SUMMARY_COUNT_RE.match(line)
        if uvm_match:
            uvm_summary_counts[uvm_match.group(1)] = int(uvm_match.group(2))

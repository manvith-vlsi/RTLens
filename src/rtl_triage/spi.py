"""Deterministic SPI scoreboard and coverage metrics extractor."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re

from rtl_triage.ingestion import stream_log_lines

_SPI_METRIC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "master_transactions",
        re.compile(r"\[SPI_SCOREBOARD\]\s*MASTER\s+TRANSACTIONS\s*=\s*(\d+)\b"),
    ),
    (
        "slave_transactions",
        re.compile(r"\[SPI_SCOREBOARD\]\s*SLAVE\s+TRANSACTIONS\s*=\s*(\d+)\b"),
    ),
    (
        "passed_transactions",
        re.compile(r"\[SPI_SCOREBOARD\]\s*PASSED\s*=\s*(\d+)\b"),
    ),
    (
        "failed_transactions",
        re.compile(r"\[SPI_SCOREBOARD\]\s*FAILED\s*=\s*(\d+)\b"),
    ),
    (
        "unmatched_master",
        re.compile(r"\[SPI_SCOREBOARD\]\s*UNMATCHED\s+MASTER\s*=\s*(\d+)\b"),
    ),
    (
        "unmatched_slave",
        re.compile(r"\[SPI_SCOREBOARD\]\s*UNMATCHED\s+SLAVE\s*=\s*(\d+)\b"),
    ),
)

_SPI_COVERAGE_RE = re.compile(
    r"\[SPI_COVERAGE\]\s*SPI\s+Functional\s+Coverage\s*=\s*(\d+(?:\.\d+)?)\s*%"
)
_SPI_PASS_BANNER_RE = re.compile(
    r"\[SPI_SCOREBOARD\]\s*=*\s*SPI\s+SCOREBOARD\s+PASSED\s*=*"
)


@dataclass(slots=True)
class SpiMetrics:
    """Validated SPI scoreboard and coverage metrics extracted from a VCS log."""

    master_transactions: int | None = None
    slave_transactions: int | None = None
    passed_transactions: int | None = None
    failed_transactions: int | None = None
    unmatched_master: int | None = None
    unmatched_slave: int | None = None
    functional_coverage_pct: float | None = None
    scoreboard_passed_banner: bool = False
    warnings: list[str] = field(default_factory=list)


def extract_spi_metrics(log_path: str | Path) -> SpiMetrics | None:
    """Extract SPI scoreboard and coverage metrics from a log file.

    Returns None when no SPI scoreboard or coverage evidence is present.
    Distinguishes genuine zero values (0) from missing or conflicting data (None).
    """
    path = Path(log_path)
    int_values: dict[str, int] = {}
    conflicted_fields: set[str] = set()
    coverage_pct: float | None = None
    coverage_conflicted = False
    has_banner = False
    warnings: list[str] = []

    for entry in stream_log_lines(path):
        line = entry.text
        if _SPI_PASS_BANNER_RE.search(line):
            has_banner = True

        for field_name, pattern in _SPI_METRIC_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            val = int(match.group(1))
            if field_name in conflicted_fields:
                continue
            if field_name in int_values and int_values[field_name] != val:
                conflicted_fields.add(field_name)
                del int_values[field_name]
                warnings.append(
                    f"Conflicting SPI metric values observed for {field_name}; marked unavailable."
                )
            else:
                int_values[field_name] = val

        cov_match = _SPI_COVERAGE_RE.search(line)
        if cov_match and not coverage_conflicted:
            cov_val = float(cov_match.group(1))
            if not (0.0 <= cov_val <= 100.0):
                coverage_conflicted = True
                coverage_pct = None
                warnings.append(
                    f"Out-of-range SPI functional coverage ({cov_val}%); marked unavailable."
                )
            elif coverage_pct is not None and coverage_pct != cov_val:
                coverage_conflicted = True
                coverage_pct = None
                warnings.append(
                    "Conflicting SPI functional coverage values observed; marked unavailable."
                )
            else:
                coverage_pct = cov_val

    has_any_metric = bool(int_values or conflicted_fields or coverage_pct is not None or coverage_conflicted or has_banner)
    if not has_any_metric:
        return None

    return SpiMetrics(
        master_transactions=int_values.get("master_transactions"),
        slave_transactions=int_values.get("slave_transactions"),
        passed_transactions=int_values.get("passed_transactions"),
        failed_transactions=int_values.get("failed_transactions"),
        unmatched_master=int_values.get("unmatched_master"),
        unmatched_slave=int_values.get("unmatched_slave"),
        functional_coverage_pct=coverage_pct,
        scoreboard_passed_banner=has_banner,
        warnings=warnings,
    )

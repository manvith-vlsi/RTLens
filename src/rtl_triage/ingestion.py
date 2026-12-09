"""Memory-safe streaming log ingestion with explicit error and encoding handling."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterator


class LogIngestionError(Exception):
    """Raised when a log file cannot be opened or read."""


@dataclass(frozen=True, slots=True)
class LogLine:
    """A single 1-indexed line yielded from a log stream."""

    line_number: int
    text: str


@dataclass(slots=True)
class IngestionStats:
    """Summary statistics collected while streaming a log file."""

    line_count: int = 0
    is_empty: bool = False
    had_decoding_replacements: bool = False
    warnings: list[str] | None = None

    def __post_init__(self) -> None:
        if self.warnings is None:
            self.warnings = []


def validate_log_path(path: str | Path) -> Path:
    """Validate that the target path exists and is a readable regular file."""
    log_path = Path(path)
    if not log_path.exists():
        raise LogIngestionError(f"Log file does not exist: {log_path}")
    if not log_path.is_file():
        raise LogIngestionError(f"Log path is not a regular file: {log_path}")
    return log_path


def stream_log_lines(
    path: str | Path,
    stats: IngestionStats | None = None,
) -> Iterator[LogLine]:
    """Stream a log file line-by-line without loading the full file into memory.

    Uses UTF-8 with BOM stripping (`utf-8-sig`) and `errors="replace"` so malformed
    byte sequences do not crash parsing. If replacement characters are introduced,
    a warning is recorded in `stats`.
    """
    log_path = validate_log_path(path)
    replacement_warned = False
    line_count = 0

    try:
        with log_path.open("r", encoding="utf-8-sig", errors="replace") as handle:
            for line_number, raw_line in enumerate(handle, start=1):
                line_count = line_number
                clean_line = raw_line.rstrip("\r\n")
                if "\ufffd" in clean_line and not replacement_warned:
                    replacement_warned = True
                    if stats is not None:
                        stats.had_decoding_replacements = True
                        stats.warnings.append(
                            f"Malformed byte sequence(s) replaced with U+FFFD while reading {log_path.name}."
                        )
                yield LogLine(line_number=line_number, text=clean_line)
    except OSError as exc:
        raise LogIngestionError(f"Failed to read log file {log_path}: {exc}") from exc

    if stats is not None:
        stats.line_count = line_count
        if line_count == 0:
            stats.is_empty = True
            stats.warnings.append(f"Log file is empty (0 lines): {log_path.name}.")

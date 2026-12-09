"""Abstract base interface for simulator log parsers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from rtl_triage.models import ParsedLog


class BaseLogParser(ABC):
    """Base class for deterministic simulator-specific log parsers."""

    simulator_name: str = "Unknown"

    @abstractmethod
    def parse(self, log_path: str | Path) -> ParsedLog:
        """Parse a simulation log file into a structured ParsedLog."""

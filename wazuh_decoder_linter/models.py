from __future__ import annotations

from dataclasses import dataclass, field

from .constants import Severity


class ConfigError(Exception):
    """
    Configuration error raised by CLI helper functions.
    """


@dataclass
class LintResult:
    """Single lint finding."""

    file: str
    message: str
    severity: Severity = Severity.ERROR
    line: int | None = None
    decoder_name: str | None = None

    def as_dict(self) -> dict[str, str | int]:
        data: dict[str, str | int] = {
            "file": self.file,
            "severity": str(self.severity),
            "message": self.message,
        }
        if self.line is not None:
            data["line"] = self.line
        if self.decoder_name:
            data["decoder"] = self.decoder_name
        return data

    def __str__(self) -> str:
        loc = f":{self.line}" if self.line else ""
        return f"[{str(self.severity).upper()}] {self.file}{loc} -- {self.message}"


@dataclass
class LintReport:
    """
    Aggregated findings.
    """

    results: list[LintResult] = field(default_factory=list)

    @property
    def errors(self) -> list[LintResult]:
        return [result for result in self.results if result.severity == Severity.ERROR]

    @property
    def warnings(self) -> list[LintResult]:
        return [result for result in self.results if result.severity == Severity.WARNING]

    @property
    def infos(self) -> list[LintResult]:
        return [result for result in self.results if result.severity == Severity.INFO]

    @property
    def has_errors(self) -> bool:
        return any(result.severity == Severity.ERROR for result in self.results)

    def has_failures(self, strict: bool = False) -> bool:
        """
        Check if report has failures (errors, or warnings in strict mode).
        """
        if self.has_errors:
            return True
        if strict and self.warnings:
            return True
        return False

    def add(self, result: LintResult) -> None:
        self.results.append(result)

    def merge(self, other: LintReport) -> None:
        self.results.extend(other.results)


@dataclass
class DecoderMeta:
    """
    Extracted metadata for cross-file chain validation.
    """

    name: str
    parent: str | None = None
    has_prematch: bool = False
    has_program_name: bool = False
    source_file: str = ""
    source_line: int | None = None

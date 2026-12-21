"""Finding records shared by the rule set."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"high": 0, "medium": 1, "low": 2}[self.value]


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    index: int
    where: str
    message: str
    advice: str

    def as_dict(self) -> dict[str, object]:
        return {
            "rule": self.rule,
            "severity": self.severity.value,
            "statement": self.index,
            "where": self.where,
            "message": self.message,
            "advice": self.advice,
        }

    def format(self, path: str) -> str:
        return (
            f"{path}: statement {self.index}: {self.severity.value}: "
            f"[{self.rule}] {self.message}"
        )


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.severity.rank, f.index, f.rule))

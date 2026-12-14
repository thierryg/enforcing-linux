"""Core data model for lksaudit: statuses, severities, catalog entries and results."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import List, Optional


class Status(str, enum.Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    INFO = "INFO"
    SKIPPED = "SKIPPED"
    NA = "NA"
    ERROR = "ERROR"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHTS[self]

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self]


SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 6,
    Severity.MEDIUM: 3,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class CheckDef:
    """One row of scripts/audit/catalog.psv."""

    id: str
    module: str
    severity: Severity
    needs_root: str  # "0", "p" or "1"
    kind: str  # custom | sysctl | kconfig
    param: str
    title: str
    rationale: str
    remediation: str
    references: List[str] = field(default_factory=list)


@dataclass
class Result:
    check: CheckDef
    status: Status
    detail: str

    def to_dict(self) -> dict:
        c = self.check
        return {
            "id": c.id,
            "module": c.module,
            "severity": c.severity.value,
            "status": self.status.value,
            "title": c.title,
            "detail": self.detail,
            "rationale": c.rationale,
            "remediation": c.remediation,
            "references": list(c.references),
            "needs_root": c.needs_root != "0",
        }


@dataclass
class Summary:
    total: int
    counts: dict
    score: Optional[float]
    coverage: float
    worst_failed_severity: str

    def to_dict(self) -> dict:
        d = {k.lower(): v for k, v in self.counts.items()}
        d.update(
            {
                "total": self.total,
                "score": self.score,
                "coverage": self.coverage,
                "worst_failed_severity": self.worst_failed_severity,
            }
        )
        return d

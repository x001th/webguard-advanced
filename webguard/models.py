from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Any

SEVERITY_ORDER = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
}

VALID_STATUSES = {
    "detection",
    "potential",
    "verified",
    "false-positive",
}


@dataclass
class Finding:
    title: str
    severity: str
    confidence: str
    category: str
    url: str
    description: str
    evidence: str
    remediation: str
    source: str

    status: str = "potential"
    validation_reason: str = ""
    cwe: str = ""
    timestamp: str = ""
    template_id: str = ""
    matcher_name: str = ""

    sources: list[str] = field(default_factory=list)
    matches: list[dict[str, str]] = field(default_factory=list)

    cvss_score: float | None = None
    cve: str = ""
    parameter: str = ""
    method: str = ""
    references: list[str] = field(default_factory=list)
    verification: dict[str, str] = field(default_factory=dict)

    def __post_init__(self):
        self.severity = str(self.severity).lower()
        self.confidence = str(self.confidence).lower()
        self.status = str(self.status).lower()

        if self.severity not in SEVERITY_ORDER:
            self.severity = "info"

        if self.confidence not in {"critical", "high", "medium", "low"}:
            self.confidence = "low"

        if self.status not in VALID_STATUSES:
            self.status = "potential"

        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()

        if not self.sources:
            self.sources = [self.source] if self.source else []

        if not self.matches:
            self.matches = []

        if self.cvss_score is not None:
            try:
                self.cvss_score = float(self.cvss_score)
                if not 0 <= self.cvss_score <= 10:
                    self.cvss_score = None
            except (TypeError, ValueError):
                self.cvss_score = None

        if self.template_id or self.matcher_name:
            match = {
                "source": self.source,
                "template_id": self.template_id,
                "matcher_name": self.matcher_name,
            }
            if match not in self.matches:
                self.matches.append(match)

    def key(self):
        base = (
            self.title.lower().strip(),
            self.url.lower().strip(),
            self.category.lower().strip(),
            self.source.lower().strip(),
        )

        if self.source.lower().strip() == "nuclei":
            return base + (
                self.template_id.lower().strip(),
                self.matcher_name.lower().strip(),
            )

        return base

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

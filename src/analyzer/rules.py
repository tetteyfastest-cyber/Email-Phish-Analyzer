from dataclasses import dataclass, field
from typing import Dict, Any, List

@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    details: str

@dataclass
class Scorecard:
    score: int = 0
    findings: List[Finding] = field(default_factory=list)

    def add(self, severity: str, rule_id: str, title: str, details: str, weight: int):
        self.score += weight
        self.findings.append(Finding(rule_id, title, severity, details))

from typing import Optional, Any
from pydantic import BaseModel, Field
from models import VulnerabilityResult, Severity
from core.evidence import Evidence


class Finding(BaseModel):
    name: str
    category: str  # sqli, xss, stored_xss, command_injection, traversal, ssrf, idor, file_upload, csrf, redirect
    severity: Severity = Severity.HIGH
    confidence: float = 0.95  # 0.0 - 1.0
    url: str = ""
    method: str = "GET"
    parameter: str = ""
    payload: str = ""
    evidence: Optional[Evidence] = None
    evidence_text: str = ""
    description: str = ""
    impact: str = ""
    exploit_scenario: str = ""
    recommendation: str = ""
    cwe: str = ""
    owasp: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)

    def to_vulnerability_result(self) -> VulnerabilityResult:
        """Convert Finding into standard VulnerabilityResult model for reporting & frontend UI."""
        evidence_str = self.evidence_text
        if not evidence_str and self.evidence:
            evidence_str = self.evidence.to_summary_string()
        if not evidence_str:
            evidence_str = f"Verified vulnerability '{self.name}' on {self.method} {self.url}"
            if self.parameter:
                evidence_str += f" (parameter: {self.parameter})"

        return VulnerabilityResult(
            name=self.name,
            category=self.category,
            severity=self.severity,
            url=self.url,
            payload=self.payload,
            evidence=evidence_str,
            description=self.description,
            impact=self.impact,
            exploit_scenario=self.exploit_scenario,
            recommendation=self.recommendation,
        )

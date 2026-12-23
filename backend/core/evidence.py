from typing import Optional, Any
from pydantic import BaseModel, Field


class Evidence(BaseModel):
    request_method: str = "GET"
    request_url: str = ""
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_data: Optional[Any] = None
    response_status: int = 0
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body_snippet: str = ""
    response_time_ms: float = 0.0
    baseline_status: Optional[int] = None
    baseline_body_snippet: Optional[str] = None
    reflection_found: bool = False
    diff_detected: bool = False
    confidence_score: float = 1.0  # 0.0 to 1.0
    metadata: dict[str, Any] = Field(default_factory=dict)

    def to_summary_string(self) -> str:
        """Render a readable evidence summary for reports and UI drawers."""
        lines = []
        if self.metadata.get("indicator"):
            lines.append(f"Indicator: {self.metadata['indicator']}")
        if self.request_method and self.request_url:
            lines.append(f"Request: {self.request_method} {self.request_url}")
        if self.request_data:
            lines.append(f"Payload Data: {str(self.request_data)[:200]}")
        if self.response_status:
            lines.append(f"Response Status: {self.response_status}")
        if self.response_body_snippet:
            lines.append(f"Evidence Body: {self.response_body_snippet[:300]}")
        return "\n".join(lines) if lines else (self.response_body_snippet or "Evidence verified.")

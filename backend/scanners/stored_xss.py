import uuid
from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from core.endpoint import ParameterType, ParameterLocation
from models import Severity


class StoredXSSScanner(BaseScanner):
    name = "Stored XSS Scanner"
    category = "stored_xss"
    description = "Tests for persistent / stored Cross-Site Scripting using two-phase correlation ID verification."
    supported_methods = ["POST"]
    supported_param_types = [ParameterType.COMMENT, ParameterType.TEXT, ParameterType.IDENTITY]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        # Find endpoints with comment/message/review/post submissions (e.g. /comments)
        for ep in context.endpoints:
            if ep.method == "POST":
                # Check for comment/text parameters
                comment_params = [p for p in ep.parameters if p.param_type in (ParameterType.COMMENT, ParameterType.TEXT, ParameterType.IDENTITY)]
                if not comment_params:
                    # Also consider if URL mentions comment or feedback or review
                    if any(kw in ep.url.lower() for kw in ["comment", "feedback", "review", "message", "post", "guestbook"]):
                        comment_params = ep.parameters

                if not comment_params:
                    continue

                for param in comment_params:
                    unique_id = uuid.uuid4().hex[:8]
                    probe_marker = f'<script id="vx_{unique_id}">/*stored_xss_probe*/</script>'
                    harmless_text = f'Safe Audit Test vx_{unique_id}'

                    test_data = {}
                    for p in ep.parameters:
                        if p.name == param.name:
                            test_data[p.name] = probe_marker
                        elif p.param_type == ParameterType.IDENTITY:
                            test_data[p.name] = f"auditor_{unique_id[:4]}"
                        else:
                            test_data[p.name] = harmless_text

                    try:
                        # 1. Phase 1: Submit stored payload
                        submit_resp = await context.request("POST", ep.url, data=test_data)
                        
                        # 2. Phase 2: Poll GET display endpoint
                        get_urls_to_check = [ep.url]
                        if ep.url.endswith("/"):
                            get_urls_to_check.append(ep.url.rstrip("/"))
                        else:
                            get_urls_to_check.append(f"{ep.url}/")

                        for check_url in get_urls_to_check:
                            check_resp = await context.request("GET", check_url)
                            
                            # Check if the stored payload was persisted and rendered unescaped
                            if probe_marker in check_resp.text or f"vx_{unique_id}" in check_resp.text:
                                is_raw_script = probe_marker in check_resp.text
                                evidence = Evidence(
                                    request_method="POST",
                                    request_url=ep.url,
                                    request_data=test_data,
                                    response_status=check_resp.status_code,
                                    response_body_snippet=check_resp.text[:300],
                                    reflection_found=is_raw_script,
                                    confidence_score=0.98 if is_raw_script else 0.85,
                                    metadata={"indicator": "Stored XSS payload persisted in feed/comments GET response"}
                                )

                                findings.append(Finding(
                                    name=f"Stored XSS in '{param.name}'",
                                    category="stored_xss",
                                    severity=Severity.HIGH,
                                    confidence=0.98,
                                    url=ep.url,
                                    method="POST",
                                    parameter=param.name,
                                    payload=probe_marker,
                                    evidence=evidence,
                                    description=f"The application permanently stores unsanitized user input in '{param.name}' and renders it verbatim to other visitors.",
                                    impact="Persistent script execution against all users viewing the page, enabling worm propagation, credential theft, and persistent session hijacking.",
                                    exploit_scenario="1. Attacker posts a comment containing malicious script. 2. Application stores comment in database. 3. Every visitor viewing the comments feed executes the attacker's script.",
                                    recommendation="Implement strict server-side HTML entity encoding when displaying persisted content, and enforce Content-Security-Policy (CSP).",
                                    cwe="CWE-79",
                                    owasp="A03:2021-Injection"
                                ))
                                break
                    except Exception:
                        continue

        return findings

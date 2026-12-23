from urllib.parse import urlencode
from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from core.verifier import check_exact_reflection, check_html_context_executable
from core.endpoint import ParameterType, ParameterLocation
from models import Severity

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    '"><svg onload=alert(1)>',
    '<img src=x onerror=alert(1)>',
    "'-alert(1)-'",
]


class XSSScanner(BaseScanner):
    name = "Reflected XSS Scanner"
    category = "xss"
    description = "Tests parameters and form inputs for context-aware reflected Cross-Site Scripting."
    supported_methods = ["GET", "POST"]
    supported_param_types = [ParameterType.SEARCH, ParameterType.TEXT, ParameterType.COMMENT, ParameterType.UNKNOWN]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        for ep in context.endpoints:
            # Skip endpoints known for command execution or file handling to prevent false positives
            if any(k in ep.url.lower() for k in ["/ping", "/download", "/upload", "/fetch"]):
                continue

            # 1. Test GET parameters
            if ep.method == "GET" and ep.parameters:
                for param in ep.parameters:
                    # Skip parameters that are hostname or file or id
                    if param.param_type in (ParameterType.HOSTNAME, ParameterType.FILE, ParameterType.IDENTIFIER):
                        continue

                    for payload in XSS_PAYLOADS[:3]:
                        test_params = {p.name: p.default_value or "test" for p in ep.parameters}
                        test_params[param.name] = payload

                        try:
                            resp = await context.request("GET", ep.url, params=test_params)
                            if check_exact_reflection(payload, resp.text):
                                is_exec, reason = check_html_context_executable(payload, resp.text)
                                full_url = f"{ep.url}?{urlencode(test_params)}"
                                evidence = Evidence(
                                    request_method="GET",
                                    request_url=full_url,
                                    response_status=resp.status_code,
                                    response_body_snippet=resp.text[:300],
                                    reflection_found=True,
                                    confidence_score=0.95 if is_exec else 0.80,
                                    metadata={"indicator": f"XSS Reflection: {reason}"}
                                )

                                findings.append(Finding(
                                    name=f"Reflected XSS in parameter '{param.name}'",
                                    category="xss",
                                    severity=Severity.HIGH,
                                    confidence=0.95,
                                    url=full_url,
                                    method="GET",
                                    parameter=param.name,
                                    payload=payload,
                                    evidence=evidence,
                                    description=f"The application reflects parameter '{param.name}' verbatim without proper HTML encoding.",
                                    impact="Attacker can execute arbitrary JavaScript in victim browsers, stealing session cookies and account credentials.",
                                    exploit_scenario="1. Attacker crafts URL with malicious JavaScript payload. 2. Victim clicks link. 3. Victim session cookie is sent to attacker's server.",
                                    recommendation="Implement contextual output encoding (e.g. DOMPurify or framework auto-escaping) and enforce a strict CSP header.",
                                    cwe="CWE-79",
                                    owasp="A03:2021-Injection"
                                ))
                                break
                        except Exception:
                            continue

            # 2. Test POST forms
            if ep.method == "POST" and ep.parameters:
                for param in ep.parameters:
                    if param.param_type in (ParameterType.CREDENTIAL, ParameterType.FILE):
                        continue

                    for payload in XSS_PAYLOADS[:2]:
                        test_data = {p.name: "test" for p in ep.parameters}
                        test_data[param.name] = payload

                        try:
                            resp = await context.request("POST", ep.url, data=test_data)
                            if check_exact_reflection(payload, resp.text):
                                is_exec, reason = check_html_context_executable(payload, resp.text)
                                evidence = Evidence(
                                    request_method="POST",
                                    request_url=ep.url,
                                    request_data=test_data,
                                    response_status=resp.status_code,
                                    response_body_snippet=resp.text[:300],
                                    reflection_found=True,
                                    confidence_score=0.95 if is_exec else 0.80,
                                    metadata={"indicator": f"Form XSS Reflection: {reason}"}
                                )

                                findings.append(Finding(
                                    name=f"Reflected XSS in form input '{param.name}'",
                                    category="xss",
                                    severity=Severity.HIGH,
                                    confidence=0.95,
                                    url=ep.url,
                                    method="POST",
                                    parameter=param.name,
                                    payload=payload,
                                    evidence=evidence,
                                    description=f"The form input '{param.name}' reflects unescaped user input in response body.",
                                    impact="Allows script execution when submitting forms or through CSRF-driven form submissions.",
                                    exploit_scenario="Attacker tricks user into submitting a crafted form that executes JavaScript in their session.",
                                    recommendation="Implement output sanitization and server-side input encoding.",
                                    cwe="CWE-79",
                                    owasp="A03:2021-Injection"
                                ))
                                break
                        except Exception:
                            continue

        return findings

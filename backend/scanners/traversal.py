from urllib.parse import urlencode
from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from core.endpoint import ParameterType, ParameterLocation
from models import Severity

TRAVERSAL_PAYLOADS = [
    ("../../etc/passwd", ["root:", "/bin/bash", "/bin/sh", "nobody:"]),
    ("..%2f..%2fetc%2fpasswd", ["root:", "/bin/bash", "/bin/sh"]),
    ("....//....//etc/passwd", ["root:", "/bin/bash", "/bin/sh"]),
    ("..\\..\\windows\\win.ini", ["[fonts]", "[extensions]", "[mci extensions]"]),
    ("../../package.json", ['"name":', '"version":', '"dependencies":']),
    ("../../app.py", ["import", "def ", "Flask", "app ="]),
]


class TraversalScanner(BaseScanner):
    name = "Path Traversal Scanner"
    category = "traversal"
    description = "Tests file-handling endpoints and parameters for Directory / Path Traversal vulnerabilities."
    supported_methods = ["GET", "POST"]
    supported_param_types = [ParameterType.FILE, ParameterType.TEXT, ParameterType.UNKNOWN]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        for ep in context.endpoints:
            is_file_endpoint = any(kw in ep.url.lower() for kw in ["/download", "/file", "/read", "/view", "/doc", "/template", "/fetch_file"])
            
            # 1. Test GET parameters
            if ep.method == "GET" and ep.parameters:
                for param in ep.parameters:
                    if not (is_file_endpoint or param.param_type in (ParameterType.FILE, ParameterType.TEXT) or any(k in param.name.lower() for k in ["file", "path", "doc", "page", "name", "template", "view"])):
                        continue

                    for payload, signatures in TRAVERSAL_PAYLOADS:
                        test_params = {p.name: p.default_value or "test.txt" for p in ep.parameters}
                        test_params[param.name] = payload

                        try:
                            resp = await context.request("GET", ep.url, params=test_params)
                            
                            # Check for file signature matches in response body
                            matched_sigs = [sig for sig in signatures if sig.lower() in resp.text.lower()]
                            if len(matched_sigs) >= 1 and (resp.status_code == 200 or len(matched_sigs) >= 2):
                                full_url = f"{ep.url}?{urlencode(test_params)}"
                                evidence = Evidence(
                                    request_method="GET",
                                    request_url=full_url,
                                    response_status=resp.status_code,
                                    response_body_snippet=resp.text[:300],
                                    confidence_score=0.98,
                                    metadata={"indicator": f"System/app file contents matched: {', '.join(matched_sigs)}"}
                                )

                                findings.append(Finding(
                                    name=f"Path Traversal in parameter '{param.name}'",
                                    category="traversal",
                                    severity=Severity.HIGH,
                                    confidence=0.98,
                                    url=full_url,
                                    method="GET",
                                    parameter=param.name,
                                    payload=payload,
                                    evidence=evidence,
                                    description=f"The parameter '{param.name}' allows arbitrary file system traversal and unauthorized file reading.",
                                    impact="Information Disclosure & Code Exposure. Attacker can read sensitive application files, server configuration, source code, and credentials.",
                                    exploit_scenario="1. Attacker submits directory traversal sequences (`../../etc/passwd`) in the `file` parameter. 2. Server reads and outputs the requested system file.",
                                    recommendation="Validate and sanitize file names. Use a strict whitelist of permitted files, or resolve absolute paths with boundary checks (e.g. ensuring path starts with base directory).",
                                    cwe="CWE-22",
                                    owasp="A01:2021-Broken Access Control"
                                ))
                                break
                        except Exception:
                            continue

        return findings

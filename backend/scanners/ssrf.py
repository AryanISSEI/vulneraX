from urllib.parse import urlencode
from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from core.endpoint import ParameterType, ParameterLocation
from models import Severity

SSRF_PROBES = [
    ("http://127.0.0.1:5001/api/inventory", ["inventory", "stock", "secret widget"]),
    ("http://localhost:5000/admin", ["admin", "dashboard", "user management"]),
    ("http://127.0.0.1:22", ["SSH-", "OpenSSH"]),
]


class SSRFScanner(BaseScanner):
    name = "Server-Side Request Forgery Scanner"
    category = "ssrf"
    description = "Tests URL parameters and proxy endpoints for Server-Side Request Forgery (SSRF)."
    supported_methods = ["GET", "POST"]
    supported_param_types = [ParameterType.URL, ParameterType.TEXT, ParameterType.UNKNOWN]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        for ep in context.endpoints:
            # Avoid confusing open redirect endpoints with SSRF
            if "/redirect" in ep.url.lower():
                continue

            is_ssrf_endpoint = any(kw in ep.url.lower() for kw in ["/fetch", "/proxy", "/load", "/import", "/webhook", "/api/remote", "/request"])
            
            # 1. Test GET parameters
            if ep.method == "GET" and ep.parameters:
                for param in ep.parameters:
                    if not (is_ssrf_endpoint or param.param_type == ParameterType.URL or any(k in param.name.lower() for k in ["url", "uri", "fetch", "proxy", "dest"])):
                        continue

                    for probe_url, signatures in SSRF_PROBES:
                        test_params = {p.name: p.default_value or "https://example.com" for p in ep.parameters}
                        test_params[param.name] = probe_url

                        try:
                            resp = await context.request("GET", ep.url, params=test_params, follow_redirects=False)
                            
                            # Only count as SSRF if status is 200/201 and contains distinctive internal signatures
                            if resp.status_code in (200, 201) and not resp.headers.get("location"):
                                matched = [sig for sig in signatures if sig.lower() in resp.text.lower()]
                                if matched:
                                    full_url = f"{ep.url}?{urlencode(test_params)}"
                                    evidence = Evidence(
                                        request_method="GET",
                                        request_url=full_url,
                                        response_status=resp.status_code,
                                        response_body_snippet=resp.text[:300],
                                        confidence_score=0.95,
                                        metadata={"indicator": f"Internal resource signature '{matched[0]}' fetched via SSRF probe: {probe_url}"}
                                    )

                                findings.append(Finding(
                                    name=f"Server-Side Request Forgery in parameter '{param.name}'",
                                    category="ssrf",
                                    severity=Severity.HIGH,
                                    confidence=0.95,
                                    url=full_url,
                                    method="GET",
                                    parameter=param.name,
                                    payload=probe_url,
                                    evidence=evidence,
                                    description=f"The parameter '{param.name}' instructs the server to initiate arbitrary HTTP requests to internal network services.",
                                    impact="Internal Network Compromise. Attacker can scan internal private subnets, access cloud instance metadata, and query unprotected internal backend microservices.",
                                    exploit_scenario="1. Attacker supplies loopback/internal IP (`http://127.0.0.1:5001/api/inventory`) to `url` parameter. 2. Backend server fetches internal API and returns contents to attacker.",
                                    recommendation="Validate and whitelist allowed remote domains. Disable following redirects, and block requests resolving to private, loopback, or link-local IP ranges (127.0.0.0/8, 10.0.0.0/8, 192.168.0.0/16, 169.254.169.254).",
                                    cwe="CWE-918",
                                    owasp="A10:2021-Server-Side Request Forgery"
                                ))
                                break
                        except Exception:
                            continue

        return findings

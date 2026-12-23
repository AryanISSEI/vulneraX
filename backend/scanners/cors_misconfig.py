from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from models import Severity


EVIL_ORIGINS = [
    "https://evil.com",
    "https://attacker.example.com",
    "null",
    "https://vulnerax-audit.com",
]


class CORSMisconfigScanner(BaseScanner):
    name = "CORS Misconfiguration Scanner"
    category = "cors_misconfig"
    description = "Tests for overly permissive Cross-Origin Resource Sharing (CORS) configurations that could allow unauthorized cross-origin data access."
    supported_methods = ["GET"]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        # Test the base URL and any API endpoints
        test_urls = [context.base_url]
        for ep in context.endpoints:
            if "/api" in ep.url.lower():
                test_urls.append(ep.url)
        # Deduplicate
        test_urls = list(set(test_urls))[:10]  # Cap at 10 to avoid excessive requests

        for url in test_urls:
            for origin in EVIL_ORIGINS:
                try:
                    resp = await context.request(
                        "GET",
                        url,
                        headers={"Origin": origin}
                    )

                    acao = resp.headers.get("access-control-allow-origin", "")
                    acac = resp.headers.get("access-control-allow-credentials", "")

                    vulnerable = False
                    vuln_type = ""

                    # Case 1: Server reflects the attacker's origin
                    if acao == origin and origin != "null":
                        vulnerable = True
                        vuln_type = "Origin Reflection"

                    # Case 2: Wildcard with credentials (critical misconfiguration)
                    elif acao == "*" and acac.lower() == "true":
                        vulnerable = True
                        vuln_type = "Wildcard + Credentials"

                    # Case 3: null origin accepted with credentials
                    elif origin == "null" and acao == "null" and acac.lower() == "true":
                        vulnerable = True
                        vuln_type = "Null Origin Accepted"

                    # Case 4: Wildcard alone (informational but noteworthy)
                    elif acao == "*":
                        # Only flag if the endpoint returns sensitive data indicators
                        body_lower = resp.text.lower() if hasattr(resp, 'text') else ""
                        if any(kw in body_lower for kw in ["email", "token", "user", "password", "session", "api_key"]):
                            vulnerable = True
                            vuln_type = "Wildcard on Sensitive Endpoint"

                    if vulnerable:
                        evidence = Evidence(
                            request_method="GET",
                            request_url=url,
                            request_headers={"Origin": origin},
                            response_status=resp.status_code,
                            response_headers={
                                "Access-Control-Allow-Origin": acao,
                                "Access-Control-Allow-Credentials": acac,
                            },
                            response_body_snippet=resp.text[:300] if hasattr(resp, 'text') else "",
                            confidence_score=0.90,
                            metadata={
                                "indicator": f"CORS {vuln_type}: Server responded with ACAO={acao}, ACAC={acac} for Origin={origin}",
                                "vuln_type": vuln_type,
                            }
                        )

                        severity = Severity.HIGH if acac.lower() == "true" else Severity.MEDIUM

                        findings.append(Finding(
                            name=f"CORS Misconfiguration — {vuln_type}",
                            category="cors_misconfig",
                            severity=severity,
                            confidence=0.90,
                            url=url,
                            method="GET",
                            parameter="Origin",
                            payload=origin,
                            evidence=evidence,
                            description=f"Endpoint '{url}' has a permissive CORS policy ({vuln_type}). When sent Origin: {origin}, the server responded with Access-Control-Allow-Origin: {acao}" + (f" and Access-Control-Allow-Credentials: {acac}" if acac else "") + ".",
                            impact="Cross-Origin Data Theft. A malicious website can make authenticated requests to this endpoint and read the response, potentially stealing sensitive user data, tokens, or session information.",
                            exploit_scenario=f"1. Attacker hosts a page at {origin} with JavaScript: fetch('{url}', {{credentials: 'include'}}).then(r => r.json()).then(data => exfiltrate(data)). 2. Victim visits attacker's page while logged in to the target. 3. Victim's browser sends the request with cookies and returns the response to attacker's script.",
                            recommendation="Configure CORS to only allow specific, trusted origins. Never reflect arbitrary Origin headers. Avoid using Access-Control-Allow-Credentials: true with wildcard or dynamic origins. Implement a strict allowlist of permitted origins.",
                            cwe="CWE-942",
                            owasp="A01:2021-Broken Access Control"
                        ))
                        break  # One finding per URL is enough

                except Exception:
                    continue

        return findings

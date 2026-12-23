from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from core.endpoint import ParameterType, ParameterLocation
from models import Severity
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse


CRLF_PAYLOADS = [
    "%0d%0aInjected-Header:VulneraX",
    "%0d%0a%0d%0a<script>alert(1)</script>",
    "%0d%0aSet-Cookie:vulnerax_test=1",
    "\r\nInjected-Header:VulneraX",
    "%0D%0AX-Injected:VulneraX",
    "%E5%98%8A%E5%98%8DInjected-Header:VulneraX",  # Unicode CRLF bypass
]


class CRLFInjectionScanner(BaseScanner):
    name = "CRLF Injection Scanner"
    category = "crlf_injection"
    description = "Tests URL parameters and path components for CRLF (\\r\\n) injection, enabling HTTP response splitting and header injection."
    supported_methods = ["GET", "POST"]
    supported_locations = [ParameterLocation.QUERY, ParameterLocation.PATH]
    supported_param_types = [ParameterType.TEXT, ParameterType.URL, ParameterType.REDIRECT, ParameterType.SEARCH]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        for ep in context.endpoints:
            for param in ep.parameters:
                if param.location not in (ParameterLocation.QUERY, ParameterLocation.PATH):
                    continue

                for payload in CRLF_PAYLOADS:
                    try:
                        if ep.method.upper() == "GET":
                            parsed = urlparse(ep.url)
                            qs = parse_qs(parsed.query, keep_blank_values=True)
                            qs[param.name] = [payload]
                            new_query = urlencode(qs, doseq=True)
                            test_url = urlunparse(parsed._replace(query=new_query))
                            resp = await context.request("GET", test_url)
                        else:
                            test_data = {p.name: (p.default_value or "test") for p in ep.parameters}
                            test_data[param.name] = payload
                            resp = await context.request("POST", ep.url, data=test_data)

                        # Check if injected header appears in response headers
                        injected_found = False
                        for header_name, header_val in resp.headers.items():
                            if "vulnerax" in header_name.lower() or "vulnerax" in header_val.lower():
                                injected_found = True
                                break
                            if "injected-header" in header_name.lower():
                                injected_found = True
                                break

                        # Also check for Set-Cookie injection
                        set_cookie = resp.headers.get("set-cookie", "")
                        if "vulnerax_test" in set_cookie:
                            injected_found = True

                        if injected_found:
                            evidence = Evidence(
                                request_method=ep.method,
                                request_url=ep.url,
                                request_data={param.name: payload},
                                response_status=resp.status_code,
                                response_headers=dict(resp.headers),
                                response_body_snippet=resp.text[:300],
                                reflection_found=True,
                                confidence_score=0.95,
                                metadata={"indicator": f"Injected header detected in response after CRLF payload in parameter '{param.name}'"}
                            )

                            findings.append(Finding(
                                name="CRLF Injection / HTTP Response Splitting",
                                category="crlf_injection",
                                severity=Severity.HIGH,
                                confidence=0.95,
                                url=ep.url,
                                method=ep.method,
                                parameter=param.name,
                                payload=payload,
                                evidence=evidence,
                                description=f"Parameter '{param.name}' on {ep.method} {ep.url} is vulnerable to CRLF injection. Injecting carriage return / line feed characters allows arbitrary HTTP headers to be added to the response.",
                                impact="HTTP Response Splitting. An attacker can inject arbitrary HTTP headers, enabling cache poisoning, XSS via header injection, session fixation via Set-Cookie injection, or redirect to malicious sites.",
                                exploit_scenario="1. Attacker crafts a URL with CRLF payload: ?param=%0d%0aSet-Cookie:admin=true 2. Victim clicks the link 3. Server echoes the payload into response headers, setting a forged cookie in the victim's browser.",
                                recommendation="Sanitize all user input before including it in HTTP response headers. Strip or reject \\r and \\n characters. Use framework-provided header-setting APIs that auto-escape special characters.",
                                cwe="CWE-113",
                                owasp="A03:2021-Injection"
                            ))
                            break  # One finding per parameter is enough

                    except Exception:
                        continue

        return findings

from urllib.parse import urlencode
from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from core.endpoint import ParameterType, ParameterLocation
from models import Severity

REDIRECT_TARGET = "https://www.google.com"

REDIRECT_PARAM_NAMES = [
    "url", "redirect", "next", "return", "returnto", "return_url",
    "goto", "dest", "destination", "redir", "redirect_uri", "continue", "forward", "to", "target", "ref", "site"
]


class OpenRedirectScanner(BaseScanner):
    name = "Open Redirect Scanner"
    category = "redirect"
    description = "Tests parameters and dedicated redirect endpoints for unvalidated external URL redirection."
    supported_methods = ["GET", "POST"]
    supported_param_types = [ParameterType.REDIRECT, ParameterType.URL, ParameterType.TEXT]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        for ep in context.endpoints:
            # Skip proxy/fetch endpoints to avoid false positives on fetched HTML content
            if any(kw in ep.url.lower() for kw in ["/fetch", "/proxy", "/load", "/download"]):
                continue

            is_redirect_endpoint = any(kw in ep.url.lower() for kw in ["/redirect", "/goto", "/redir", "/out", "/link", "/forward"])
            
            # 1. Test GET parameters
            if ep.method == "GET":
                target_params = ep.parameters.copy()
                if is_redirect_endpoint and not target_params:
                    for pname in REDIRECT_PARAM_NAMES[:5]:
                        target_params.append(ep.parameters[0] if ep.parameters else None)

                for param in ep.parameters:
                    if not (is_redirect_endpoint or param.param_type == ParameterType.REDIRECT or param.name.lower() in REDIRECT_PARAM_NAMES):
                        continue

                    test_params = {p.name: p.default_value or "1" for p in ep.parameters}
                    test_params[param.name] = REDIRECT_TARGET

                    try:
                        resp = await context.request("GET", ep.url, params=test_params, follow_redirects=False)
                        
                        is_redirect = False
                        location_header = resp.headers.get("location", "")
                        
                        # A. Check 30x Location header
                        if resp.status_code in (301, 302, 303, 307, 308) and ("google.com" in location_header or REDIRECT_TARGET in location_header):
                            is_redirect = True
                            
                        # B. Check HTML meta refresh tag specifically targeting the external redirect destination
                        if not is_redirect and is_redirect_endpoint and resp.status_code == 200:
                            body_lower = resp.text.lower()
                            if 'http-equiv="refresh"' in body_lower and "google.com" in body_lower:
                                is_redirect = True

                        if is_redirect:
                            full_url = f"{ep.url}?{urlencode(test_params)}"
                            evidence = Evidence(
                                request_method="GET",
                                request_url=full_url,
                                response_status=resp.status_code,
                                response_headers=dict(resp.headers),
                                response_body_snippet=f"Location: {location_header}" if location_header else resp.text[:200],
                                confidence_score=0.98,
                                metadata={"indicator": f"Redirects directly to external domain: {REDIRECT_TARGET}"}
                            )

                            findings.append(Finding(
                                name=f"Open Redirect via '{param.name}' parameter",
                                category="redirect",
                                severity=Severity.MEDIUM,
                                confidence=0.98,
                                url=full_url,
                                method="GET",
                                parameter=param.name,
                                payload=REDIRECT_TARGET,
                                evidence=evidence,
                                description=f"The application redirects users to arbitrary external URLs supplied in parameter '{param.name}'.",
                                impact="Phishing & Credential Theft. Attackers craft convincing links on the trusted domain that silently redirect victims to credential-harvesting phishing sites.",
                                exploit_scenario="1. Attacker crafts link: `https://target.com/redirect?url=https://evil-phishing.com`. 2. Victim trusts the target.com domain and clicks. 3. Victim is redirected to attacker's fake login page.",
                                recommendation="Validate redirect destination URLs against a strict whitelist of trusted internal paths or domains. Avoid user-supplied full URLs in redirection logic.",
                                cwe="CWE-601",
                                owasp="A01:2021-Broken Access Control"
                            ))
                            break
                    except Exception:
                        continue

        return findings

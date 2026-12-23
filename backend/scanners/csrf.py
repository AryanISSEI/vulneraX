from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from core.endpoint import ParameterType, ParameterLocation
from models import Severity

CSRF_TOKEN_NAMES = ["csrf", "token", "_token", "csrf_token", "csrftoken", "authenticity_token", "_csrf", "nonce"]


class CSRFScanner(BaseScanner):
    name = "Cross-Site Request Forgery Scanner"
    category = "csrf"
    description = "Inspects state-changing POST endpoints for missing anti-CSRF tokens and unprotected cross-origin actions."
    supported_methods = ["POST"]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        for ep in context.endpoints:
            # Skip authentication login endpoints (login forms are intentionally non-CSRF or have separate auth flow)
            if any(kw in ep.url.lower() for kw in ["/login", "/auth", "/signin", "/session", "/logout"]):
                continue

            # Focus on state-changing POST endpoints (e.g. change email, update password, settings)
            is_sensitive_action = ep.is_state_changing or any(
                kw in ep.url.lower() for kw in ["/change-email", "/email", "/password", "/profile", "/settings", "/update", "/transfer", "/delete", "/account"]
            )

            if ep.method == "POST" and is_sensitive_action:
                # 1. Check if form has any anti-CSRF token input
                has_csrf_token = any(
                    any(tname in p.name.lower() for tname in CSRF_TOKEN_NAMES)
                    for p in ep.parameters
                )

                if not has_csrf_token:
                    # Test submitting from a foreign Origin header
                    test_data = {}
                    for p in ep.parameters:
                        if p.param_type == ParameterType.EMAIL:
                            test_data[p.name] = "vulnerax_audit_test@attacker.com"
                        elif p.param_type == ParameterType.CREDENTIAL:
                            test_data[p.name] = "AuditPass123!"
                        else:
                            test_data[p.name] = "test_value"

                    cross_origin_headers = {
                        "Origin": "https://evil-attacker-site.com",
                        "Referer": "https://evil-attacker-site.com/attack.html",
                    }

                    try:
                        resp = await context.request(
                            "POST",
                            ep.url,
                            data=test_data,
                            headers=cross_origin_headers
                        )

                        # If request succeeded without rejection (status < 400 or 302 redirect)
                        if resp.status_code in (200, 201, 302):
                            evidence = Evidence(
                                request_method="POST",
                                request_url=ep.url,
                                request_data=test_data,
                                response_status=resp.status_code,
                                response_body_snippet=resp.text[:300],
                                confidence_score=0.90,
                                metadata={"indicator": "No anti-CSRF token found and cross-origin POST submission accepted without rejection"}
                            )

                            param_desc = ", ".join(p.name for p in ep.parameters)
                            findings.append(Finding(
                                name="Cross-Site Request Forgery (CSRF)",
                                category="csrf",
                                severity=Severity.MEDIUM,
                                confidence=0.90,
                                url=ep.url,
                                method="POST",
                                parameter=param_desc or "form",
                                payload="Cross-Origin POST without CSRF token",
                                evidence=evidence,
                                description=f"State-changing endpoint '{ep.url}' performs sensitive actions without requiring an anti-CSRF token or verifying Origin/Referer.",
                                impact="Unauthorized State Modification. An attacker can host a malicious webpage that secretly submits requests on behalf of an authenticated victim (e.g. changing email address or password).",
                                exploit_scenario="1. Attacker hosts a site with hidden auto-submitting form targeting `/change-email`. 2. Authenticated victim visits attacker's site. 3. Victim's browser automatically submits form with victim's session cookies, changing their email to attacker's address.",
                                recommendation="Implement unique, cryptographically strong anti-CSRF tokens for all state-changing forms. Enforce `SameSite=Lax` or `SameSite=Strict` on session cookies, and validate `Origin` and `Referer` headers.",
                                cwe="CWE-352",
                                owasp="A01:2021-Broken Access Control"
                            ))
                    except Exception:
                        continue

        return findings

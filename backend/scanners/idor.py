import re
from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from core.verifier import calculate_similarity
from core.endpoint import ParameterType, ParameterLocation
from models import Severity

USER_DATA_INDICATORS = ["email", "username", "name", "role", "balance", "address", "phone", "profile", "account"]


class IDORScanner(BaseScanner):
    name = "IDOR / Broken Access Control Scanner"
    category = "idor"
    description = "Tests resource identifiers (numeric IDs in path or query) for Insecure Direct Object References."
    supported_methods = ["GET"]
    supported_param_types = [ParameterType.IDENTIFIER]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        # 1. Test path-based identifiers (e.g. /user/1 -> /user/2)
        for ep in context.endpoints:
            # Match path endpoints with {id} or endpoints like /user/1
            if "{id}" in ep.url or any(k in ep.url.lower() for k in ["/user/", "/profile/", "/order/", "/invoice/", "/account/"]):
                base_pattern_url = ep.url
                if "{id}" in base_pattern_url:
                    url_user1 = base_pattern_url.replace("{id}", "1")
                    url_user2 = base_pattern_url.replace("{id}", "2")
                else:
                    url_user1 = re.sub(r"/\d+$", "/1", ep.url)
                    url_user2 = re.sub(r"/\d+$", "/2", ep.url)

                try:
                    resp1 = await context.request("GET", url_user1)
                    resp2 = await context.request("GET", url_user2)

                    if resp1.status_code == 200 and resp2.status_code == 200:
                        # Check if different data is returned and contains user record indicators
                        similarity = calculate_similarity(resp1.text, resp2.text)
                        has_user_data = any(ind in resp1.text.lower() for ind in USER_DATA_INDICATORS)

                        # If pages are distinct (similarity < 0.95) and contain user fields
                        if similarity < 0.98 and (has_user_data or len(resp1.text) > 50):
                            evidence = Evidence(
                                request_method="GET",
                                request_url=url_user2,
                                response_status=resp2.status_code,
                                response_body_snippet=f"User 1 Data:\n{resp1.text[:150]}\n\nUser 2 Data:\n{resp2.text[:150]}",
                                confidence_score=0.92,
                                metadata={"indicator": f"Different user records exposed across IDs (similarity: {similarity:.2f})"}
                            )

                            findings.append(Finding(
                                name="Insecure Direct Object Reference (IDOR) in '/user/<id>'",
                                category="idor",
                                severity=Severity.HIGH,
                                confidence=0.92,
                                url=url_user1,
                                method="GET",
                                parameter="id",
                                payload="2",
                                evidence=evidence,
                                description="The application accesses user and resource records based on a predictable numeric ID parameter without verifying the requester's authorization.",
                                impact="Unauthorized Data Access & Account Enumeration. An attacker can iterate over sequential IDs to view sensitive details, profiles, and private records of all registered users.",
                                exploit_scenario="1. Attacker requests `/user/1` and observes their own record. 2. Attacker modifies URL to `/user/2`. 3. Server returns full private profile of another user.",
                                recommendation="Enforce server-side authorization checks on all resource accesses. Verify that the requesting session owns the target resource before returning data, or use non-enumerable UUIDs.",
                                cwe="CWE-639",
                                owasp="A01:2021-Broken Access Control"
                            ))
                except Exception:
                    continue

            # 2. Test query parameter identifiers (e.g. ?id=1 vs ?id=2)
            if ep.method == "GET" and ep.parameters:
                for param in ep.parameters:
                    if param.param_type == ParameterType.IDENTIFIER:
                        try:
                            test_params1 = {p.name: p.default_value or "1" for p in ep.parameters}
                            test_params2 = test_params1.copy()
                            test_params2[param.name] = "2"

                            r1 = await context.request("GET", ep.url, params=test_params1)
                            r2 = await context.request("GET", ep.url, params=test_params2)

                            if r1.status_code == 200 and r2.status_code == 200:
                                sim = calculate_similarity(r1.text, r2.text)
                                if sim < 0.95 and any(ind in r1.text.lower() for ind in USER_DATA_INDICATORS):
                                    findings.append(Finding(
                                        name=f"Potential IDOR in parameter '{param.name}'",
                                        category="idor",
                                        severity=Severity.HIGH,
                                        confidence=0.88,
                                        url=f"{ep.url}?{param.name}=2",
                                        method="GET",
                                        parameter=param.name,
                                        payload="2",
                                        evidence_text=f"Different resource record returned for '{param.name}=2' (similarity {sim:.2f})",
                                        description=f"Query parameter '{param.name}' provides access to distinct records without access-control enforcement.",
                                        impact="Unauthorized horizontal privilege escalation and data disclosure.",
                                        exploit_scenario="Attacker iterates through ID numbers to view unauthorized records.",
                                        recommendation="Implement object-level access controls in application business logic.",
                                        cwe="CWE-639",
                                        owasp="A01:2021-Broken Access Control"
                                    ))
                                    break
                        except Exception:
                            continue

        return findings

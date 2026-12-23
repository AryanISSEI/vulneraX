from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from core.endpoint import ParameterLocation
from models import Severity


class HTTPSmugglingScanner(BaseScanner):
    name = "HTTP Request Smuggling Scanner"
    category = "http_smuggling"
    description = "Detects potential HTTP request smuggling (CL/TE and TE/CL desync) by probing for response discrepancies."
    supported_methods = ["POST"]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        # Test against the base URL only (smuggling is a server-level issue, not per-endpoint)
        target = context.base_url

        # Probe 1: CL.TE — Content-Length says short, Transfer-Encoding says chunked
        cl_te_payloads = [
            {
                "name": "CL.TE Desync",
                "headers": {
                    "Content-Length": "4",
                    "Transfer-Encoding": "chunked",
                },
                "body": "1\r\nZ\r\nQ\r\n",
            },
            {
                "name": "TE.CL Desync",
                "headers": {
                    "Transfer-Encoding": "chunked",
                    "Content-Length": "6",
                },
                "body": "0\r\n\r\nX",
            },
            {
                "name": "TE.TE Obfuscation",
                "headers": {
                    "Transfer-Encoding": "chunked",
                    "Transfer-encoding": " chunked",  # Case variation
                },
                "body": "1\r\nA\r\n0\r\n\r\n",
            },
        ]

        for probe in cl_te_payloads:
            try:
                # Send the smuggling probe
                resp = await context.request(
                    "POST",
                    target,
                    headers=probe["headers"],
                    data=probe["body"].encode("utf-8"),
                )

                # Indicators of smuggling vulnerability:
                # 1. Server hangs/times out (backend received partial request)
                # 2. Status 400 on one layer but 200 on another
                # 3. Unexpected status codes suggesting request pipeline confusion
                # 4. Connection reset or socket-level error

                suspicious = False
                indicator = ""

                if resp.status_code == 400:
                    # A 400 could mean the server parsed Transfer-Encoding differently
                    # We need a second request to confirm
                    try:
                        resp2 = await context.request("GET", target)
                        if resp2.status_code != 200:
                            suspicious = True
                            indicator = f"Follow-up GET returned {resp2.status_code} after {probe['name']} probe (expected 200). Possible request pipeline poisoning."
                    except Exception:
                        suspicious = True
                        indicator = f"Follow-up request failed after {probe['name']} probe. Connection may have been poisoned."

                elif resp.status_code in (0, 502, 503):
                    suspicious = True
                    indicator = f"Server returned {resp.status_code} to {probe['name']} probe, suggesting reverse proxy confusion."

                if suspicious:
                    evidence = Evidence(
                        request_method="POST",
                        request_url=target,
                        request_headers=probe["headers"],
                        request_data=probe["body"],
                        response_status=resp.status_code,
                        response_body_snippet=resp.text[:300] if hasattr(resp, 'text') else "",
                        confidence_score=0.70,
                        metadata={"indicator": indicator, "probe_type": probe["name"]}
                    )

                    findings.append(Finding(
                        name=f"Potential HTTP Request Smuggling ({probe['name']})",
                        category="http_smuggling",
                        severity=Severity.CRITICAL,
                        confidence=0.70,
                        url=target,
                        method="POST",
                        parameter="Transfer-Encoding / Content-Length",
                        payload=probe["body"],
                        evidence=evidence,
                        description=f"The server may be vulnerable to {probe['name']} HTTP request smuggling. Discrepancies in how front-end and back-end servers parse Content-Length and Transfer-Encoding headers can allow request boundary desynchronization.",
                        impact="Full request pipeline compromise. An attacker can poison the request queue to hijack other users' requests, bypass security controls (WAF, ACLs), perform cache poisoning, or escalate to credential theft.",
                        exploit_scenario=f"1. Attacker sends a specially crafted {probe['name']} request to the target. 2. The front-end proxy and back-end server disagree on where the request body ends. 3. Leftover bytes poison the next request in the pipeline, potentially attaching the attacker's payload to a victim's legitimate request.",
                        recommendation="Ensure front-end and back-end servers agree on request parsing. Disable Transfer-Encoding: chunked if not required. Use HTTP/2 end-to-end (not downgraded to HTTP/1.1). Normalize and reject ambiguous requests at the load balancer/WAF layer.",
                        cwe="CWE-444",
                        owasp="A05:2021-Security Misconfiguration"
                    ))

            except Exception:
                continue

        return findings

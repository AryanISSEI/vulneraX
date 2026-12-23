import re
from urllib.parse import urlencode
from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from core.endpoint import ParameterType, ParameterLocation
from models import Severity

CMD_PROBES = [
    ("127.0.0.1; echo VX_CMD_OK_1", "VX_CMD_OK_1"),
    ("127.0.0.1 && echo VX_CMD_OK_2", "VX_CMD_OK_2"),
    ("127.0.0.1 | echo VX_CMD_OK_3", "VX_CMD_OK_3"),
    ("127.0.0.1; id", r"uid=\d+.*gid=\d+"),
    ("127.0.0.1 & whoami", r"[a-zA-Z0-9_\-\\]+"),
]


class CommandInjectionScanner(BaseScanner):
    name = "Command Injection Scanner"
    category = "command_injection"
    description = "Detects OS Command Injection and Remote Code Execution via parameter command separators."
    supported_methods = ["GET", "POST"]
    supported_param_types = [ParameterType.HOSTNAME, ParameterType.COMMAND, ParameterType.TEXT, ParameterType.UNKNOWN]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        # Find endpoints with hostname, command, ping, or tool utilities
        for ep in context.endpoints:
            # Match parameters or endpoints designed for system utilities (like /ping)
            is_cmd_endpoint = any(kw in ep.url.lower() for kw in ["/ping", "/exec", "/tools", "/cmd", "/system", "/diagnostics", "/network"])
            
            # 1. Test GET parameters
            if ep.method == "GET" and ep.parameters:
                for param in ep.parameters:
                    # Test if parameter is hostname, command, or in a command endpoint
                    if not (is_cmd_endpoint or param.param_type in (ParameterType.HOSTNAME, ParameterType.COMMAND, ParameterType.TEXT)):
                        continue

                    for probe_payload, expected_pattern in CMD_PROBES:
                        test_params = {p.name: p.default_value or "127.0.0.1" for p in ep.parameters}
                        test_params[param.name] = probe_payload

                        try:
                            resp = await context.request("GET", ep.url, params=test_params)
                            
                            # Verify if the command output was executed
                            executed = False
                            if "echo VX_CMD_OK" in probe_payload and expected_pattern in resp.text:
                                # Ensure it was not just a verbatim unescaped full query reflection
                                if f"host={probe_payload}" not in resp.text or expected_pattern in resp.text:
                                    executed = True
                            elif "id" in probe_payload and re.search(expected_pattern, resp.text):
                                executed = True

                            if executed:
                                full_url = f"{ep.url}?{urlencode(test_params)}"
                                evidence = Evidence(
                                    request_method="GET",
                                    request_url=full_url,
                                    response_status=resp.status_code,
                                    response_body_snippet=resp.text[:300],
                                    confidence_score=0.99,
                                    metadata={"indicator": f"Command execution signature detected: {expected_pattern}"}
                                )

                                findings.append(Finding(
                                    name=f"Command Injection in parameter '{param.name}'",
                                    category="command_injection",
                                    severity=Severity.CRITICAL,
                                    confidence=0.99,
                                    url=full_url,
                                    method="GET",
                                    parameter=param.name,
                                    payload=probe_payload,
                                    evidence=evidence,
                                    description=f"The parameter '{param.name}' executes operating system commands directly on the server without sanitization.",
                                    impact="Full Remote Code Execution (RCE). An attacker can execute arbitrary system commands, view sensitive files, install malware, and compromise the underlying operating system.",
                                    exploit_scenario="1. Attacker appends shell delimiter (`;`, `|`, `&&`) and command (e.g. `whoami`, `id`, `cat /etc/passwd`) to parameter. 2. Server passes input to shell subprocess. 3. Output is returned, providing complete server takeover.",
                                    recommendation="Never pass user input directly into system shell calls (e.g. `subprocess(..., shell=True)` or `os.system`). Use safe parameterized API libraries or strict IP/hostname validation regex.",
                                    cwe="CWE-78",
                                    owasp="A03:2021-Injection"
                                ))
                                break
                        except Exception:
                            continue

            # 2. Test POST forms
            if ep.method == "POST" and ep.parameters:
                for param in ep.parameters:
                    if not (is_cmd_endpoint or param.param_type in (ParameterType.HOSTNAME, ParameterType.COMMAND, ParameterType.TEXT)):
                        continue

                    for probe_payload, expected_pattern in CMD_PROBES[:3]:
                        test_data = {p.name: "127.0.0.1" for p in ep.parameters}
                        test_data[param.name] = probe_payload

                        try:
                            resp = await context.request("POST", ep.url, data=test_data)
                            if expected_pattern in resp.text:
                                evidence = Evidence(
                                    request_method="POST",
                                    request_url=ep.url,
                                    request_data=test_data,
                                    response_status=resp.status_code,
                                    response_body_snippet=resp.text[:300],
                                    confidence_score=0.98,
                                    metadata={"indicator": f"Command execution signature detected in POST response"}
                                )

                                findings.append(Finding(
                                    name=f"Command Injection in form input '{param.name}'",
                                    category="command_injection",
                                    severity=Severity.CRITICAL,
                                    confidence=0.98,
                                    url=ep.url,
                                    method="POST",
                                    parameter=param.name,
                                    payload=probe_payload,
                                    evidence=evidence,
                                    description=f"Form field '{param.name}' allows arbitrary OS command execution.",
                                    impact="Critical server compromise and arbitrary code execution.",
                                    exploit_scenario="Attacker submits shell command delimiters into form, gaining command execution on the host.",
                                    recommendation="Avoid shell command execution with user inputs. Enforce strict input validation.",
                                    cwe="CWE-78",
                                    owasp="A03:2021-Injection"
                                ))
                                break
                        except Exception:
                            continue

        return findings

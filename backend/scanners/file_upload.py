from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from core.endpoint import ParameterType, ParameterLocation
from models import Severity

UPLOAD_PROBES = [
    ("vulnerax_probe.php", "<?php /* VulneraX Safe Audit Probe */ echo 'VX_UPLOAD_OK'; ?>", "application/x-php"),
    ("vulnerax_probe.phtml", "<?php echo 'VX_UPLOAD_OK'; ?>", "text/html"),
    ("vulnerax_probe.svg", '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>', "image/svg+xml"),
]


class FileUploadScanner(BaseScanner):
    name = "Unrestricted File Upload Scanner"
    category = "file_upload"
    description = "Tests multipart forms and file upload endpoints for unrestricted file type execution."
    supported_methods = ["POST"]
    supported_locations = [ParameterLocation.MULTIPART]
    supported_param_types = [ParameterType.FILE]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        for ep in context.endpoints:
            # Check for file parameters or upload endpoints
            has_file_param = any(p.param_type == ParameterType.FILE or p.location == ParameterLocation.MULTIPART for p in ep.parameters)
            is_upload_url = any(kw in ep.url.lower() for kw in ["/upload", "/file_upload", "/avatar", "/attachment", "/document"])

            if ep.method == "POST" and (has_file_param or is_upload_url):
                file_param_name = "file"
                for p in ep.parameters:
                    if p.param_type == ParameterType.FILE or p.location == ParameterLocation.MULTIPART:
                        file_param_name = p.name
                        break

                for filename, content, mime_type in UPLOAD_PROBES:
                    files = {file_param_name: (filename, content.encode('utf-8'), mime_type)}

                    try:
                        resp = await context.request("POST", ep.url, files=files)
                        
                        # Check if file upload was accepted
                        is_accepted = resp.status_code in (200, 201, 302) and not any(
                            err in resp.text.lower() for err in ["invalid file", "file type not allowed", "extension blocked", "forbidden format"]
                        )

                        if is_accepted:
                            evidence = Evidence(
                                request_method="POST",
                                request_url=ep.url,
                                response_status=resp.status_code,
                                response_body_snippet=resp.text[:300],
                                confidence_score=0.94,
                                metadata={"indicator": f"Server accepted executable file upload probe: {filename}"}
                            )

                            findings.append(Finding(
                                name="Unrestricted File Upload",
                                category="file_upload",
                                severity=Severity.HIGH,
                                confidence=0.94,
                                url=ep.url,
                                method="POST",
                                parameter=file_param_name,
                                payload=filename,
                                evidence=evidence,
                                description="The application accepts file uploads without verifying file extensions, MIME types, or executable content.",
                                impact="Remote Code Execution (RCE) / Stored XSS. If uploaded files are stored in a web-accessible directory, an attacker can upload a web shell (.php, .phtml) or malicious SVG and execute arbitrary code on the server.",
                                exploit_scenario="1. Attacker crafts a web shell (`shell.php`). 2. Attacker submits file to `/upload`. 3. Server saves file without validation. 4. Attacker browses to uploaded file URL to achieve RCE.",
                                recommendation="Validate file extensions against an allowlist of safe types (e.g. .jpg, .png, .pdf). Store uploaded files outside the web root, rename files with random UUIDs, and disable execution permissions on upload directories.",
                                cwe="CWE-434",
                                owasp="A04:2021-Insecure Design"
                            ))
                            break
                    except Exception:
                        continue

        return findings

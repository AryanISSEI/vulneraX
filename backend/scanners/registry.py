import asyncio
from typing import Optional
from core.scanner_context import ScannerContext
from core.finding import Finding
from scanners.base import BaseScanner
from scanners.sqli import SQLiScanner
from scanners.xss import XSSScanner
from scanners.stored_xss import StoredXSSScanner
from scanners.idor import IDORScanner
from scanners.command_injection import CommandInjectionScanner
from scanners.traversal import TraversalScanner
from scanners.ssrf import SSRFScanner
from scanners.file_upload import FileUploadScanner
from scanners.csrf import CSRFScanner
from scanners.redirect import OpenRedirectScanner
from scanners.crlf_injection import CRLFInjectionScanner
from scanners.http_smuggling import HTTPSmugglingScanner
from scanners.subdomain_takeover import SubdomainTakeoverScanner
from scanners.cors_misconfig import CORSMisconfigScanner
from scanners.jwt_weakness import JWTWeaknessScanner


class ScannerRegistry:
    """
    Orchestrates the modular vulnerability scanning pipeline.
    Manages registered scanner instances, runs them concurrently or in priority sequence,
    and returns deduplicated, normalized findings.
    """
    def __init__(self, scanners: list[BaseScanner] = None):
        if scanners is not None:
            self.scanners = scanners
        else:
            self.scanners = [
                # Injection & RCE
                SQLiScanner(),
                CommandInjectionScanner(),
                XSSScanner(),
                StoredXSSScanner(),
                CRLFInjectionScanner(),
                # Access Control & Traversal
                IDORScanner(),
                TraversalScanner(),
                SSRFScanner(),
                # Upload, CSRF & Redirect
                FileUploadScanner(),
                CSRFScanner(),
                OpenRedirectScanner(),
                # Infrastructure & Configuration
                HTTPSmugglingScanner(),
                SubdomainTakeoverScanner(),
                CORSMisconfigScanner(),
                # Cryptographic
                JWTWeaknessScanner(),
            ]

    def register(self, scanner: BaseScanner):
        """Add a custom scanner instance to the registry."""
        self.scanners.append(scanner)

    async def run_all(self, context: ScannerContext) -> list[Finding]:
        """Run all registered scanners against the provided ScannerContext."""
        all_findings: list[Finding] = []

        async def run_single_scanner(scanner: BaseScanner):
            try:
                findings = await scanner.scan(context)
                return findings or []
            except Exception as e:
                print(f"[ScannerRegistry] Error in {scanner.name}: {e}")
                return []

        # Run all scanners concurrently
        results = await asyncio.gather(*[run_single_scanner(s) for s in self.scanners])
        
        # Aggregate and deduplicate findings
        seen_keys = set()
        for scanner_findings in results:
            for f in scanner_findings:
                key = (f.name, f.url, f.parameter)
                if key not in seen_keys:
                    seen_keys.add(key)
                    all_findings.append(f)
                    context.add_finding(f)

        return all_findings

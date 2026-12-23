import asyncio
from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from models import Severity

# Fingerprints of known cloud services that respond with specific error pages
# when the subdomain/CNAME target has been deprovisioned.
TAKEOVER_FINGERPRINTS = {
    "GitHub Pages": {
        "cnames": ["github.io", "github.com"],
        "fingerprints": ["There isn't a GitHub Pages site here", "For root URLs (like http://example.com/)"],
    },
    "Amazon S3": {
        "cnames": ["s3.amazonaws.com", ".s3.amazonaws.com", "s3-website"],
        "fingerprints": ["NoSuchBucket", "The specified bucket does not exist"],
    },
    "Amazon CloudFront": {
        "cnames": ["cloudfront.net"],
        "fingerprints": ["The request could not be satisfied", "ERROR: The request could not be satisfied"],
    },
    "Heroku": {
        "cnames": ["herokudns.com", "herokussl.com", "herokuapp.com"],
        "fingerprints": ["No such app", "no-such-app", "herokucdn.com/error-pages"],
    },
    "Azure (Microsoft)": {
        "cnames": ["azurewebsites.net", "cloudapp.net", "trafficmanager.net", "blob.core.windows.net", "azure-api.net"],
        "fingerprints": ["404 Web Site not found", "The resource you are looking for has been removed"],
    },
    "Netlify": {
        "cnames": ["netlify.app", "netlify.com"],
        "fingerprints": ["Not Found - Request ID"],
    },
    "Vercel": {
        "cnames": ["vercel.app", "now.sh"],
        "fingerprints": ["The deployment could not be found"],
    },
    "Shopify": {
        "cnames": ["myshopify.com"],
        "fingerprints": ["Sorry, this shop is currently unavailable"],
    },
    "Surge.sh": {
        "cnames": ["surge.sh"],
        "fingerprints": ["project not found"],
    },
    "Fastly": {
        "cnames": ["fastly.net"],
        "fingerprints": ["Fastly error: unknown domain"],
    },
}


class SubdomainTakeoverScanner(BaseScanner):
    name = "Subdomain Takeover Scanner"
    category = "subdomain_takeover"
    description = "Detects dangling CNAME records pointing to deprovisioned cloud services, enabling subdomain takeover."
    supported_methods = ["GET"]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        # Extract DNS CNAME records from the scan context if available
        # Also probe common subdomains of the target domain
        domain = context.domain

        # Subdomains to probe
        common_subdomains = [
            "www", "blog", "shop", "store", "mail", "staging", "dev",
            "test", "beta", "api", "app", "portal", "admin", "cdn",
            "docs", "help", "support", "status", "go", "links",
        ]

        targets = [domain]  # Always test the base domain
        base_domain = domain.split(":")[ 0]  # Strip port if present
        for sub in common_subdomains:
            targets.append(f"{sub}.{base_domain}")

        async def check_subdomain(subdomain: str):
            """Check a single subdomain for takeover indicators."""
            test_url = f"https://{subdomain}"
            try:
                resp = await context.request("GET", test_url, follow_redirects=True)
                body = resp.text.lower() if hasattr(resp, 'text') else ""

                for service_name, config in TAKEOVER_FINGERPRINTS.items():
                    for fp in config["fingerprints"]:
                        if fp.lower() in body:
                            evidence = Evidence(
                                request_method="GET",
                                request_url=test_url,
                                response_status=resp.status_code,
                                response_body_snippet=resp.text[:500] if hasattr(resp, 'text') else "",
                                confidence_score=0.85,
                                metadata={
                                    "indicator": f"Subdomain '{subdomain}' returns '{service_name}' error fingerprint: '{fp}'",
                                    "service": service_name,
                                    "fingerprint_matched": fp,
                                }
                            )

                            return Finding(
                                name=f"Subdomain Takeover — {service_name}",
                                category="subdomain_takeover",
                                severity=Severity.HIGH,
                                confidence=0.85,
                                url=test_url,
                                method="GET",
                                parameter="CNAME",
                                payload=subdomain,
                                evidence=evidence,
                                description=f"Subdomain '{subdomain}' appears to have a dangling DNS record pointing to {service_name}. The service endpoint is no longer configured, making the subdomain available for takeover.",
                                impact="Full Subdomain Compromise. An attacker can register the abandoned service endpoint and serve arbitrary content under the victim's domain, enabling phishing, cookie theft (if cookies are scoped to the parent domain), and bypassing CSP/CORS policies.",
                                exploit_scenario=f"1. '{subdomain}' has a CNAME pointing to {service_name}. 2. The {service_name} project/bucket has been deleted. 3. Attacker creates a new {service_name} project claiming '{subdomain}'. 4. Attacker now controls all content served at https://{subdomain}/.",
                                recommendation=f"Remove the dangling DNS record for '{subdomain}', or re-provision the {service_name} resource. Audit all DNS CNAME records regularly and implement monitoring for unclaimed service endpoints.",
                                cwe="CWE-284",
                                owasp="A05:2021-Security Misconfiguration"
                            )
            except Exception:
                pass
            return None

        # Run subdomain checks with limited concurrency
        semaphore = asyncio.Semaphore(5)

        async def limited_check(sub):
            async with semaphore:
                return await check_subdomain(sub)

        results = await asyncio.gather(*[limited_check(t) for t in targets], return_exceptions=True)

        for result in results:
            if isinstance(result, Finding):
                findings.append(result)

        return findings

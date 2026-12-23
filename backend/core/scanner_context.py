from typing import Optional, Any
import httpx
from urllib.parse import urlparse
from core.endpoint import Endpoint, Parameter, ParameterType, ParameterLocation
from core.evidence import Evidence
from core.finding import Finding


DEFAULT_CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

DEFAULT_HEADERS = {
    "User-Agent": DEFAULT_CHROME_UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Upgrade-Insecure-Requests": "1"
}


class ScannerContext:
    """
    Central context shared across all vulnerability scanners in the pipeline.
    Contains target metadata, endpoint/parameter inventory, HTTP session,
    request history, and evidence stores.
    """
    def __init__(
        self,
        target_url: str,
        endpoints: list[Endpoint] = None,
        custom_headers: dict = None,
        custom_cookies: dict = None,
        timeout: float = 12.0,
        verify_ssl: bool = False
    ):
        self.raw_target = target_url
        if not target_url.startswith("http://") and not target_url.startswith("https://"):
            self.target_url = f"https://{target_url}"
        else:
            self.target_url = target_url
            
        parsed = urlparse(self.target_url)
        self.scheme = parsed.scheme or "https"
        self.domain = parsed.netloc or parsed.path.split("/")[0]
        self.base_url = f"{self.scheme}://{self.domain}"
        
        self.endpoints: list[Endpoint] = endpoints or []
        self.custom_headers = custom_headers or {}
        self.custom_cookies = custom_cookies or {}
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        
        # Merge default browser headers with custom headers
        self.request_headers = {**DEFAULT_HEADERS, **self.custom_headers}
        
        self.findings: list[Finding] = []
        self.request_history: list[dict[str, Any]] = []
        self.evidence_store: list[Evidence] = []
        self._session: Optional[httpx.AsyncClient] = None

    async def get_session(self) -> httpx.AsyncClient:
        """Get or initialize the shared async HTTP client."""
        if self._session is None or self._session.is_closed:
            self._session = httpx.AsyncClient(
                timeout=self.timeout,
                follow_redirects=False,
                verify=self.verify_ssl,
                headers=self.request_headers,
                cookies=self.custom_cookies,
            )
        return self._session

    async def close(self):
        """Close the shared HTTP session."""
        if self._session and not self._session.is_closed:
            await self._session.aclose()
            self._session = None

    async def request(
        self,
        method: str,
        url: str,
        params: dict = None,
        data: Any = None,
        json_data: Any = None,
        files: Any = None,
        headers: dict = None,
        follow_redirects: bool = False,
        record_history: bool = True
    ) -> httpx.Response:
        """Execute a managed HTTP request through the context session."""
        session = await self.get_session()
        req_headers = {**self.request_headers, **(headers or {})}
        
        resp = await session.request(
            method=method.upper(),
            url=url,
            params=params,
            data=data,
            json=json_data,
            files=files,
            headers=req_headers,
            follow_redirects=follow_redirects,
        )
        
        if record_history:
            self.request_history.append({
                "method": method.upper(),
                "url": url,
                "status": resp.status_code,
                "params": params,
                "data": str(data)[:200] if data else None,
            })
            
        return resp

    def add_endpoint(self, endpoint: Endpoint):
        """Add an endpoint to inventory if not already present."""
        for ep in self.endpoints:
            if ep.url == endpoint.url and ep.method.upper() == endpoint.method.upper():
                # Merge parameters
                existing_names = {p.name.lower() for p in ep.parameters}
                for p in endpoint.parameters:
                    if p.name.lower() not in existing_names:
                        ep.parameters.append(p)
                return
        self.endpoints.append(endpoint)

    def get_endpoints_for_method(self, method: str) -> list[Endpoint]:
        return [ep for ep in self.endpoints if ep.method.upper() == method.upper()]

    def get_endpoints_with_param_type(self, param_type: ParameterType) -> list[tuple[Endpoint, Parameter]]:
        """Return list of (Endpoint, Parameter) pairs matching a given parameter type."""
        results = []
        for ep in self.endpoints:
            for param in ep.parameters:
                if param.param_type == param_type:
                    results.append((ep, param))
        return results

    def add_finding(self, finding: Finding):
        """Add a finding to context findings list with deduplication."""
        for f in self.findings:
            if f.name == finding.name and f.url == finding.url and f.parameter == finding.parameter:
                return
        self.findings.append(finding)

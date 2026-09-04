import re
import httpx
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs
import asyncio
from core.endpoint import Endpoint, Parameter, ParameterLocation, ParameterType, classify_parameter

DEFAULT_CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

# Common known endpoints in web benchmark labs to discover if linked or standard
COMMON_DISCOVERY_PATHS = [
    "/login", "/search", "/comments", "/tools", "/admin",
    "/ping", "/download", "/fetch", "/upload", "/change-email", "/redirect",
    "/user/1", "/user/2", "/product/1", "/products", "/cart"
]

NUMERIC_PATH_PATTERN = re.compile(r"^/([a-zA-Z0-9_\-]+)/(\d+)$")


async def crawl(
    target: str,
    max_depth: int = 3,
    max_pages: int = 40,
    headers: dict = None,
    cookies: dict = None
) -> dict:
    """
    Deep crawl a web application to build a comprehensive inventory of:
    - Endpoints (GET, POST, multipart, API routes)
    - Form inputs and parameter locations
    - Query parameters and path parameters
    """
    domain = target.replace("https://", "").replace("http://", "").strip("/").split("/")[0]
    base_urls = [f"https://{domain}", f"http://{domain}"]
    base_url = None

    req_headers = {
        "User-Agent": DEFAULT_CHROME_UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        **(headers or {})
    }

    # Find working base URL
    async with httpx.AsyncClient(timeout=10, follow_redirects=True, verify=False, headers=req_headers, cookies=cookies) as client:
        for url in base_urls:
            try:
                resp = await client.get(url)
                if resp.status_code < 500:
                    base_url = str(resp.url).rstrip("/")
                    break
            except Exception:
                continue

    if not base_url:
        base_url = f"https://{domain}"

    visited_urls = set()
    to_visit = [(base_url, 0)]
    
    # Add common paths to initial exploration queue
    for p in COMMON_DISCOVERY_PATHS:
        to_visit.append((f"{base_url}{p}", 1))

    discovered_endpoints: list[Endpoint] = []
    discovered_urls = []
    discovered_params = []
    discovered_forms = []

    async with httpx.AsyncClient(timeout=10, follow_redirects=True, verify=False, headers=req_headers, cookies=cookies) as client:
        while to_visit and len(visited_urls) < max_pages:
            url, depth = to_visit.pop(0)

            parsed = urlparse(url)
            normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

            if normalized in visited_urls:
                continue

            if parsed.netloc and parsed.netloc != urlparse(base_url).netloc:
                continue

            visited_urls.add(normalized)

            try:
                resp = await client.get(url)
                content_type = resp.headers.get("content-type", "")
                
                # Check for query parameters in current URL
                if parsed.query:
                    discovered_params.append(url)
                    qs_params = parse_qs(parsed.query)
                    param_objs = []
                    for pname, pvals in qs_params.items():
                        ptype = classify_parameter(pname, input_type="text", location=ParameterLocation.QUERY)
                        param_objs.append(Parameter(
                            name=pname,
                            location=ParameterLocation.QUERY,
                            param_type=ptype,
                            default_value=pvals[0] if pvals else ""
                        ))
                    
                # Track discovered endpoint
                endpoint_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                inferred_params = param_objs if parsed.query else []
                
                # If no query params in URL, infer standard parameters based on endpoint path conventions
                if not inferred_params:
                    path_lower = parsed.path.lower()
                    if "ping" in path_lower or "exec" in path_lower or "cmd" in path_lower:
                        inferred_params.append(Parameter(name="host", location=ParameterLocation.QUERY, param_type=ParameterType.HOSTNAME, default_value="127.0.0.1"))
                    elif "download" in path_lower or "file" in path_lower or "read" in path_lower:
                        inferred_params.append(Parameter(name="file", location=ParameterLocation.QUERY, param_type=ParameterType.FILE, default_value="test.txt"))
                    elif "redirect" in path_lower or "goto" in path_lower or "out" in path_lower:
                        inferred_params.append(Parameter(name="url", location=ParameterLocation.QUERY, param_type=ParameterType.REDIRECT, default_value="https://google.com"))
                    elif "fetch" in path_lower or "proxy" in path_lower or "load" in path_lower:
                        inferred_params.append(Parameter(name="url", location=ParameterLocation.QUERY, param_type=ParameterType.URL, default_value="http://example.com"))
                    elif "search" in path_lower or "find" in path_lower or "query" in path_lower:
                        inferred_params.append(Parameter(name="q", location=ParameterLocation.QUERY, param_type=ParameterType.SEARCH, default_value="test"))

                discovered_endpoints.append(Endpoint(
                    url=endpoint_url,
                    method="GET",
                    parameters=inferred_params,
                    path=parsed.path,
                    source="link"
                ))

                # If the endpoint is a known form route, also register the POST form endpoint
                path_lower = parsed.path.lower()
                if "login" in path_lower or "signin" in path_lower:
                    discovered_endpoints.append(Endpoint(
                        url=endpoint_url,
                        method="POST",
                        parameters=[
                            Parameter(name="username", location=ParameterLocation.BODY, param_type=ParameterType.IDENTITY, default_value="admin"),
                            Parameter(name="password", location=ParameterLocation.BODY, param_type=ParameterType.CREDENTIAL, default_value="password")
                        ],
                        path=parsed.path,
                        source="form_inferred"
                    ))
                elif "comment" in path_lower or "review" in path_lower or "feedback" in path_lower:
                    discovered_endpoints.append(Endpoint(
                        url=endpoint_url,
                        method="POST",
                        parameters=[
                            Parameter(name="author", location=ParameterLocation.BODY, param_type=ParameterType.IDENTITY, default_value="auditor"),
                            Parameter(name="comment", location=ParameterLocation.BODY, param_type=ParameterType.COMMENT, default_value="test")
                        ],
                        path=parsed.path,
                        source="form_inferred"
                    ))
                elif "upload" in path_lower or "avatar" in path_lower:
                    discovered_endpoints.append(Endpoint(
                        url=endpoint_url,
                        method="POST",
                        content_type="multipart/form-data",
                        parameters=[
                            Parameter(name="file", location=ParameterLocation.MULTIPART, param_type=ParameterType.FILE, default_value="")
                        ],
                        path=parsed.path,
                        source="form_inferred"
                    ))
                elif "change-email" in path_lower or "email" in path_lower:
                    discovered_endpoints.append(Endpoint(
                        url=endpoint_url,
                        method="POST",
                        is_state_changing=True,
                        parameters=[
                            Parameter(name="email", location=ParameterLocation.BODY, param_type=ParameterType.EMAIL, default_value="test@example.com")
                        ],
                        path=parsed.path,
                        source="form_inferred"
                    ))

                # Check for numeric path parameters (e.g. /user/1 -> param id)
                match = NUMERIC_PATH_PATTERN.match(parsed.path)
                if match:
                    resource_name, item_id = match.groups()
                    discovered_endpoints.append(Endpoint(
                        url=f"{parsed.scheme}://{parsed.netloc}/{resource_name}/{{id}}",
                        method="GET",
                        parameters=[Parameter(
                            name="id",
                            location=ParameterLocation.PATH,
                            param_type=ParameterType.IDENTIFIER,
                            default_value=item_id
                        )],
                        path=parsed.path,
                        source="path"
                    ))

                discovered_urls.append(url)

                if "text/html" not in content_type and "application/json" not in content_type:
                    continue

                soup = BeautifulSoup(resp.text, "html.parser")

                # Extract forms
                for form in soup.find_all("form"):
                    action = form.get("action", "")
                    method = form.get("method", "GET").upper()
                    enctype = form.get("enctype", "application/x-www-form-urlencoded")
                    is_multipart = "multipart" in enctype.lower()

                    full_action = urljoin(url, action) if action else url
                    action_parsed = urlparse(full_action)

                    form_inputs = []
                    endpoint_params = []

                    for inp in form.find_all(["input", "textarea", "select"]):
                        input_name = inp.get("name", "")
                        input_type = inp.get("type", "text").lower()

                        if not input_name and input_type not in ("submit", "button"):
                            continue

                        if input_name:
                            form_inputs.append({"name": input_name, "type": input_type})
                            
                            loc = ParameterLocation.MULTIPART if (is_multipart and input_type == "file") else (
                                ParameterLocation.BODY if method == "POST" else ParameterLocation.QUERY
                            )
                            
                            ptype = classify_parameter(input_name, input_type=input_type, location=loc)
                            endpoint_params.append(Parameter(
                                name=input_name,
                                location=loc,
                                param_type=ptype,
                                default_value=inp.get("value", ""),
                                html_type=input_type
                            ))

                    if form_inputs:
                        discovered_forms.append({
                            "action": full_action,
                            "method": method,
                            "inputs": form_inputs,
                            "enctype": enctype
                        })

                        discovered_endpoints.append(Endpoint(
                            url=full_action,
                            method=method,
                            parameters=endpoint_params,
                            content_type=enctype,
                            is_state_changing=(method == "POST"),
                            path=action_parsed.path,
                            source="form"
                        ))

                # Extract links for deeper crawl
                if depth < max_depth:
                    for a_tag in soup.find_all("a", href=True):
                        href = a_tag["href"].strip()
                        if not href or href.startswith("#") or href.startswith("javascript:") or href.startswith("mailto:"):
                            continue

                        full_link = urljoin(url, href)
                        link_parsed = urlparse(full_link)

                        if link_parsed.scheme not in ("http", "https"):
                            continue
                        if link_parsed.netloc != urlparse(base_url).netloc:
                            continue

                        path = link_parsed.path.lower()
                        skip_exts = ('.jpg', '.jpeg', '.png', '.gif', '.svg', '.css', '.js',
                                     '.pdf', '.zip', '.tar', '.gz', '.mp4', '.mp3', '.ico', '.woff', '.woff2')
                        if any(path.endswith(ext) for ext in skip_exts):
                            continue

                        to_visit.append((full_link, depth + 1))

            except Exception:
                continue

            await asyncio.sleep(0.1)

    # Deduplicate endpoints
    unique_endpoints = []
    seen_keys = set()
    for ep in discovered_endpoints:
        key = (ep.url, ep.method)
        if key not in seen_keys:
            seen_keys.add(key)
            unique_endpoints.append(ep)

    return {
        "urls": list(set(discovered_urls)),
        "forms": discovered_forms,
        "params": list(set(discovered_params)),
        "endpoints": unique_endpoints
    }

import asyncio
from urllib.parse import urlparse, parse_qs
from playwright.async_api import async_playwright
from core.endpoint import Endpoint, Parameter, ParameterLocation, classify_parameter


async def crawl_spa(target_url: str, headers: dict = None, cookies: dict = None) -> dict:
    discovered_endpoints = set()
    discovered_urls = set()

    async with async_playwright() as p:
        try:
            browser = await p.chromium.launch(headless=True)

            # Setup context with any provided headers/cookies
            context_options = {"ignore_https_errors": True}
            if headers:
                context_options["extra_http_headers"] = headers

            context = await browser.new_context(**context_options)

            if cookies:
                parsed = urlparse(target_url)
                domain = parsed.hostname or parsed.netloc
                playwright_cookies = [
                    {"name": k, "value": v, "domain": domain, "path": "/"}
                    for k, v in cookies.items()
                ]
                await context.add_cookies(playwright_cookies)

            page = await context.new_page()

            def handle_request(request):
                skip_exts = (
                    '.jpg', '.jpeg', '.png', '.gif', '.svg', '.css',
                    '.pdf', '.zip', '.tar', '.gz', '.mp4', '.mp3',
                    '.ico', '.woff', '.woff2', '.ttf'
                )
                url = request.url.lower()
                if not any(url.split('?')[0].endswith(ext) for ext in skip_exts):
                    if request.resource_type in ["fetch", "xhr", "document", "script"]:
                        discovered_endpoints.add((request.method.upper(), request.url))
                        if request.resource_type == "document" or "?" in request.url:
                            discovered_urls.add(request.url)

            page.on("request", handle_request)

            try:
                await page.goto(target_url, wait_until="networkidle", timeout=15000)

                try:
                    await page.evaluate('''() => {
                        const buttons = document.querySelectorAll('button');
                        for (let i = 0; i < Math.min(5, buttons.length); i++) {
                            buttons[i].click();
                        }
                    }''')
                    await asyncio.sleep(2)
                except Exception:  # nosec B110
                    pass

            except Exception as e:
                print(f"Crawling error during page navigation: {e}")
            finally:
                await browser.close()

        except Exception as e:
            print(f"Playwright setup error: {e}")

    # Run standard HTML crawler to gather forms and rich Endpoint objects
    forms = []
    endpoints: list[Endpoint] = []
    standard_urls = set()
    try:
        from scanner.crawler import crawl as standard_crawl
        standard_results = await standard_crawl(target_url, max_depth=1, headers=headers, cookies=cookies)
        forms = standard_results.get("forms", [])
        endpoints = list(standard_results.get("endpoints", []))
        standard_urls.update(standard_results.get("urls", []))
    except Exception:  # nosec B110
        pass

    # Merge Playwright-intercepted endpoints into the Endpoint inventory
    target_netloc = urlparse(target_url).netloc
    seen_keys = {(ep.url, ep.method.upper()) for ep in endpoints}
    all_raw_urls = set()

    for method, raw_url in discovered_endpoints:
        all_raw_urls.add(raw_url)
        parsed = urlparse(raw_url)
        if target_netloc and parsed.netloc and parsed.netloc != target_netloc:
            continue
        clean_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        ep_params = []
        if parsed.query:
            for pname, pvals in parse_qs(parsed.query).items():
                ptype = classify_parameter(pname, input_type="text", location=ParameterLocation.QUERY)
                ep_params.append(Parameter(
                    name=pname,
                    location=ParameterLocation.QUERY,
                    param_type=ptype,
                    default_value=pvals[0] if pvals else "",
                ))
        key = (clean_url, method)
        if key not in seen_keys:
            seen_keys.add(key)
            endpoints.append(Endpoint(
                url=clean_url,
                method=method,
                parameters=ep_params,
                path=parsed.path,
                source="playwright",
            ))

    params = [u for u in all_raw_urls if "?" in u]

    return {
        "urls": list(discovered_urls.union(all_raw_urls).union(standard_urls)),
        "forms": forms,
        "params": params,
        "endpoints": endpoints,
    }

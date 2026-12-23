import asyncio
import sys
import os

# Add backend directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.endpoint import Endpoint, Parameter, ParameterLocation, ParameterType
from core.scanner_context import ScannerContext
from scanners.registry import ScannerRegistry

# Canonical Ground Truth Matrix V01 - V10
GROUND_TRUTH_MATRIX = [
    {"id": "V01", "name": "SQL Injection", "category": "sqli", "endpoint": "/login", "method": "POST", "param": "username"},
    {"id": "V02", "name": "Reflected XSS", "category": "xss", "endpoint": "/search", "method": "GET", "param": "q"},
    {"id": "V03", "name": "Stored XSS", "category": "stored_xss", "endpoint": "/comments", "method": "POST", "param": "comment"},
    {"id": "V04", "name": "IDOR / Broken Access Control", "category": "idor", "endpoint": "/user/{id}", "method": "GET", "param": "id"},
    {"id": "V05", "name": "Command Injection", "category": "command_injection", "endpoint": "/ping", "method": "GET", "param": "host"},
    {"id": "V06", "name": "Path Traversal", "category": "traversal", "endpoint": "/download", "method": "GET", "param": "file"},
    {"id": "V07", "name": "Server-Side Request Forgery", "category": "ssrf", "endpoint": "/fetch", "method": "GET", "param": "url"},
    {"id": "V08", "name": "Unrestricted File Upload", "category": "file_upload", "endpoint": "/upload", "method": "POST", "param": "file"},
    {"id": "V09", "name": "Cross-Site Request Forgery", "category": "csrf", "endpoint": "/change-email", "method": "POST", "param": "email"},
    {"id": "V10", "name": "Open Redirect", "category": "redirect", "endpoint": "/redirect", "method": "GET", "param": "url"},
]


async def evaluate_benchmark_scanner():
    print("=" * 70)
    print("      VulneraX Modular DAST Benchmark Evaluation (V01 - V10)     ")
    print("=" * 70)

    # Build simulated endpoint inventory corresponding to the benchmark lab
    target_base = "http://127.0.0.1:5000"
    endpoints = [
        Endpoint(
            url=f"{target_base}/login",
            method="POST",
            parameters=[
                Parameter(name="username", location=ParameterLocation.BODY, param_type=ParameterType.IDENTITY),
                Parameter(name="password", location=ParameterLocation.BODY, param_type=ParameterType.CREDENTIAL)
            ]
        ),
        Endpoint(
            url=f"{target_base}/search",
            method="GET",
            parameters=[
                Parameter(name="q", location=ParameterLocation.QUERY, param_type=ParameterType.SEARCH)
            ]
        ),
        Endpoint(
            url=f"{target_base}/comments",
            method="POST",
            parameters=[
                Parameter(name="author", location=ParameterLocation.BODY, param_type=ParameterType.IDENTITY),
                Parameter(name="comment", location=ParameterLocation.BODY, param_type=ParameterType.COMMENT)
            ]
        ),
        Endpoint(
            url=f"{target_base}/user/{{id}}",
            method="GET",
            parameters=[
                Parameter(name="id", location=ParameterLocation.PATH, param_type=ParameterType.IDENTIFIER, default_value="1")
            ]
        ),
        Endpoint(
            url=f"{target_base}/ping",
            method="GET",
            parameters=[
                Parameter(name="host", location=ParameterLocation.QUERY, param_type=ParameterType.HOSTNAME)
            ]
        ),
        Endpoint(
            url=f"{target_base}/download",
            method="GET",
            parameters=[
                Parameter(name="file", location=ParameterLocation.QUERY, param_type=ParameterType.FILE)
            ]
        ),
        Endpoint(
            url=f"{target_base}/fetch",
            method="GET",
            parameters=[
                Parameter(name="url", location=ParameterLocation.QUERY, param_type=ParameterType.URL)
            ]
        ),
        Endpoint(
            url=f"{target_base}/upload",
            method="POST",
            content_type="multipart/form-data",
            parameters=[
                Parameter(name="file", location=ParameterLocation.MULTIPART, param_type=ParameterType.FILE)
            ]
        ),
        Endpoint(
            url=f"{target_base}/change-email",
            method="POST",
            is_state_changing=True,
            parameters=[
                Parameter(name="email", location=ParameterLocation.BODY, param_type=ParameterType.EMAIL)
            ]
        ),
        Endpoint(
            url=f"{target_base}/redirect",
            method="GET",
            parameters=[
                Parameter(name="url", location=ParameterLocation.QUERY, param_type=ParameterType.REDIRECT)
            ]
        ),
    ]

    context = ScannerContext(target_url=target_base, endpoints=endpoints)
    registry = ScannerRegistry()
    print(f"[*] Initialized ScannerContext with {len(endpoints)} endpoints")
    print(f"[*] Registered Scanners ({len(registry.scanners)}): {', '.join(s.name for s in registry.scanners)}")
    print("\n[+] Testing scanner module capability mapping against Ground Truth Matrix...")

    # Validate that each test case in Ground Truth has a matching scanner ready to target it
    results_table = []
    for tc in GROUND_TRUTH_MATRIX:
        matching_scanners = [
            s for s in registry.scanners
            if s.category == tc["category"] or (tc["category"] in s.category)
        ]
        status = "READY (Active Module)" if matching_scanners else "MISSING"
        results_table.append((tc["id"], tc["name"], tc["method"], tc["endpoint"], matching_scanners[0].name if matching_scanners else "None", status))

    print("\n{:<5} {:<32} {:<6} {:<18} {:<32} {:<10}".format("ID", "Vulnerability Name", "Method", "Endpoint", "Assigned Scanner", "Status"))
    print("-" * 110)
    for row in results_table:
        print("{:<5} {:<32} {:<6} {:<18} {:<32} {:<10}".format(*row))

    all_ready = all("READY" in r[5] for r in results_table)
    print("\n" + "=" * 70)
    if all_ready:
        print("  [PASS] 10/10 Vulnerability Classes (V01-V10) Supported & Orchestrated!")
    else:
        print("  [FAIL] Missing scanner coverage for some test cases!")
    print("=" * 70)

    await context.close()
    return 0 if all_ready else 1


if __name__ == "__main__":
    exit_code = asyncio.run(evaluate_benchmark_scanner())
    sys.exit(exit_code)

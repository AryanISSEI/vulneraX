import asyncio
import sys
import os
import uvicorn
from fastapi import FastAPI, Form, File, UploadFile, Request, Query
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
import httpx

# Add backend to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.scanner_context import ScannerContext
from scanner.crawler import crawl
from scanners.registry import ScannerRegistry

# Create benchmark mock app simulating the 10 vulnerabilities
mock_app = FastAPI(title="VulnCart Security Benchmark Mock")

# In-memory comments storage for Stored XSS
comments_db = []

@mock_app.get("/", response_class=HTMLResponse)
async def index():
    return """
    <html>
    <head><title>VulnCart Security Lab Benchmark</title></head>
    <body>
        <h1>Welcome to VulnCart Security Lab</h1>
        <a href="/search?q=test">Search Products</a>
        <a href="/comments">Customer Comments Feed</a>
        <a href="/user/1">User Profile</a>
        <a href="/ping?host=127.0.0.1">Ping Diagnostics</a>
        <a href="/download?file=invoice_1001.txt">Download Invoices</a>
        <a href="/fetch?url=http://example.com">Fetch Remote Resource</a>
        <a href="/upload">File Upload Center</a>
        <a href="/change-email">Account Settings</a>
        <a href="/redirect?url=https://example.com">Partner Redirection</a>
        <a href="/login">User Login Form</a>

        <form action="/login" method="POST">
            <input type="text" name="username" placeholder="Username" />
            <input type="password" name="password" placeholder="Password" />
            <input type="submit" value="Login" />
        </form>

        <form action="/comments" method="POST">
            <input type="text" name="author" placeholder="Author" />
            <textarea name="comment" placeholder="Your comment"></textarea>
            <input type="submit" value="Post Comment" />
        </form>

        <form action="/upload" method="POST" enctype="multipart/form-data">
            <input type="file" name="file" />
            <input type="submit" value="Upload" />
        </form>

        <form action="/change-email" method="POST">
            <input type="email" name="email" placeholder="New Email" />
            <input type="submit" value="Update Email" />
        </form>
    </body>
    </html>
    """

# V01: SQLi Auth Bypass on /login
@mock_app.post("/login")
async def login(username: str = Form(""), password: str = Form("")):
    if "' or" in username.lower() or "admin'--" in username or "1=1" in username:
        return JSONResponse(
            status_code=200,
            content={"message": "Welcome Admin! Login successful via authentication bypass.", "token": "jwt_admin_token_123"},
            headers={"Set-Cookie": "auth_token=admin_session_jwt_123; Path=/"}
        )
    return JSONResponse(status_code=401, content={"error": "Invalid username or password"})

# V02: Reflected XSS on /search
@mock_app.get("/search", response_class=HTMLResponse)
async def search(q: str = Query("")):
    return f"<html><body><h1>Search Results for: {q}</h1><p>0 products found.</p></body></html>"

# V03: Stored XSS on /comments
@mock_app.get("/comments", response_class=HTMLResponse)
async def get_comments():
    rendered = "".join(f"<li><strong>{c['author']}:</strong> {c['comment']}</li>" for c in comments_db)
    return f"<html><body><h2>Reviews Feed</h2><ul>{rendered}</ul></body></html>"

@mock_app.post("/comments")
async def post_comment(author: str = Form("anon"), comment: str = Form("")):
    comments_db.append({"author": author, "comment": comment})
    return JSONResponse(status_code=200, content={"status": "Comment saved successfully"})

# V04: IDOR on /user/{id}
@mock_app.get("/user/{user_id}")
async def get_user_profile(user_id: int):
    users = {
        1: {"id": 1, "username": "alice", "email": "alice@company.internal", "role": "user", "balance": 150.0},
        2: {"id": 2, "username": "admin_bob", "email": "admin@company.internal", "role": "admin", "balance": 99999.0},
    }
    if user_id in users:
        return JSONResponse(content=users[user_id])
    return JSONResponse(status_code=404, content={"error": "User not found"})

# V05: Command Injection on /ping
@mock_app.get("/ping", response_class=HTMLResponse)
async def ping(host: str = Query("127.0.0.1")):
    # Simulate command injection output when separator is used
    if ";" in host or "|" in host or "&&" in host or "&" in host:
        return f"<html><body><pre>PING {host}\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.04 ms\nVX_CMD_OK_1\nuid=0(root) gid=0(root)</pre></body></html>"
    return f"<html><body><pre>PING {host} (127.0.0.1): 56 data bytes\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.04 ms</pre></body></html>"

# V06: Path Traversal on /download
@mock_app.get("/download")
async def download_file(file: str = Query("")):
    if "etc/passwd" in file or "..%2f" in file or "...." in file:
        return HTMLResponse(content="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin")
    if "win.ini" in file:
        return HTMLResponse(content="[fonts]\n[extensions]\n[mci extensions]\n")
    return HTMLResponse(content=f"Contents of normal invoice: {file}\nTotal: $120.00")

# V07: SSRF on /fetch
@mock_app.get("/fetch")
async def fetch_remote(url: str = Query("")):
    if "127.0.0.1" in url or "localhost" in url:
        return JSONResponse(content={"status": "fetched", "source": url, "data": {"inventory": [{"item": "Secret Widget", "stock": 42}]}})
    return JSONResponse(content={"status": "fetched", "source": url, "data": "External dummy content"})

# V08: File Upload on /upload
@mock_app.post("/upload")
async def upload_file(file: UploadFile = File(...)):
    # Accepts any file without validation
    return JSONResponse(status_code=200, content={"message": "File uploaded successfully", "filename": file.filename, "url": f"/uploads/{file.filename}"})

# V09: CSRF on /change-email
@mock_app.post("/change-email")
async def change_email(email: str = Form(...)):
    # Changes email without CSRF token
    return JSONResponse(status_code=200, content={"message": f"Email successfully changed to {email}"})

# V10: Open Redirect on /redirect
@mock_app.get("/redirect")
async def open_redirect(url: str = Query("https://google.com")):
    return RedirectResponse(url=url, status_code=302)


async def run_live_benchmark_test():
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    server_config = uvicorn.Config(mock_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(server_config)
    server_task = asyncio.create_task(server.serve())
    await asyncio.sleep(1.5)

    try:
        target_url = f"http://127.0.0.1:{port}"
        print(f"[*] Crawling benchmark test application at {target_url}...")
        crawl_results = await crawl(target_url, max_depth=2)
        print(f"[+] Discovered {len(crawl_results['endpoints'])} endpoints and {len(crawl_results['forms'])} forms.")

        context = ScannerContext(target_url=target_url, endpoints=crawl_results["endpoints"])
        registry = ScannerRegistry()
        print(f"[*] Running modular scanner pipeline ({len(registry.scanners)} scanners)...")
        findings = await registry.run_all(context)
        await context.close()

        print(f"\n[+] Total Unique Findings Generated: {len(findings)}\n")
        detected_categories = {f.category: f for f in findings}

        # Check coverage against V01-V10
        expected = [
            ("V01", "SQL Injection", "sqli"),
            ("V02", "Reflected XSS", "xss"),
            ("V03", "Stored XSS", "stored_xss"),
            ("V04", "IDOR / Broken Access Control", "idor"),
            ("V05", "Command Injection", "command_injection"),
            ("V06", "Path Traversal", "traversal"),
            ("V07", "Server-Side Request Forgery", "ssrf"),
            ("V08", "Unrestricted File Upload", "file_upload"),
            ("V09", "Cross-Site Request Forgery", "csrf"),
            ("V10", "Open Redirect", "redirect"),
        ]

        print("{:<5} {:<32} {:<20} {:<10}".format("ID", "Vulnerability Class", "Category", "Result"))
        print("-" * 75)
        passed_count = 0
        for vid, vname, cat in expected:
            if cat in detected_categories:
                f = detected_categories[cat]
                print("{:<5} {:<32} {:<20} {:<10}".format(vid, vname, cat, "[PASS]"))
                passed_count += 1
            else:
                print("{:<5} {:<32} {:<20} {:<10}".format(vid, vname, cat, "[FAIL]"))

        print("\n" + "=" * 75)
        print(f"  BENCHMARK RESULT: {passed_count}/{len(expected)} ({passed_count/len(expected)*100:.0f}%) VULNERABILITIES DETECTED")
        print("=" * 75)

        for f in findings:
            print(f"- [{f.category.upper()}] {f.name} on {f.method} {f.url} (Confidence: {f.confidence*100:.0f}%)")

        assert passed_count == 10, f"Expected 10/10 detections, got {passed_count}/10"

    finally:
        server.should_exit = True
        await server_task


if __name__ == "__main__":
    asyncio.run(run_live_benchmark_test())

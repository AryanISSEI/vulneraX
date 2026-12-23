import datetime
import json
import os
import sys
import tempfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

# Isolate database & AppData in a temporary directory BEFORE importing app modules
_TMP_DIR = tempfile.mkdtemp(prefix="vulnerax_test_")
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{os.path.join(_TMP_DIR, 'test.db').replace(os.sep, '/')}"
os.environ["APPDATA"] = _TMP_DIR
os.environ["JWT_SECRET"] = "test-secret-key-for-vulnerax-unit-tests-0123456789"
os.environ["VULNERAX_DESKTOP"] = "0"

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import database  # noqa: E402
import main as backend_main  # noqa: E402
from api import scan as scan_api  # noqa: E402
from models import (  # noqa: E402
    CookieResult,
    DNSResult,
    FingerprintResult,
    HeaderResult,
    PortResult,
    RiskScore,
    SSLResult,
    ScanResult,
    Severity,
    VulnerabilityResult,
)
from scanner.port_scanner import generate_port_findings  # noqa: E402
from scanner.report import (  # noqa: E402
    generate_csv_report,
    generate_html_report,
    generate_json_report,
    generate_pdf_report,
)
from scanner.risk_score import calculate_risk_score  # noqa: E402
from scanner.ssl_scan import _populate_cert_issues, parse_der_certificate  # noqa: E402


@pytest.fixture(scope="module")
def client():
    with TestClient(backend_main.app) as c:
        yield c


def _register_and_login(client: TestClient, username: str, email: str, password: str = "StrongPass!1"):
    reg = client.post("/api/auth/register", json={
        "username": username,
        "email": email,
        "password": password,
    })
    assert reg.status_code == 200, reg.text
    token = reg.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}, token


def test_root_and_security_headers(client: TestClient):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "v2.3.1" in resp.json()["message"]
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"


def test_auth_lifecycle_and_profile_update(client: TestClient):
    # Weak password rejected
    weak = client.post("/api/auth/register", json={
        "username": "weakuser",
        "email": "weak@example.com",
        "password": "short",
    })
    assert weak.status_code == 400

    # Valid registration
    headers, _ = _register_and_login(client, "alice", "alice@example.com", "StrongPass!1")

    # Duplicate username & email rejected
    dup_user = client.post("/api/auth/register", json={
        "username": "alice",
        "email": "other@example.com",
        "password": "StrongPass!1",
    })
    assert dup_user.status_code == 400

    dup_email = client.post("/api/auth/register", json={
        "username": "other",
        "email": "alice@example.com",
        "password": "StrongPass!1",
    })
    assert dup_email.status_code == 400

    # Default auto-seeded admin login
    admin_login = client.post("/api/auth/login", json={"username": "admin", "password": "admin"})
    assert admin_login.status_code == 200

    # Login by email & wrong password check
    email_login = client.post("/api/auth/login", json={
        "username": "alice@example.com",
        "password": "StrongPass!1",
        "remember_me": True,
    })
    assert email_login.status_code == 200
    assert email_login.json()["token_type"] == "bearer"

    bad_login = client.post("/api/auth/login", json={"username": "alice", "password": "WrongPassword!1"})
    assert bad_login.status_code == 401

    # /me
    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["username"] == "alice"
    assert me.json()["email"] == "alice@example.com"

    # Update profile
    invalid_email = client.put("/api/auth/profile", headers=headers, json={"username": "alice", "email": "not-an-email"})
    assert invalid_email.status_code == 400

    upd = client.put("/api/auth/profile", headers=headers, json={"username": "alice_updated", "email": "alice.new@example.com"})
    assert upd.status_code == 200
    assert upd.json()["username"] == "alice_updated"
    assert upd.json()["email"] == "alice.new@example.com"

    # Update password
    pw_bad = client.post("/api/auth/update-password", headers=headers, json={
        "current_password": "WrongPassword!1",
        "new_password": "NewStrongPass!2",
    })
    assert pw_bad.status_code == 400

    pw_ok = client.post("/api/auth/update-password", headers=headers, json={
        "current_password": "StrongPass!1",
        "new_password": "NewStrongPass!2",
    })
    assert pw_ok.status_code == 200

    relogin = client.post("/api/auth/login", json={"username": "alice_updated", "password": "NewStrongPass!2"})
    assert relogin.status_code == 200


@pytest.mark.asyncio
async def test_forgot_and_reset_password(client: TestClient):
    _register_and_login(client, "resetuser", "resetuser@example.com", "StrongPass!1")

    req = client.post("/api/auth/forgot-password", json={"email": "resetuser@example.com"})
    assert req.status_code == 200

    async with database.async_session() as session:
        res = await session.execute(select(database.User).where(database.User.username == "resetuser"))
        user = res.scalars().first()
        assert user is not None and user.reset_token
        token = user.reset_token

    reset_ok = client.post("/api/auth/reset-password", json={"token": token, "new_password": "ResetStrong!9"})
    assert reset_ok.status_code == 200

    login_after = client.post("/api/auth/login", json={"username": "resetuser", "password": "ResetStrong!9"})
    assert login_after.status_code == 200


def test_api_key_settings_lifecycle(client: TestClient):
    headers, _ = _register_and_login(client, "keyuser", "keyuser@example.com")

    empty = client.post("/api/settings/api-key", headers=headers, json={"api_key": "   "})
    assert empty.status_code == 400

    save = client.post("/api/settings/api-key", headers=headers, json={"api_key": "demo-key-value-123"})
    assert save.status_code == 200
    assert save.json()["configured"] is True

    status = client.get("/api/settings/api-key/status", headers=headers)
    assert status.status_code == 200
    assert status.json()["configured"] is True
    assert status.json()["source"] == "config"

    delete = client.delete("/api/settings/api-key", headers=headers)
    assert delete.status_code == 200


def test_target_validation():
    assert scan_api._validate_target("example.com") == "example.com"
    assert scan_api._validate_target("https://sub.example.com/path") == "sub.example.com"
    assert scan_api._validate_target("93.184.216.34") == "93.184.216.34"

    for bad in ("", "127.0.0.1", "10.0.0.1", "192.168.1.5", "169.254.169.254", "not a valid domain!"):
        with pytest.raises(Exception):
            scan_api._validate_target(bad)


def test_port_findings_and_risk_score():
    ports = [
        PortResult(port=23, state="open", service="Telnet"),
        PortResult(port=6379, state="open", service="Redis"),
        PortResult(port=3306, state="open", service="MySQL"),
        PortResult(port=443, state="open", service="HTTPS"),
    ]
    findings = generate_port_findings(ports)
    assert len(findings) == 3
    severities = {f.url: f.severity for f in findings}
    assert severities["port 23"] == Severity.CRITICAL
    assert severities["port 6379"] == Severity.CRITICAL
    assert severities["port 3306"] == Severity.HIGH

    headers = [HeaderResult(name="Content-Security-Policy", present=False, severity=Severity.HIGH)]
    cookies = [CookieResult(name="sid", issues=["a", "b", "c"])]
    ssl_res = SSLResult(tls_version="TLSv1.0", issues=["TLS 1.0 is deprecated and insecure"])
    score = calculate_risk_score(findings, headers, cookies, ssl_res)
    assert 0 <= score.overall < 100
    assert score.critical_count >= 2
    assert score.high_count >= 3
    assert score.medium_count >= 1


def test_ssl_der_certificate_parsing():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "example.internal"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(0x1234AB)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=15))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.internal")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    der_bytes = cert.public_bytes(serialization.Encoding.DER)

    parsed = parse_der_certificate(der_bytes)
    assert parsed["serialNumber"] == "1234AB"
    assert ("DNS", "example.internal") in parsed["subjectAltName"]

    ssl_res = SSLResult(tls_version="TLSv1.3", cipher_name="TLS_AES_256_GCM_SHA384")
    _populate_cert_issues(ssl_res, parsed, "other.example.com", "TLSv1.3")
    assert "example.internal" in ssl_res.subject
    assert "Test Org" in ssl_res.issuer
    assert 13 <= ssl_res.days_remaining <= 16
    assert any("self-signed" in i.lower() for i in ssl_res.issues)
    assert any("mismatch" in i.lower() for i in ssl_res.issues)
    assert any("expires in" in i.lower() for i in ssl_res.issues)


@pytest.mark.asyncio
async def test_scan_crud_isolation_reports_and_websocket(client: TestClient):
    headers_a, token_a = _register_and_login(client, "owner", "owner@example.com")
    headers_b, token_b = _register_and_login(client, "other_user", "other_user@example.com")

    me_a = client.get("/api/auth/me", headers=headers_a).json()
    scan_id = "11111111-2222-3333-4444-555555555555"

    sample = ScanResult(
        scan_id=scan_id,
        target="example.com",
        timestamp="2026-12-23T08:00:00+00:00",
        status="completed",
        current_phase="Completed",
        dns=DNSResult(ip_address="93.184.216.34", country="US", registrar="IANA"),
        ports=[PortResult(port=443, state="open", service="HTTPS", banner="nginx")],
        fingerprint=FingerprintResult(server="nginx", technologies=["React"]),
        headers=[
            HeaderResult(name="Strict-Transport-Security", present=True, value="max-age=31536000", severity=Severity.INFO),
            HeaderResult(name="Content-Security-Policy", present=False, severity=Severity.HIGH),
        ],
        cookies=[CookieResult(name="sid", http_only=True, secure=True, same_site="Lax", issues=[])],
        ssl=SSLResult(tls_version="TLSv1.3", issuer="DigiCert", subject="example.com", days_remaining=120),
        vulnerabilities=[
            VulnerabilityResult(
                name="Reflected XSS",
                category="xss",
                severity=Severity.HIGH,
                url="https://example.com/search?q=test",
                evidence="<script>alert(1)</script>",
                description="Reflected input without encoding.",
                recommendation="Escape output and enforce CSP.",
            )
        ],
        risk_score=RiskScore(overall=84, high_count=1),
    )

    await database.save_scan(
        scan_id,
        "example.com",
        sample.timestamp,
        status="completed",
        current_phase="Completed",
        results_json=sample.model_dump_json(),
        risk_score=84,
        user_id=me_a["id"],
    )

    # History & status & results for owner
    hist = client.get("/api/history", headers=headers_a)
    assert hist.status_code == 200
    assert any(s["scan_id"] == scan_id for s in hist.json()["scans"])

    status = client.get(f"/api/scan/{scan_id}/status", headers=headers_a)
    assert status.status_code == 200
    assert status.json()["status"] == "completed"

    res = client.get(f"/api/scan/{scan_id}/results", headers=headers_a)
    assert res.status_code == 200
    assert res.json()["risk_score"]["overall"] == 84

    # Cross-user isolation
    assert client.get(f"/api/scan/{scan_id}/status", headers=headers_b).status_code == 404
    assert client.get(f"/api/scan/{scan_id}/results", headers=headers_b).status_code == 404
    assert client.delete(f"/api/scan/{scan_id}", headers=headers_b).status_code == 404

    # All 4 report exports (direct helpers + API endpoints)
    for fmt, magic in (("json", b"{"), ("csv", b"Name,Category"), ("html", b"<!DOCTYPE html>"), ("pdf", b"%PDF-")):
        r = client.get(f"/api/report/{scan_id}?format={fmt}", headers=headers_a)
        assert r.status_code == 200, f"{fmt} failed: {r.text}"
        assert r.content.startswith(magic) or magic in r.content[:64]

    html_path = generate_html_report(sample)
    with open(html_path, "r", encoding="utf-8") as fh:
        html_content = fh.read()
    # Ensure Jinja2 autoescaping neutralized raw <script> tag from evidence
    assert "<script>alert(1)</script>" not in html_content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_content

    assert os.path.isfile(generate_json_report(sample))
    assert os.path.isfile(generate_csv_report(sample))
    assert os.path.isfile(generate_pdf_report(sample))
    assert client.get(f"/api/report/{scan_id}?format=xml", headers=headers_a).status_code == 400

    # WebSocket authentication checks
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect) as exc_missing:
        with client.websocket_connect(f"/ws/scan/{scan_id}"):
            pass
    assert exc_missing.value.code == 4001

    with pytest.raises(WebSocketDisconnect) as exc_invalid:
        with client.websocket_connect(f"/ws/scan/{scan_id}?token=bad-token"):
            pass
    assert exc_invalid.value.code == 4001

    with pytest.raises(WebSocketDisconnect) as exc_other:
        with client.websocket_connect(f"/ws/scan/{scan_id}?token={token_b}"):
            pass
    assert exc_other.value.code == 4003

    with client.websocket_connect(f"/ws/scan/{scan_id}?token={token_a}"):
        pass

    # Abort & Delete
    abort_res = client.post(f"/api/scan/{scan_id}/abort", headers=headers_a)
    assert abort_res.status_code == 200
    assert abort_res.json()["status"] == "aborted"

    del_res = client.delete(f"/api/scan/{scan_id}", headers=headers_a)
    assert del_res.status_code == 200
    assert client.get(f"/api/scan/{scan_id}/status", headers=headers_a).status_code == 404

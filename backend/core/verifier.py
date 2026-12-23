from typing import Optional, Any
import re
import difflib


def calculate_similarity(text1: str, text2: str) -> float:
    """Calculate SequenceMatcher similarity between two response strings (0.0 to 1.0)."""
    if not text1 and not text2:
        return 1.0
    if not text1 or not text2:
        return 0.0
    # Sample if very large
    s1 = text1[:5000]
    s2 = text2[:5000]
    return difflib.SequenceMatcher(None, s1, s2).ratio()


def detect_auth_state_change(baseline_status: int, baseline_body: str, probe_status: int, probe_body: str, probe_headers: dict = None) -> tuple[bool, str]:
    """
    Detect whether a probe triggered an authentication state transition
    (e.g., login bypass, redirect to dashboard/admin, session cookie set).
    """
    reasons = []
    
    # Check status code change (e.g. 401/403/200-failed -> 302 redirect / 200 dashboard)
    if baseline_status in (401, 403) and probe_status in (200, 302, 303, 307):
        reasons.append(f"Status changed from {baseline_status} (unauthorized) to {probe_status} (success/redirect)")
        
    # Check redirect location if present
    if probe_headers:
        location = probe_headers.get("location", "").lower()
        if any(kw in location for kw in ["dashboard", "admin", "home", "account", "profile", "welcome"]):
            reasons.append(f"Redirects to authorized area: {probe_headers.get('location')}")
            
        # Check Set-Cookie for session tokens
        set_cookie = probe_headers.get("set-cookie", "").lower()
        if any(kw in set_cookie for kw in ["session", "auth", "token", "jwt", "user", "logged_in"]):
            reasons.append("Authentication session cookie issued")

    # Check body indicators
    body_lower = probe_body.lower()
    base_lower = baseline_body.lower()
    
    success_indicators = ["welcome", "logged in", "dashboard", "sign out", "logout", "user profile", "admin portal"]
    failure_indicators = ["invalid username", "invalid credentials", "wrong password", "login failed", "unauthorized", "access denied"]
    
    found_success = [ind for ind in success_indicators if ind in body_lower and ind not in base_lower]
    if found_success:
        reasons.append(f"Authorized keywords appeared: {', '.join(found_success)}")
        
    had_failure = any(ind in base_lower for ind in failure_indicators)
    lost_failure = had_failure and not any(ind in body_lower for ind in failure_indicators)
    if lost_failure and probe_status == 200:
        reasons.append("Error messages disappeared on probe")
        
    if reasons:
        return True, " | ".join(reasons)
    return False, ""


def check_exact_reflection(payload: str, response_body: str) -> bool:
    """Check if the exact payload is reflected in response without HTML entity encoding."""
    if not payload or not response_body:
        return False
    return payload in response_body


def check_html_context_executable(payload: str, response_body: str) -> tuple[bool, str]:
    """
    Check if the reflected payload is placed in an executable context
    (e.g., inside <script>, inside HTML tag attributes without quotes, or raw in HTML body).
    """
    if payload not in response_body:
        return False, "Not reflected"
        
    # Simple context checks
    if f"<script>{payload}</script>" in response_body or f"<script>{payload}" in response_body:
        return True, "Reflected directly inside script block"
    if f"onerror={payload}" in response_body or f"onload={payload}" in response_body:
        return True, "Reflected in event handler attribute"
    if f">{payload}<" in response_body or f">{payload}" in response_body:
        return True, "Reflected unescaped in HTML body"
        
    return True, "Payload reflected verbatim in response"

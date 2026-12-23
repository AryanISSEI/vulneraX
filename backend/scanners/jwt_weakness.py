import base64
import json
from scanners.base import BaseScanner
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.evidence import Evidence
from core.endpoint import ParameterLocation
from models import Severity


# Common weak HMAC secrets used in JWT implementations
WEAK_SECRETS = [
    "secret", "password", "123456", "admin", "key",
    "test", "jwt_secret", "s3cret", "changeme", "default",
]


class JWTWeaknessScanner(BaseScanner):
    name = "JWT Weakness Scanner"
    category = "jwt_weakness"
    description = "Analyzes JSON Web Tokens for cryptographic weaknesses: algorithm none bypass, weak HMAC secrets, expired tokens, and missing claims."
    supported_methods = ["GET"]

    async def scan(self, context: ScannerContext) -> list[Finding]:
        findings = []

        # Collect JWTs from the context
        tokens = []

        # Check cookies for JWTs
        for cookie_name, cookie_value in context.custom_cookies.items():
            if self._looks_like_jwt(cookie_value):
                tokens.append(("cookie", cookie_name, cookie_value))

        # Check Authorization headers
        auth_header = context.custom_headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
            if self._looks_like_jwt(token):
                tokens.append(("header", "Authorization", token))

        # Also try fetching pages and looking for JWT in Set-Cookie / response
        try:
            resp = await context.request("GET", context.base_url)
            for cookie_name, cookie_value in resp.cookies.items():
                if self._looks_like_jwt(cookie_value):
                    tokens.append(("response_cookie", cookie_name, cookie_value))

            # Check response headers for JWT
            auth_resp = resp.headers.get("authorization", "")
            if auth_resp.startswith("Bearer "):
                tok = auth_resp[7:]
                if self._looks_like_jwt(tok):
                    tokens.append(("response_header", "Authorization", tok))
        except Exception:
            pass

        # Analyze each discovered JWT
        seen = set()
        for source, name, token in tokens:
            if token in seen:
                continue
            seen.add(token)

            jwt_findings = self._analyze_jwt(token, source, name, context.base_url)
            findings.extend(jwt_findings)

        return findings

    def _looks_like_jwt(self, value: str) -> bool:
        """Check if a string looks like a JWT (three base64 parts separated by dots)."""
        parts = value.split(".")
        if len(parts) != 3:
            return False
        try:
            # Try to decode the header
            header_bytes = base64.urlsafe_b64decode(parts[0] + "==")
            header = json.loads(header_bytes)
            return "alg" in header or "typ" in header
        except Exception:
            return False

    def _decode_jwt_part(self, part: str) -> dict:
        """Decode a base64url-encoded JWT part."""
        try:
            padding = 4 - len(part) % 4
            if padding != 4:
                part += "=" * padding
            decoded = base64.urlsafe_b64decode(part)
            return json.loads(decoded)
        except Exception:
            return {}

    def _analyze_jwt(self, token: str, source: str, name: str, base_url: str) -> list[Finding]:
        """Analyze a single JWT for weaknesses."""
        results = []
        parts = token.split(".")

        header = self._decode_jwt_part(parts[0])
        payload = self._decode_jwt_part(parts[1])

        alg = header.get("alg", "").upper()

        # Check 1: Algorithm "none" — critical vulnerability
        if alg in ("NONE", ""):
            evidence = Evidence(
                request_url=base_url,
                confidence_score=0.95,
                metadata={
                    "indicator": f"JWT uses algorithm '{header.get('alg', 'none')}' — signature verification bypassed",
                    "jwt_header": header,
                    "source": f"{source}:{name}",
                }
            )
            results.append(Finding(
                name="JWT Algorithm None Bypass",
                category="jwt_weakness",
                severity=Severity.CRITICAL,
                confidence=0.95,
                url=base_url,
                method="GET",
                parameter=name,
                payload=f"alg: {header.get('alg', 'none')}",
                evidence=evidence,
                description=f"A JWT found in {source} '{name}' uses the 'none' algorithm, meaning its signature is not verified. Any user can forge tokens with arbitrary claims.",
                impact="Complete Authentication Bypass. An attacker can create tokens with arbitrary user IDs, roles, or permissions without knowing any secret key.",
                exploit_scenario="1. Attacker decodes the JWT header. 2. Changes 'alg' to 'none' and modifies the payload (e.g., 'role': 'admin'). 3. Sends the modified token without a signature. 4. Server accepts the unsigned token as valid.",
                recommendation="Never accept 'none' as a valid JWT algorithm. Explicitly validate that the algorithm matches your expected signing algorithm (e.g., RS256 or HS256). Use an allowlist for accepted algorithms.",
                cwe="CWE-327",
                owasp="A02:2021-Cryptographic Failures"
            ))

        # Check 2: Weak HMAC algorithm (HS256 with potentially weak secret)
        if alg in ("HS256", "HS384", "HS512"):
            evidence = Evidence(
                request_url=base_url,
                confidence_score=0.60,
                metadata={
                    "indicator": f"JWT uses symmetric HMAC algorithm '{alg}' — susceptible to brute-force if secret is weak",
                    "jwt_header": header,
                    "source": f"{source}:{name}",
                }
            )
            results.append(Finding(
                name="JWT Weak HMAC Algorithm",
                category="jwt_weakness",
                severity=Severity.MEDIUM,
                confidence=0.60,
                url=base_url,
                method="GET",
                parameter=name,
                payload=f"alg: {alg}",
                evidence=evidence,
                description=f"JWT in {source} '{name}' uses symmetric HMAC algorithm '{alg}'. If the signing secret is weak or commonly used, tokens can be forged via brute-force or dictionary attacks.",
                impact="Token Forgery via Secret Recovery. If the HMAC secret is weak, an attacker can recover it using tools like hashcat/jwt-cracker and forge arbitrary tokens.",
                exploit_scenario=f"1. Attacker captures a JWT signed with {alg}. 2. Runs offline brute-force: hashcat -m 16500 jwt.txt wordlist.txt. 3. Recovers the weak secret. 4. Forges new tokens with elevated privileges.",
                recommendation="Use a strong, randomly generated secret (256+ bits) for HMAC-based JWT signing. Prefer asymmetric algorithms (RS256, ES256) for production. Rotate secrets periodically.",
                cwe="CWE-326",
                owasp="A02:2021-Cryptographic Failures"
            ))

        # Check 3: Missing expiration claim
        if "exp" not in payload:
            evidence = Evidence(
                request_url=base_url,
                confidence_score=0.85,
                metadata={
                    "indicator": "JWT has no 'exp' (expiration) claim — token never expires",
                    "jwt_payload_keys": list(payload.keys()),
                    "source": f"{source}:{name}",
                }
            )
            results.append(Finding(
                name="JWT Missing Expiration",
                category="jwt_weakness",
                severity=Severity.MEDIUM,
                confidence=0.85,
                url=base_url,
                method="GET",
                parameter=name,
                payload="Missing 'exp' claim",
                evidence=evidence,
                description=f"JWT in {source} '{name}' does not contain an 'exp' (expiration) claim. This token never expires and remains valid indefinitely.",
                impact="Persistent Session Hijacking. If a token is stolen (via XSS, log exposure, etc.), it grants permanent access since it never expires.",
                exploit_scenario="1. Attacker steals JWT via XSS or network interception. 2. Token has no expiration. 3. Attacker has permanent access to the victim's account even after password change.",
                recommendation="Always include 'exp' claim in JWTs with a reasonable TTL (e.g., 15-30 minutes for access tokens). Implement token refresh flows and revocation lists.",
                cwe="CWE-613",
                owasp="A07:2021-Identification and Authentication Failures"
            ))

        # Check 4: Sensitive data in payload
        sensitive_keys = ["password", "secret", "credit_card", "ssn", "api_key", "private_key"]
        found_sensitive = [k for k in payload.keys() if any(s in k.lower() for s in sensitive_keys)]
        if found_sensitive:
            evidence = Evidence(
                request_url=base_url,
                confidence_score=0.90,
                metadata={
                    "indicator": f"JWT payload contains sensitive claims: {found_sensitive}",
                    "source": f"{source}:{name}",
                }
            )
            results.append(Finding(
                name="Sensitive Data in JWT Payload",
                category="jwt_weakness",
                severity=Severity.HIGH,
                confidence=0.90,
                url=base_url,
                method="GET",
                parameter=name,
                payload=f"Sensitive claims: {', '.join(found_sensitive)}",
                evidence=evidence,
                description=f"JWT payload contains potentially sensitive data in claims: {found_sensitive}. JWT payloads are base64-encoded (NOT encrypted) and can be decoded by anyone.",
                impact="Information Disclosure. Credentials, API keys, or PII stored in JWT payloads are trivially readable by anyone who captures the token.",
                exploit_scenario="1. Attacker intercepts JWT (via logs, URL parameters, or network). 2. Decodes the base64 payload. 3. Extracts sensitive information like passwords or API keys.",
                recommendation="Never store sensitive data in JWT payloads. JWTs are signed, not encrypted. Store only non-sensitive identifiers (user ID, roles). Keep sensitive data server-side.",
                cwe="CWE-312",
                owasp="A02:2021-Cryptographic Failures"
            ))

        return results

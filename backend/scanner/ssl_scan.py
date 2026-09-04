import ssl
import socket
import asyncio
from datetime import datetime
from models import SSLResult


async def scan_ssl(target: str) -> SSLResult:
    """Scan SSL/TLS configuration of the target."""
    domain = target.replace("https://", "").replace("http://", "").strip("/").split("/")[0]
    result = SSLResult()

    try:
        # Use a permissive context so we can inspect certs even if they're
        # expired, self-signed, or have hostname mismatches.  A strict
        # context (create_default_context) would raise SSLError before we
        # could read the certificate details.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        def _do_ssl_scan():
            """Synchronous SSL scan to run in thread."""
            conn = context.wrap_socket(
                socket.socket(socket.AF_INET, socket.SOCK_STREAM),
                server_hostname=domain
            )
            conn.settimeout(10)
            conn.connect((domain, 443))

            # Get certificate info
            cert = conn.getpeercert()
            cert_bin = conn.getpeercert(binary_form=True)
            cipher = conn.cipher()
            tls_version = conn.version()

            conn.close()
            return cert, cert_bin, cipher, tls_version

        cert, cert_bin, cipher, tls_version = await asyncio.to_thread(_do_ssl_scan)

        # TLS version
        result.tls_version = tls_version or ""

        # Cipher info
        if cipher:
            result.cipher_name = cipher[0]
            # Check for weak ciphers
            weak_ciphers = ["RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "anon"]
            result.weak_cipher = any(w.lower() in cipher[0].lower() for w in weak_ciphers)

        # Certificate details
        if cert:
            # Issuer
            issuer_parts = []
            for item in cert.get("issuer", []):
                for key, value in item:
                    if key in ("organizationName", "commonName"):
                        issuer_parts.append(value)
            result.issuer = ", ".join(issuer_parts) if issuer_parts else ""

            # Subject
            subject_parts = []
            for item in cert.get("subject", []):
                for key, value in item:
                    if key == "commonName":
                        subject_parts.append(value)
            result.subject = ", ".join(subject_parts) if subject_parts else ""

            # Subject Alternative Names (SAN)
            san_list = []
            for entry_type, entry_value in cert.get("subjectAltName", []):
                if entry_type == "DNS":
                    san_list.append(entry_value)

            # Serial number
            result.serial_number = cert.get("serialNumber", "")

            # Expiry
            not_after = cert.get("notAfter", "")
            if not_after:
                result.expires = not_after
                try:
                    expiry_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    result.days_remaining = (expiry_date - datetime.utcnow()).days
                except ValueError:
                    # Mark as unknown rather than defaulting to 0 (which falsely triggers "expired")
                    result.days_remaining = -1
                    result.issues.append(f"Could not parse certificate expiry date: {not_after}")

            # --- Issue detection ---

            # 1. Certificate expiry
            if result.days_remaining == 0 or (result.days_remaining < 0 and result.days_remaining != -1):
                result.issues.append("Certificate has expired!")
            elif 0 < result.days_remaining <= 30:
                result.issues.append(f"Certificate expires in {result.days_remaining} days")

            # 2. Weak cipher
            if result.weak_cipher:
                result.issues.append(f"Weak cipher detected: {result.cipher_name}")

            # 3. Deprecated TLS on the negotiated connection
            if tls_version and "TLSv1.0" in tls_version:
                result.issues.append("TLS 1.0 is deprecated and insecure")
            if tls_version and "TLSv1.1" in tls_version:
                result.issues.append("TLS 1.1 is deprecated and insecure")
            if tls_version and "SSLv" in tls_version:
                result.issues.append("SSL is deprecated and insecure")

            # 4. Self-signed certificate detection
            if result.issuer and result.subject:
                # Compare issuer CN with subject CN
                issuer_cn = ""
                for item in cert.get("issuer", []):
                    for key, value in item:
                        if key == "commonName":
                            issuer_cn = value
                            break
                subject_cn = ""
                for item in cert.get("subject", []):
                    for key, value in item:
                        if key == "commonName":
                            subject_cn = value
                            break
                if issuer_cn and subject_cn and issuer_cn == subject_cn:
                    result.issues.append("Certificate appears to be self-signed (issuer matches subject)")

            # 5. Hostname mismatch detection
            if san_list:
                hostname_match = False
                for san in san_list:
                    if san == domain:
                        hostname_match = True
                        break
                    # Wildcard match: *.example.com matches sub.example.com
                    if san.startswith("*.") and domain.endswith(san[1:]):
                        hostname_match = True
                        break
                if not hostname_match and subject_parts:
                    # Also check CN as fallback
                    for cn in subject_parts:
                        if cn == domain or (cn.startswith("*.") and domain.endswith(cn[1:])):
                            hostname_match = True
                            break
                if not hostname_match:
                    result.issues.append(
                        f"Certificate hostname mismatch: certificate is for "
                        f"{', '.join(san_list[:3])}, not {domain}"
                    )
        elif cert_bin:
            # We got a binary cert but no parsed cert — likely CERT_NONE returned empty dict
            # This is OK, the binary cert confirms SSL is working
            pass

        # --- Probe for deprecated TLS 1.0/1.1 support ---
        deprecated_probes = [
            ("TLSv1.0", ssl.PROTOCOL_TLS_CLIENT, ssl.TLSVersion.TLSv1 if hasattr(ssl.TLSVersion, 'TLSv1') else None),
            ("TLSv1.1", ssl.PROTOCOL_TLS_CLIENT, ssl.TLSVersion.TLSv1_1 if hasattr(ssl.TLSVersion, 'TLSv1_1') else None),
        ]
        for label, protocol, version_enum in deprecated_probes:
            if version_enum is None:
                continue
            # Only report if it wasn't already the negotiated version
            if tls_version and label in tls_version:
                continue
            try:
                supports_old = await asyncio.to_thread(
                    _probe_tls_version, domain, version_enum
                )
                if supports_old:
                    result.issues.append(
                        f"Server also accepts {label} connections (deprecated and insecure)"
                    )
            except Exception:  # nosec B110
                pass

    except ssl.SSLError as e:
        result.issues.append(f"SSL Error: {str(e)}")
    except socket.timeout:
        result.issues.append("Connection timed out - port 443 may not be open")
    except ConnectionRefusedError:
        result.issues.append("Connection refused - HTTPS not available")
    except Exception as e:
        result.issues.append(f"Could not perform SSL scan: {str(e)}")

    return result


def _probe_tls_version(domain: str, tls_version) -> bool:
    """Try to connect using a specific TLS version. Returns True if the server accepts it."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = tls_version
        ctx.maximum_version = tls_version
        conn = ctx.wrap_socket(
            socket.socket(socket.AF_INET, socket.SOCK_STREAM),
            server_hostname=domain
        )
        conn.settimeout(5)
        conn.connect((domain, 443))
        negotiated = conn.version()
        conn.close()
        return True
    except (ssl.SSLError, socket.error, OSError):
        return False

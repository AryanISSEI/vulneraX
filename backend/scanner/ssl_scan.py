import ssl
import socket
import asyncio
from datetime import datetime, timezone
from models import SSLResult

try:
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ExtensionOID
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


def parse_der_certificate(cert_bin: bytes) -> dict:
    """Parse a DER-encoded X.509 certificate into a getpeercert()-compatible dict."""
    if not cert_bin or not HAS_CRYPTOGRAPHY:
        return {}

    cert = x509.load_der_x509_certificate(cert_bin)

    def _name_to_tuple(name: x509.Name):
        parts = []
        for attr in name:
            if attr.oid == NameOID.COMMON_NAME:
                parts.append((("commonName", attr.value),))
            elif attr.oid == NameOID.ORGANIZATION_NAME:
                parts.append((("organizationName", attr.value),))
            elif attr.oid == NameOID.COUNTRY_NAME:
                parts.append((("countryName", attr.value),))
        return tuple(parts)

    san_entries = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        for dns_name in ext.value.get_values_for_type(x509.DNSName):
            san_entries.append(("DNS", dns_name))
    except x509.ExtensionNotFound:
        pass

    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)

    return {
        "issuer": _name_to_tuple(cert.issuer),
        "subject": _name_to_tuple(cert.subject),
        "subjectAltName": tuple(san_entries),
        "serialNumber": format(cert.serial_number, "X"),
        "notAfter": not_after.strftime("%b %d %H:%M:%S %Y GMT"),
    }


def _populate_cert_issues(result: SSLResult, cert: dict, domain: str, tls_version: str | None):
    """Populate SSLResult metadata and detect certificate/TLS issues."""
    # Issuer
    issuer_parts = []
    issuer_cn = ""
    for item in cert.get("issuer", []):
        for key, value in item:
            if key in ("organizationName", "commonName"):
                issuer_parts.append(value)
            if key == "commonName":
                issuer_cn = value
    result.issuer = ", ".join(issuer_parts) if issuer_parts else ""

    # Subject
    subject_parts = []
    subject_cn = ""
    for item in cert.get("subject", []):
        for key, value in item:
            if key == "commonName":
                subject_parts.append(value)
                subject_cn = value
    result.subject = ", ".join(subject_parts) if subject_parts else ""

    # Subject Alternative Names (SAN)
    san_list = [
        entry_value
        for entry_type, entry_value in cert.get("subjectAltName", [])
        if entry_type == "DNS"
    ]

    # Serial number
    result.serial_number = str(cert.get("serialNumber", ""))

    # Expiry
    not_after = cert.get("notAfter", "")
    if not_after:
        result.expires = not_after
        try:
            expiry_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            result.days_remaining = (expiry_date - datetime.now(timezone.utc)).days
        except ValueError:
            result.days_remaining = -1
            result.issues.append(f"Could not parse certificate expiry date: {not_after}")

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
    if issuer_cn and subject_cn and issuer_cn == subject_cn:
        result.issues.append("Certificate appears to be self-signed (issuer matches subject)")

    # 5. Hostname mismatch detection
    if san_list or subject_parts:
        hostname_match = False
        for san in san_list:
            if san == domain or (san.startswith("*.") and domain.endswith(san[1:]) and domain.count(".") >= san.count(".")):
                hostname_match = True
                break
        if not hostname_match and subject_parts:
            for cn in subject_parts:
                if cn == domain or (cn.startswith("*.") and domain.endswith(cn[1:]) and domain.count(".") >= cn.count(".")):
                    hostname_match = True
                    break
        if not hostname_match:
            names = san_list[:3] if san_list else subject_parts[:3]
            result.issues.append(
                f"Certificate hostname mismatch: certificate is for "
                f"{', '.join(names)}, not {domain}"
            )


async def scan_ssl(target: str) -> SSLResult:
    """Scan SSL/TLS configuration of the target."""
    domain = target.replace("https://", "").replace("http://", "").strip("/").split("/")[0].split(":")[0]
    result = SSLResult()

    try:
        # Use a permissive context so we can inspect expired, self-signed, or mismatched certs.
        # Note: getpeercert() returns {} under CERT_NONE, so we decode binary_form via cryptography.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        def _do_ssl_scan():
            conn = context.wrap_socket(
                socket.socket(socket.AF_INET, socket.SOCK_STREAM),
                server_hostname=domain
            )
            conn.settimeout(10)
            conn.connect((domain, 443))

            cert = conn.getpeercert()
            cert_bin = conn.getpeercert(binary_form=True)
            cipher = conn.cipher()
            tls_version = conn.version()

            conn.close()
            return cert, cert_bin, cipher, tls_version

        cert, cert_bin, cipher, tls_version = await asyncio.to_thread(_do_ssl_scan)

        result.tls_version = tls_version or ""

        if cipher:
            result.cipher_name = cipher[0]
            weak_ciphers = ["RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "anon"]
            result.weak_cipher = any(w.lower() in cipher[0].lower() for w in weak_ciphers)

        # Decode DER binary cert when CERT_NONE causes getpeercert() to return {}
        if not cert and cert_bin:
            cert = parse_der_certificate(cert_bin)

        if cert:
            _populate_cert_issues(result, cert, domain, tls_version)
        else:
            if result.weak_cipher:
                result.issues.append(f"Weak cipher detected: {result.cipher_name}")
            if tls_version and ("TLSv1.0" in tls_version or "TLSv1.1" in tls_version or "SSLv" in tls_version):
                result.issues.append(f"{tls_version} is deprecated and insecure")

        # Probe for deprecated TLS 1.0/1.1 support
        deprecated_probes = [
            ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
            ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
        ]
        for label, version_enum in deprecated_probes:
            if version_enum is None:
                continue
            if tls_version and label in tls_version:
                continue
            try:
                supports_old = await asyncio.to_thread(_probe_tls_version, domain, version_enum)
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
        conn.close()
        return True
    except (ssl.SSLError, socket.error, OSError):
        return False

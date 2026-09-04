import asyncio
import socket
import time
from models import PortResult, VulnerabilityResult, Severity

# Try to import nmap
try:
    import nmap
    HAS_NMAP = True
except ImportError:
    HAS_NMAP = False

# Top 100 common ports
TOP_PORTS = [
    21, 22, 23, 25, 26, 53, 80, 81, 88, 110,
    111, 113, 119, 135, 139, 143, 161, 179, 199, 443,
    445, 465, 514, 515, 548, 554, 587, 631, 636, 646,
    873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110,
    1433, 1434, 1521, 1720, 1723, 2000, 2001, 2049, 2121, 2717,
    3000, 3128, 3306, 3389, 3986, 4000, 4001, 4899, 5000, 5001,
    5003, 5009, 5050, 5051, 5060, 5101, 5190, 5357, 5432, 5631,
    5666, 5800, 5900, 5901, 6000, 6001, 6379, 6646, 7070, 8000,
    8008, 8009, 8080, 8081, 8443, 8888, 9000, 9090, 9100, 9200,
    9999, 10000, 10243, 11211, 27017, 27018, 28017, 32768, 49152, 49153,
]

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 81: "HTTP-Alt", 88: "Kerberos", 110: "POP3", 111: "RPCBind",
    119: "NNTP", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
    179: "BGP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog",
    548: "AFP", 554: "RTSP", 587: "SMTP-Sub", 631: "IPP", 636: "LDAPS",
    873: "Rsync", 990: "FTPS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1434: "MSSQL-M", 1521: "Oracle", 1723: "PPTP",
    2049: "NFS", 3000: "Node.js", 3128: "Squid", 3306: "MySQL",
    3389: "RDP", 5000: "Flask", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8000: "HTTP-Alt", 8008: "HTTP-Alt", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt", 9000: "PHP-FPM", 9090: "Prometheus",
    9200: "Elasticsearch", 10000: "Webmin", 11211: "Memcached",
    27017: "MongoDB", 27018: "MongoDB",
}

# Ports that represent a security risk when publicly exposed
DANGEROUS_SERVICES = {
    23: {
        "severity": Severity.CRITICAL,
        "name": "Telnet service exposed (port 23)",
        "description": "Telnet transmits all data including passwords in plaintext. "
                       "It should never be exposed to the internet.",
        "recommendation": "Disable Telnet and use SSH instead. If Telnet is required, "
                         "restrict access via firewall rules.",
    },
    21: {
        "severity": Severity.HIGH,
        "name": "FTP service exposed (port 21)",
        "description": "FTP transmits credentials in plaintext and is vulnerable to "
                       "brute-force attacks. Anonymous access may be enabled.",
        "recommendation": "Use SFTP or FTPS instead. Disable anonymous access. "
                         "Restrict FTP access via firewall.",
    },
    6379: {
        "severity": Severity.CRITICAL,
        "name": "Redis service exposed (port 6379)",
        "description": "Redis does not require authentication by default. An exposed "
                       "Redis instance can lead to remote code execution and data theft.",
        "recommendation": "Bind Redis to localhost only. Enable authentication with "
                         "a strong password. Use firewall rules to restrict access.",
    },
    27017: {
        "severity": Severity.CRITICAL,
        "name": "MongoDB service exposed (port 27017)",
        "description": "MongoDB may allow unauthenticated access by default. Exposed "
                       "instances are frequently targeted by ransomware.",
        "recommendation": "Enable authentication, bind to localhost, and restrict "
                         "access with firewall rules.",
    },
    27018: {
        "severity": Severity.HIGH,
        "name": "MongoDB service exposed (port 27018)",
        "description": "Secondary MongoDB port is publicly accessible.",
        "recommendation": "Restrict access via firewall and enable authentication.",
    },
    11211: {
        "severity": Severity.HIGH,
        "name": "Memcached service exposed (port 11211)",
        "description": "Memcached has no authentication and can be exploited for "
                       "DDoS amplification attacks and data exfiltration.",
        "recommendation": "Bind Memcached to localhost. Use firewall rules to "
                         "block external access.",
    },
    9200: {
        "severity": Severity.HIGH,
        "name": "Elasticsearch service exposed (port 9200)",
        "description": "Elasticsearch may be accessible without authentication, "
                       "exposing indexed data to anyone.",
        "recommendation": "Enable X-Pack security or use a reverse proxy with "
                         "authentication. Bind to localhost.",
    },
    3306: {
        "severity": Severity.HIGH,
        "name": "MySQL service exposed (port 3306)",
        "description": "Direct database access from the internet increases risk of "
                       "brute-force attacks and SQL injection.",
        "recommendation": "Bind MySQL to localhost. Use SSH tunnels or VPN for "
                         "remote access. Restrict with firewall rules.",
    },
    5432: {
        "severity": Severity.HIGH,
        "name": "PostgreSQL service exposed (port 5432)",
        "description": "Direct database access from the internet increases risk of "
                       "brute-force attacks.",
        "recommendation": "Bind PostgreSQL to localhost. Use SSH tunnels for "
                         "remote access. Configure pg_hba.conf restrictively.",
    },
    1433: {
        "severity": Severity.HIGH,
        "name": "MSSQL service exposed (port 1433)",
        "description": "Microsoft SQL Server is directly accessible from the internet, "
                       "increasing risk of brute-force and exploitation.",
        "recommendation": "Restrict access via firewall. Use VPN for remote "
                         "database management.",
    },
    3389: {
        "severity": Severity.HIGH,
        "name": "RDP service exposed (port 3389)",
        "description": "Remote Desktop Protocol is a frequent target for brute-force "
                       "attacks and has had critical CVEs (e.g., BlueKeep).",
        "recommendation": "Disable RDP if not needed. Use VPN or Network Level "
                         "Authentication. Restrict access via firewall.",
    },
    5900: {
        "severity": Severity.HIGH,
        "name": "VNC service exposed (port 5900)",
        "description": "VNC may use weak authentication and transmits data with "
                       "limited encryption. Exposed VNC is a common attack target.",
        "recommendation": "Use SSH tunneling for VNC access. Restrict with "
                         "firewall rules. Use strong passwords.",
    },
    445: {
        "severity": Severity.HIGH,
        "name": "SMB service exposed (port 445)",
        "description": "SMB has a history of critical vulnerabilities (EternalBlue, "
                       "WannaCry). Should never be exposed to the internet.",
        "recommendation": "Block port 445 at the firewall. SMB should only be "
                         "accessible on internal networks.",
    },
    135: {
        "severity": Severity.MEDIUM,
        "name": "MSRPC service exposed (port 135)",
        "description": "Microsoft RPC endpoint mapper can leak information about "
                       "running services and is a common attack vector.",
        "recommendation": "Block port 135 at the firewall for external access.",
    },
    139: {
        "severity": Severity.MEDIUM,
        "name": "NetBIOS service exposed (port 139)",
        "description": "NetBIOS can leak system information and enable null session "
                       "attacks.",
        "recommendation": "Block port 139 at the firewall. Disable NetBIOS if not needed.",
    },
    161: {
        "severity": Severity.MEDIUM,
        "name": "SNMP service exposed (port 161)",
        "description": "SNMP with default community strings can leak extensive "
                       "system configuration information.",
        "recommendation": "Use SNMPv3 with authentication. Change default community "
                         "strings. Restrict access via firewall.",
    },
    1521: {
        "severity": Severity.HIGH,
        "name": "Oracle DB service exposed (port 1521)",
        "description": "Oracle database listener is directly accessible from the internet.",
        "recommendation": "Restrict access via firewall. Use VPN for remote connections.",
    },
    2049: {
        "severity": Severity.HIGH,
        "name": "NFS service exposed (port 2049)",
        "description": "Network File System may allow unauthenticated mounting of "
                       "shared filesystems.",
        "recommendation": "Restrict NFS to internal networks. Use Kerberos "
                         "authentication. Configure exports restrictively.",
    },
}


def generate_port_findings(ports: list[PortResult]) -> list[VulnerabilityResult]:
    """Generate security findings for dangerous open ports."""
    findings = []
    for port_result in ports:
        if port_result.port in DANGEROUS_SERVICES:
            info = DANGEROUS_SERVICES[port_result.port]
            service_name = port_result.service or COMMON_SERVICES.get(port_result.port, "unknown")
            banner_info = f" Banner: {port_result.banner}" if port_result.banner else ""
            findings.append(VulnerabilityResult(
                name=info["name"],
                category="open_port",
                severity=info["severity"],
                url=f"port {port_result.port}",
                evidence=f"Port {port_result.port} ({service_name}) is open and accepting connections.{banner_info}",
                description=info["description"],
                recommendation=info["recommendation"],
            ))
    return findings


async def scan_port_socket(ip: str, port: int, timeout: float = 2.0) -> PortResult | None:
    """Scan a single port using raw socket connection."""
    start = time.monotonic()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout
        )
        elapsed = (time.monotonic() - start) * 1000
        writer.close()
        await writer.wait_closed()

        service = COMMON_SERVICES.get(port, "unknown")
        return PortResult(
            port=port,
            state="open",
            service=service,
            response_time_ms=round(elapsed, 2)
        )
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        return None


async def scan_ports_socket(ip: str, ports: list[int] = None) -> list[PortResult]:
    """Scan multiple ports using async sockets (fallback when nmap unavailable)."""
    if ports is None:
        ports = TOP_PORTS

    # Scan in batches to avoid overwhelming the target
    batch_size = 20
    results = []

    for i in range(0, len(ports), batch_size):
        batch = ports[i:i + batch_size]
        tasks = [scan_port_socket(ip, port) for port in batch]
        batch_results = await asyncio.gather(*tasks)
        results.extend([r for r in batch_results if r is not None])

    return sorted(results, key=lambda r: r.port)


async def scan_ports_nmap(ip: str) -> list[PortResult]:
    """Scan ports using python-nmap for better service detection."""
    results = []
    try:
        nm = nmap.PortScanner()
        # Use -sT (TCP connect scan, no root required) instead of -sV
        # which requires raw socket privileges on most systems
        await asyncio.to_thread(
            nm.scan, ip, arguments="-sT --top-ports 100 -T4 --open"
        )

        for host in nm.all_hosts():
            for proto in nm[host].all_protocols():
                ports = nm[host][proto].keys()
                for port in sorted(ports):
                    port_info = nm[host][proto][port]
                    if port_info["state"] == "open":
                        service = port_info.get("name", COMMON_SERVICES.get(port, "unknown"))
                        version = port_info.get("version", "")
                        product = port_info.get("product", "")
                        banner = f"{product} {version}".strip()

                        results.append(PortResult(
                            port=port,
                            state="open",
                            service=service,
                            banner=banner,
                        ))
    except Exception as e:
        # If nmap fails, fall back to socket scanning
        results = await scan_ports_socket(ip)

    return results


async def scan_ports(ip: str) -> list[PortResult]:
    """Main port scanning function. Uses nmap if available, falls back to sockets."""
    if HAS_NMAP:
        try:
            return await scan_ports_nmap(ip)
        except Exception:  # nosec B110
            pass

    return await scan_ports_socket(ip)

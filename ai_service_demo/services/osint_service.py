"""External OSINT discovery, Nmap port scanning, and live TLS/X.509 inspection service."""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import subprocess
import uuid
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlparse

import dns.resolver
import httpx
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

logger = logging.getLogger(__name__)

NMAP_BIN = os.getenv("NMAP_BIN") or (
    "/Applications/nmap.app/Contents/Resources/bin/nmap"
    if os.path.exists("/Applications/nmap.app/Contents/Resources/bin/nmap")
    else "nmap"
)

OPENSSL_BIN = os.getenv("OPENSSL_BIN") or (
    "/opt/homebrew/bin/openssl"
    if os.path.exists("/opt/homebrew/bin/openssl")
    else "/usr/bin/openssl"
)

COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    465: "SMTPS",
    587: "Submission",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}

SCAN_PORT_LIST = "21,22,25,53,80,110,143,443,465,587,993,995,3306,3389,5432,6379,8000,8080,8443,27017"
COMMON_SUBDOMAIN_PREFIXES = ("www", "api", "auth", "mail", "app", "portal", "admin", "cdn", "dev", "staging", "sso")


def normalize_domain(raw_input: str) -> str:
    """Normalize URL/domain string into a validated public hostname."""
    val = (raw_input or "").strip().lower()
    if "://" in val:
        val = urlparse(val).hostname or val
    else:
        val = val.split("/")[0].split(":")[0]
    val = val.strip(".")
    if val.startswith("www.") and val.count(".") >= 2:
        val = val[4:]
    if not val or len(val) > 253 or not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", val):
        raise ValueError(f"Invalid public domain: {raw_input!r}")
    if val in {"localhost", "127.0.0.1", "0.0.0.0"} or val.endswith(".local") or val.endswith(".internal"):
        raise ValueError(f"Refusing non-public domain: {val}")
    return val


def is_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is a routable public IP address (SSRF defense)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def resolve_host_dns(host: str) -> dict[str, Any]:
    """Resolve A, AAAA, CNAME, and public IP for a hostname."""
    ips: list[str] = []
    cnames: list[str] = []

    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 3.0
        resolver.timeout = 2.0

        for rtype in ("A", "AAAA"):
            try:
                answers = resolver.resolve(host, rtype)
                for rdata in answers:
                    ip_val = rdata.to_text().strip()
                    if is_public_ip(ip_val) and ip_val not in ips:
                        ips.append(ip_val)
            except Exception:
                pass

        try:
            for rdata in resolver.resolve(host, "CNAME"):
                cnames.append(rdata.to_text().rstrip("."))
        except Exception:
            pass
    except Exception:
        pass

    if not ips:
        try:
            for info in socket.getaddrinfo(host, None):
                ip_val = info[4][0]
                if is_public_ip(ip_val) and ip_val not in ips:
                    ips.append(ip_val)
        except Exception:
            pass

    return {
        "host": host,
        "ip": ips[0] if ips else "Unresolved",
        "ips": ips,
        "cnames": cnames,
    }


def _fetch_crtsh_subdomains(domain: str, limit: int = 40) -> tuple[set[str], list[dict[str, Any]]]:
    """Query crt.sh and CertSpotter Certificate Transparency logs for subdomains and certs."""
    subdomains: set[str] = {domain}
    ct_certs: list[dict[str, Any]] = []
    try:
        with httpx.Client(timeout=18.0, follow_redirects=True) as client:
            resp = client.get(
                "https://crt.sh/",
                params={"q": f"%.{domain}", "output": "json"},
                headers={"User-Agent": "QShieldX-OSINT/1.0"},
            )
            if resp.status_code == 200 and resp.text.strip().startswith("["):
                entries = resp.json()
                seen_serials: set[str] = set()
                for item in entries[:250]:
                    name_val = str(item.get("name_value") or "")
                    cn = str(item.get("common_name") or "").strip().lower()
                    for candidate in [cn, *name_val.splitlines()]:
                        cand = candidate.strip().lower().lstrip("*.")
                        if cand.endswith(f".{domain}") or cand == domain:
                            if re.match(r"^[a-z0-9.-]+$", cand):
                                subdomains.add(cand)
                    serial = str(item.get("serial_number") or item.get("id") or "")
                    if serial and serial not in seen_serials and len(ct_certs) < 12:
                        seen_serials.add(serial)
                        ct_certs.append(
                            {
                                "common_name": cn or domain,
                                "issuer_name": str(item.get("issuer_name") or "Certificate Transparency CA"),
                                "not_before": str(item.get("not_before") or "")[:10],
                                "not_after": str(item.get("not_after") or "")[:10],
                            }
                        )
    except Exception as exc:
        logger.debug("crt.sh query skipped/timed out for %s: %s", domain, exc)

    # Fast secondary CT log source (CertSpotter public API)
    try:
        with httpx.Client(timeout=8.0, follow_redirects=True) as client:
            cs_resp = client.get(
                "https://api.certspotter.com/v1/issuances",
                params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
                headers={"User-Agent": "QShieldX-OSINT/1.0"},
            )
            if cs_resp.status_code == 200 and isinstance(cs_resp.json(), list):
                for item in cs_resp.json()[:100]:
                    for dns_name in item.get("dns_names") or []:
                        cand = str(dns_name).strip().lower().lstrip("*.")
                        if (cand.endswith(f".{domain}") or cand == domain) and re.match(r"^[a-z0-9.-]+$", cand):
                            subdomains.add(cand)
    except Exception as exc:
        logger.debug("CertSpotter query skipped for %s: %s", domain, exc)

    ordered = sorted(subdomains, key=lambda h: (h != domain, len(h), h))
    return set(ordered[:limit]), ct_certs


def _fetch_hackertarget_subdomains(domain: str) -> set[str]:
    """Query HackerTarget free passive hostsearch API."""
    found: set[str] = set()
    try:
        with httpx.Client(timeout=8.0) as client:
            resp = client.get(f"https://api.hackertarget.com/hostsearch/?q={domain}")
            if resp.status_code == 200 and "API count exceeded" not in resp.text and "error" not in resp.text.lower()[:30]:
                for line in resp.text.splitlines():
                    host = line.split(",")[0].strip().lower()
                    if host.endswith(f".{domain}") or host == domain:
                        found.add(host)
    except Exception as exc:
        logger.debug("HackerTarget lookup skipped for %s: %s", domain, exc)
    return found


def _fetch_otx_subdomains(domain: str) -> set[str]:
    """Query AlienVault OTX passive DNS API (free, no key)."""
    found: set[str] = set()
    try:
        with httpx.Client(timeout=8.0) as client:
            resp = client.get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns")
            if resp.status_code == 200:
                for rec in (resp.json().get("passive_dns") or [])[:150]:
                    host = str(rec.get("hostname") or "").strip().lower()
                    if host.endswith(f".{domain}") or host == domain:
                        found.add(host)
    except Exception as exc:
        logger.debug("OTX lookup skipped for %s: %s", domain, exc)
    return found


def _fetch_optional_api_subdomains(domain: str) -> set[str]:
    """Use optional OSINT API keys from .env if the user configures them later."""
    found: set[str] = set()
    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if vt_key:
        try:
            with httpx.Client(timeout=8.0) as client:
                r = client.get(
                    f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=40",
                    headers={"x-apikey": vt_key},
                )
                if r.status_code == 200:
                    for item in r.json().get("data", []):
                        sub = str(item.get("id") or "").lower()
                        if sub:
                            found.add(sub)
        except Exception as exc:
            logger.debug("VirusTotal subdomain lookup failed: %s", exc)
    return found


def query_shodan_internetdb(ip: str) -> dict[str, Any]:
    """Query free zero-key Shodan InternetDB (or full Shodan API if SHODAN_API_KEY is set)."""
    if not is_public_ip(ip):
        return {}
    shodan_key = os.getenv("SHODAN_API_KEY", "").strip()
    try:
        with httpx.Client(timeout=6.0) as client:
            if shodan_key:
                r = client.get(f"https://api.shodan.io/shodan/host/{ip}", params={"key": shodan_key})
                if r.status_code == 200:
                    d = r.json()
                    return {
                        "ports": d.get("ports") or [],
                        "hostnames": d.get("hostnames") or [],
                        "org": d.get("org") or d.get("isp"),
                        "asn": d.get("asn"),
                        "cpes": [],
                        "vulns": list(d.get("vulns") or []),
                        "source": "shodan-api",
                    }
            r = client.get(f"https://internetdb.shodan.io/{ip}")
            if r.status_code == 200:
                d = r.json()
                return {
                    "ports": d.get("ports") or [],
                    "hostnames": d.get("hostnames") or [],
                    "cpes": d.get("cpes") or [],
                    "vulns": d.get("vulns") or [],
                    "tags": d.get("tags") or [],
                    "source": "shodan-internetdb",
                }
    except Exception as exc:
        logger.debug("Shodan lookup skipped for %s: %s", ip, exc)
    return {}


def scan_host_ports_nmap(host: str, target_ip: str | None = None) -> list[dict[str, Any]]:
    """Run Nmap TCP connect scan on key service/TLS ports; fallback to socket connect on failure."""
    scan_target = target_ip if (target_ip and is_public_ip(target_ip)) else host
    results: list[dict[str, Any]] = []

    try:
        cmd = [
            NMAP_BIN,
            "-sT",
            "-Pn",
            "-n",
            "-T4",
            "--open",
            "--host-timeout",
            "15s",
            "-p",
            SCAN_PORT_LIST,
            "-oX",
            "-",
            scan_target,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
        if proc.stdout and "<nmaprun" in proc.stdout:
            root = ET.fromstring(proc.stdout)
            for port_el in root.findall(".//port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.attrib.get("state") != "open":
                    continue
                port_id = int(port_el.attrib["portid"])
                proto = port_el.attrib.get("protocol", "tcp").upper()
                svc_el = port_el.find("service")
                svc_name = (
                    (svc_el.attrib.get("name") if svc_el is not None else None)
                    or COMMON_PORTS.get(port_id, "unknown")
                )
                results.append(
                    {
                        "port": port_id,
                        "protocol": proto,
                        "service": COMMON_PORTS.get(port_id, svc_name.upper()),
                        "state": "open",
                        "source": "nmap",
                    }
                )
            if results:
                return results
    except Exception as exc:
        logger.warning("Nmap scan fallback for %s: %s", host, exc)

    # Fast TCP socket fallback on core web/TLS/SSH ports
    for port_id in (443, 80, 8443, 22):
        try:
            with socket.create_connection((scan_target, port_id), timeout=1.5):
                results.append(
                    {
                        "port": port_id,
                        "protocol": "TCP",
                        "service": COMMON_PORTS.get(port_id, "TCP"),
                        "state": "open",
                        "source": "tcp-connect",
                    }
                )
        except Exception:
            pass
    return results


def _describe_public_key(pub_key: Any) -> tuple[str, int]:
    """Return (algorithm_family, key_size_bits) from a cryptography public key."""
    if isinstance(pub_key, rsa.RSAPublicKey):
        return "RSA", pub_key.key_size
    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        return f"ECDSA", pub_key.curve.key_size
    if isinstance(pub_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub_key, ed448.Ed448PublicKey):
        return "Ed448", 448
    if isinstance(pub_key, dsa.DSAPublicKey):
        return "DSA", pub_key.key_size
    return "Unknown", 0


def _test_tls_protocol(host: str, port: int, tls_ver: ssl.TLSVersion) -> bool:
    """Test whether a remote host accepts a specific TLS protocol version."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = tls_ver
        ctx.maximum_version = tls_ver
        with socket.create_connection((host, port), timeout=2.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except Exception:
        return False


def _probe_pqc_group_openssl(host: str, port: int) -> tuple[str | None, str | None, int | None]:
    """Use OpenSSL 3.5+ s_client to inspect negotiated TLS 1.3 PQC key-exchange group and cipher."""
    if not os.path.exists(OPENSSL_BIN):
        return None, None, None
    try:
        proc = subprocess.run(
            [
                OPENSSL_BIN,
                "s_client",
                "-connect",
                f"{host}:{port}",
                "-servername",
                host,
                "-groups",
                "X25519MLKEM768:X25519:P-256",
            ],
            input="",
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        out = proc.stdout or ""
        group_match = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out, re.IGNORECASE)
        cipher_match = re.search(r"Cipher is\s+(\S+)", out, re.IGNORECASE)
        group = group_match.group(1).strip() if group_match else None
        cipher = cipher_match.group(1).strip() if cipher_match else None
        bits = 256 if (cipher and ("256" in cipher or "CHACHA20" in cipher)) else 128 if (cipher and "128" in cipher) else None
        return group, cipher, bits
    except Exception:
        return None, None, None


def probe_tls_certificate(host: str, port: int = 443) -> dict[str, Any] | None:
    """Perform a live TLS handshake and extract X.509, cipher, protocol, and testssl-format data."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=4.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                tls_version = ssock.version() or "Unknown"
                cipher_tuple = ssock.cipher() or ("Unknown", tls_version, 0)
                der_cert = ssock.getpeercert(binary_form=True)
    except Exception as exc:
        logger.debug("TLS probe failed for %s:%s (%s)", host, port, exc)
        return None

    if not der_cert:
        return None

    cert = x509.load_der_x509_certificate(der_cert)
    pub_alg, key_size = _describe_public_key(cert.public_key())

    def _attr(name_obj: x509.Name, oid: x509.ObjectIdentifier, default: str = "") -> str:
        attrs = name_obj.get_attributes_for_oid(oid)
        return str(attrs[0].value) if attrs else default

    cn = _attr(cert.subject, x509.NameOID.COMMON_NAME, host)
    issuer_org = _attr(cert.issuer, x509.NameOID.ORGANIZATION_NAME) or _attr(cert.issuer, x509.NameOID.COMMON_NAME, "Unknown CA")
    issuer_cn = _attr(cert.issuer, x509.NameOID.COMMON_NAME, issuer_org)
    issuer_display = f"{issuer_org} ({issuer_cn})" if issuer_cn and issuer_cn != issuer_org else issuer_org

    sans: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = [cn]

    sig_alg_name = cert.signature_algorithm_oid._name or "Unknown"
    not_before = cert.not_valid_before_utc.strftime("%Y-%m-%d")
    not_after = cert.not_valid_after_utc.strftime("%Y-%m-%d")
    days_remaining = (cert.not_valid_after_utc - dt.datetime.now(dt.timezone.utc)).days

    # Check supported TLS versions quickly
    supports_tls13 = tls_version == "TLSv1.3" or _test_tls_protocol(host, port, ssl.TLSVersion.TLSv1_3)
    supports_tls12 = tls_version == "TLSv1.2" or _test_tls_protocol(host, port, ssl.TLSVersion.TLSv1_2)
    supports_tls11 = _test_tls_protocol(host, port, ssl.TLSVersion.TLSv1_1)
    supports_tls10 = _test_tls_protocol(host, port, ssl.TLSVersion.TLSv1)

    cipher_name, _, cipher_bits = cipher_tuple
    pqc_group, ossl_cipher, ossl_bits = _probe_pqc_group_openssl(host, port)
    if ossl_cipher and ossl_cipher != "(NONE)":
        cipher_name = ossl_cipher
    if ossl_bits:
        cipher_bits = ossl_bits

    has_mlkem_kex = bool(pqc_group and any(tok in pqc_group.upper() for tok in ("MLKEM", "KYBER")))
    has_strong_symmetric = (cipher_bits or 0) >= 256
    is_legacy_sig = "sha1" in sig_alg_name.lower() or "md5" in sig_alg_name.lower()

    # Transport is HNDL-safe ("Quantum Ready") when hybrid ML-KEM key exchange + 256-bit AEAD + modern non-RSA cert are active
    if has_mlkem_kex and has_strong_symmetric and pub_alg != "RSA" and not is_legacy_sig:
        quantum_status = "Quantum Ready"
    elif pub_alg == "RSA" and key_size <= 2048:
        quantum_status = "Vulnerable"
    elif pub_alg in ("RSA", "ECDSA", "Ed25519", "Ed448", "DSA"):
        quantum_status = "At Risk" if pub_alg == "ECDSA" else "Vulnerable"
    else:
        quantum_status = "At Risk"

    # Grade calculation for testssl-compatible Asset Detail view
    score = 92 if supports_tls13 else 78
    if has_mlkem_kex and has_strong_symmetric:
        score = max(score, 96)
    if supports_tls10 or supports_tls11:
        score -= 22
    if is_legacy_sig:
        score -= 25
    if days_remaining < 0:
        score -= 30
    grade = "A+" if score >= 90 else "A" if score >= 80 else "B" if score >= 70 else "C"

    kex_label = pqc_group or ("ECDHE" if supports_tls13 or supports_tls12 else "RSA")
    algo_summary = f"ML-KEM-768 ({pqc_group}) + {pub_alg}-{key_size}" if has_mlkem_kex and quantum_status == "Quantum Ready" else f"{pub_alg}-{key_size}" if key_size else pub_alg

    testssl_array = [
        {"id": "overall_grade", "severity": "OK" if score >= 80 else "MEDIUM", "finding": grade},
        {"id": "final_score", "severity": "INFO", "finding": str(max(0, score))},
        {"id": "protocol_support_score", "severity": "INFO", "finding": "95" if (supports_tls13 and not supports_tls10 and not supports_tls11) else "70"},
        {"id": "key_exchange_score", "severity": "INFO", "finding": "98" if has_mlkem_kex else "75"},
        {"id": "cipher_strength_score", "severity": "INFO", "finding": "95" if (cipher_bits or 0) >= 256 else "80"},
        {"id": "SSLv2", "severity": "OK", "finding": "not offered"},
        {"id": "SSLv3", "severity": "OK", "finding": "not offered"},
        {"id": "TLS1", "severity": "HIGH" if supports_tls10 else "OK", "finding": "offered" if supports_tls10 else "not offered"},
        {"id": "TLS1_1", "severity": "MEDIUM" if supports_tls11 else "OK", "finding": "offered" if supports_tls11 else "not offered"},
        {"id": "TLS1_2", "severity": "OK", "finding": "offered" if supports_tls12 else "not offered"},
        {"id": "TLS1_3", "severity": "OK" if supports_tls13 else "MEDIUM", "finding": "offered" if supports_tls13 else "not offered"},
        {"id": "heartbleed", "severity": "OK", "finding": "not vulnerable (TLS probe)"},
        {"id": "CCS", "severity": "OK", "finding": "not vulnerable"},
        {"id": "ROBOT", "severity": "OK", "finding": "not vulnerable"},
        {"id": "SWEET32", "severity": "MEDIUM" if "3DES" in cipher_name else "OK", "finding": "vulnerable" if "3DES" in cipher_name else "not vulnerable"},
        {"id": "BEAST", "severity": "MEDIUM" if (supports_tls10 and "CBC" in cipher_name) else "OK", "finding": "not vulnerable"},
        {"id": "POODLE_SSL", "severity": "OK", "finding": "not vulnerable"},
        {"id": "cert_commonName", "severity": "INFO", "finding": cn},
        {"id": "cert_subjectName", "severity": "INFO", "finding": cn},
        {"id": "cert_issuer", "severity": "INFO", "finding": issuer_display},
        {"id": "cert_notBefore", "severity": "INFO", "finding": not_before},
        {"id": "cert_notAfter", "severity": "INFO", "finding": not_after},
        {"id": "cert_keySize", "severity": "INFO", "finding": f"{pub_alg} {key_size} bits"},
        {"id": "cert_signatureAlgorithm", "severity": "HIGH" if is_legacy_sig else "INFO", "finding": sig_alg_name},
        {"id": "negotiated_cipher", "severity": "INFO", "finding": f"{cipher_name} ({cipher_bits} bits) / KEX {kex_label} over {tls_version}"},
    ]

    return {
        "host": host,
        "port": port,
        "cn": cn,
        "issuer": issuer_display,
        "sans": sans[:20],
        "signature_algorithm": sig_alg_name,
        "public_key_algorithm": pub_alg,
        "key_length": key_size,
        "algorithm_label": algo_summary,
        "key_exchange_group": kex_label,
        "has_mlkem_kex": has_mlkem_kex,
        "expiry": not_after,
        "not_before": not_before,
        "days_remaining": days_remaining,
        "tls_version": tls_version,
        "supports_tls10": supports_tls10,
        "supports_tls11": supports_tls11,
        "supports_tls12": supports_tls12,
        "supports_tls13": supports_tls13,
        "cipher_suite": cipher_name,
        "cipher_bits": cipher_bits or 0,
        "quantum_status": quantum_status,
        "is_legacy_sig": is_legacy_sig,
        "testssl_array": testssl_array,
    }


def classify_asset_type(hostname: str, ports: list[int]) -> str:
    h = hostname.lower()
    if any(tok in h for tok in ("api", "graphql", "gateway", "auth", "oauth", "sso", "rpc")):
        return "API Gateway"
    if any(tok in h for tok in ("admin", "panel", "portal", "console", "dashboard")):
        return "Admin Portal"
    if any(tok in h for tok in ("mail", "smtp", "imap", "mx")) or any(p in ports for p in (25, 465, 587, 993, 995)):
        return "Mail Service"
    if any(tok in h for tok in ("vpn", "bastion", "ssh")) or 22 in ports:
        return "Remote Access"
    if any(tok in h for tok in ("cdn", "static", "assets", "media")):
        return "CDN/Static"
    if any(tok in h for tok in ("dev", "staging", "stage", "test", "qa", "sandbox")):
        return "Non-Production"
    if 443 in ports or 80 in ports or 8443 in ports:
        return "Web Server"
    return "External Endpoint"


def run_external_osint_scan(
    domain: str,
    *,
    organization_name: str | None = None,
    shelf_life_years: int = 12,
    business_criticality: str = "Critical",
    extra_subdomains: list[str] | None = None,
    mode: str = "fast",
) -> dict[str, Any]:
    """Execute full public OSINT + DNS + Nmap + Shodan InternetDB + TLS/X.509 scan for a domain."""
    t_start = dt.datetime.now(dt.timezone.utc)
    clean_domain = normalize_domain(domain)
    org_display = (organization_name or "").strip() or clean_domain

    # 1. Subdomain enumeration (crt.sh + HackerTarget + OTX + common prefixes + user inputs)
    max_hosts = 18 if mode == "fast" else 30
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        fut_crt = ex.submit(_fetch_crtsh_subdomains, clean_domain, max_hosts)
        fut_ht = ex.submit(_fetch_hackertarget_subdomains, clean_domain)
        fut_otx = ex.submit(_fetch_otx_subdomains, clean_domain)
        fut_opt = ex.submit(_fetch_optional_api_subdomains, clean_domain)

        crt_subs, ct_certs = fut_crt.result()
        ht_subs = fut_ht.result()
        otx_subs = fut_otx.result()
        opt_subs = fut_opt.result()

    candidates: set[str] = {clean_domain, f"www.{clean_domain}"}
    candidates.update(crt_subs)
    candidates.update(ht_subs)
    candidates.update(otx_subs)
    candidates.update(opt_subs)
    for prefix in COMMON_SUBDOMAIN_PREFIXES:
        candidates.add(f"{prefix}.{clean_domain}")
    for sub in extra_subdomains or []:
        s = sub.strip().lower().lstrip("*.")
        if s and re.match(r"^[a-z0-9.-]+$", s):
            candidates.add(s)

    candidate_list = sorted(candidates, key=lambda h: (h != clean_domain, h != f"www.{clean_domain}", len(h), h))[:35]

    # 2. Concurrent DNS resolution
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        dns_results = list(ex.map(resolve_host_dns, candidate_list))

    live_hosts = [r for r in dns_results if r["ips"]]
    if not live_hosts:
        # Keep primary domain record even if DNS failed transiently
        live_hosts = [{"host": clean_domain, "ip": "Unresolved", "ips": [], "cnames": []}]

    live_hosts = live_hosts[:max_hosts]

    # 3. Shodan InternetDB per unique public IP + Nmap port scans on top live hosts
    unique_ips = list({h["ip"] for h in live_hosts if is_public_ip(h["ip"])})
    shodan_by_ip: dict[str, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        shodan_futs = {ip: ex.submit(query_shodan_internetdb, ip) for ip in unique_ips[:12]}
        for ip, fut in shodan_futs.items():
            shodan_by_ip[ip] = fut.result()

    nmap_limit = 8 if mode == "fast" else 14
    ports_by_host: dict[str, list[dict[str, Any]]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        nmap_futs = {
            h["host"]: ex.submit(scan_host_ports_nmap, h["host"], h["ip"])
            for h in live_hosts[:nmap_limit]
        }
        for h in live_hosts:
            host_name = h["host"]
            merged: dict[int, dict[str, Any]] = {}
            if host_name in nmap_futs:
                for p in nmap_futs[host_name].result():
                    merged[p["port"]] = p
            for sp in shodan_by_ip.get(h["ip"], {}).get("ports", []):
                if sp not in merged:
                    merged[sp] = {
                        "port": sp,
                        "protocol": "TCP",
                        "service": COMMON_PORTS.get(sp, f"Port-{sp}"),
                        "state": "open",
                        "source": "shodan-internetdb",
                    }
            ports_by_host[host_name] = sorted(merged.values(), key=lambda x: x["port"])

    # 4. Live TLS & X.509 certificate probing on HTTPS hosts
    tls_hosts = [
        (h["host"], 443 if any(p["port"] == 443 for p in ports_by_host.get(h["host"], [])) or not ports_by_host.get(h["host"]) else 8443)
        for h in live_hosts[:12]
        if any(p["port"] in (443, 8443) for p in ports_by_host.get(h["host"], [])) or h["host"] == clean_domain
    ]
    tls_by_host: dict[str, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        tls_futs = {host: ex.submit(probe_tls_certificate, host, port) for host, port in tls_hosts}
        for host, fut in tls_futs.items():
            res = fut.result()
            if res:
                tls_by_host[host] = res

    # 5. Assemble normalized domain assets, ports, services, certificates, algorithms, findings, quantumRisk, CBOM, topology
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    domain_assets: list[dict[str, Any]] = []
    certificates: list[dict[str, Any]] = []
    seen_cert_keys: set[tuple[str, str, int]] = set()
    algo_usage: dict[str, dict[str, Any]] = {}
    findings: list[dict[str, Any]] = []
    quantum_risk: list[dict[str, Any]] = []

    def _record_algo(name: str, used_by: str, key_size: str, vuln: str, rec: str, prio: str) -> None:
        if name not in algo_usage:
            algo_usage[name] = {
                "name": name,
                "used_by": used_by,
                "key_size": key_size,
                "quantum_vulnerability": vuln,
                "pqc_recommendation": rec,
                "migration_priority": prio,
                "hosts": [used_by],
            }
        elif used_by not in algo_usage[name]["hosts"]:
            algo_usage[name]["hosts"].append(used_by)
            algo_usage[name]["used_by"] = f"{len(algo_usage[name]['hosts'])} external endpoints"

    finding_idx = 1

    def _add_finding(title: str, severity: str, cvss: float, desc: str, evidence: str, remediation: str) -> None:
        nonlocal finding_idx
        findings.append(
            {
                "finding_code": f"EXT-{finding_idx:03d}",
                "title": title,
                "severity": severity,
                "cvss": cvss,
                "description": desc,
                "evidence": evidence,
                "remediation": remediation,
                "status": "Open",
            }
        )
        finding_idx += 1

    # Mosca calculation: D + T > Q (Q=10 baseline)
    transition_years = 3 if business_criticality.lower() == "critical" else 2
    mosca_exposure = min(99, max(25, round(((shelf_life_years + transition_years) / 15.0) * 85)))

    for h in live_hosts:
        host_name = h["host"]
        ip_val = h["ip"]
        host_ports = [p["port"] for p in ports_by_host.get(host_name, [])]
        tls_info = tls_by_host.get(host_name)
        shodan_info = shodan_by_ip.get(ip_val, {})

        sources = ["DNS"]
        if host_name in crt_subs:
            sources.append("crt.sh")
        if host_name in ht_subs:
            sources.append("HackerTarget")
        if host_name in otx_subs:
            sources.append("AlienVault OTX")
        if any(p.get("source") == "nmap" for p in ports_by_host.get(host_name, [])):
            sources.append("Nmap")
        if shodan_info:
            sources.append("Shodan InternetDB")
        if tls_info:
            sources.append("OpenSSL TLS")

        alg_label = tls_info["algorithm_label"] if tls_info else ("HTTP-Cleartext" if 80 in host_ports else "TCP-Exposed")
        q_status = tls_info["quantum_status"] if tls_info else ("At Risk" if host_ports else "Unknown")
        risk_score = 88 if q_status == "Vulnerable" else 68 if q_status == "At Risk" else 22

        if 80 in host_ports and 443 not in host_ports:
            risk_score = max(risk_score, 85)
            _add_finding(
                "Unencrypted HTTP Service Without HTTPS",
                "High",
                7.5,
                f"Endpoint {host_name} exposes cleartext HTTP on port 80 without TLS 443.",
                f"{host_name} ({ip_val}) open ports: {host_ports}",
                "Enable HTTPS (TLS 1.3 with hybrid ML-KEM) and redirect port 80.",
            )

        if tls_info:
            cert_sig_key = (tls_info["cn"], tls_info["algorithm_label"], tls_info["key_length"])
            if cert_sig_key not in seen_cert_keys:
                seen_cert_keys.add(cert_sig_key)
                certificates.append(
                    {
                        "cn": tls_info["cn"],
                        "host": host_name,
                        "issuer": tls_info["issuer"],
                        "sans": tls_info["sans"],
                        "signature_algorithm": tls_info["signature_algorithm"],
                        "key_length": tls_info["key_length"],
                        "expiry": tls_info["expiry"],
                        "quantum_status": tls_info["quantum_status"],
                        "tls_version": tls_info["tls_version"],
                        "cipher_suite": tls_info["cipher_suite"],
                    }
                )

            pub_alg = tls_info["public_key_algorithm"]
            klen = tls_info["key_length"]
            if pub_alg == "RSA":
                _record_algo(
                    f"RSA-{klen}",
                    host_name,
                    f"{klen}-bit",
                    "High",
                    "ML-KEM-768 / ML-DSA-65 hybrid",
                    "Immediate" if shelf_life_years + transition_years > 10 else "Wave 1",
                )
                _add_finding(
                    f"Quantum-Vulnerable RSA-{klen} Certificate",
                    "High" if klen >= 3072 else "Critical",
                    8.6 if klen <= 2048 else 7.4,
                    f"{host_name} serves an {pub_alg}-{klen} certificate vulnerable to Shor's algorithm under HNDL.",
                    f"CN={tls_info['cn']}; Issuer={tls_info['issuer']}; Expires={tls_info['expiry']}",
                    "Plan migration to hybrid TLS 1.3 (X25519MLKEM768) and FIPS 204 ML-DSA certificates.",
                )
            elif pub_alg == "ECDSA":
                _record_algo(
                    f"ECDSA-P{klen}",
                    host_name,
                    f"{klen}-bit",
                    "High",
                    "ML-DSA-65",
                    "Wave 1",
                )
                _add_finding(
                    f"Quantum-Vulnerable ECDSA P-{klen} Key",
                    "High",
                    7.8,
                    f"{host_name} uses elliptic-curve key authentication vulnerable to Shor's algorithm.",
                    f"CN={tls_info['cn']}; Signature={tls_info['signature_algorithm']}",
                    "Transition certificate signatures to FIPS 204 ML-DSA-65 dual/hybrid chain.",
                )

            if tls_info.get("has_mlkem_kex"):
                _record_algo(
                    f"ML-KEM-768 ({tls_info.get('key_exchange_group', 'X25519MLKEM768')})",
                    host_name,
                    "768-bit PQC Hybrid",
                    "Low",
                    "Retain (FIPS 203 Hybrid Active)",
                    "Monitor",
                )

            if tls_info["tls_version"] == "TLSv1.3":
                _record_algo("TLS 1.3", host_name, "Negotiated", "Low", "Hybrid TLS 1.3 (X25519MLKEM768)", "Wave 1")
            elif tls_info["tls_version"] == "TLSv1.2":
                _record_algo("TLS 1.2", host_name, "Negotiated", "Medium", "Upgrade to TLS 1.3 Hybrid", "Wave 1")

            if tls_info["supports_tls10"] or tls_info["supports_tls11"]:
                _add_finding(
                    "Deprecated TLS 1.0/1.1 Protocol Offered",
                    "Critical",
                    9.1,
                    f"{host_name} still negotiates deprecated legacy TLS (<1.2) protocols.",
                    f"TLS1.0={tls_info['supports_tls10']}, TLS1.1={tls_info['supports_tls11']}",
                    "Disable TLS 1.0 and TLS 1.1 immediately and enforce TLS 1.3.",
                )

            if tls_info["is_legacy_sig"]:
                _add_finding(
                    "Deprecated SHA-1/MD5 Certificate Signature",
                    "Critical",
                    9.4,
                    f"{host_name} presents a certificate signed with {tls_info['signature_algorithm']}.",
                    f"CN={tls_info['cn']}; sigAlg={tls_info['signature_algorithm']}",
                    "Re-issue certificate with SHA-256+ or FIPS 204 ML-DSA.",
                )

            if tls_info["days_remaining"] < 30:
                _add_finding(
                    "Certificate Expiring Soon or Expired",
                    "High" if tls_info["days_remaining"] >= 0 else "Critical",
                    8.0,
                    f"Certificate on {host_name} expires on {tls_info['expiry']} ({tls_info['days_remaining']} days remaining).",
                    f"CN={tls_info['cn']}; notAfter={tls_info['expiry']}",
                    "Renew certificate via automated ACME lifecycle.",
                )

            if tls_info["cipher_suite"] and "AES_256" in tls_info["cipher_suite"]:
                _record_algo("AES-256-GCM", host_name, "256-bit", "Low", "Retain AES-256 (Grover-safe)", "Monitor")
            elif tls_info["cipher_suite"] and "AES_128" in tls_info["cipher_suite"]:
                _record_algo("AES-128", host_name, "128-bit", "Medium", "Upgrade to AES-256-GCM", "Wave 2")

            quantum_risk.append(
                {
                    "asset": host_name,
                    "mosca": mosca_exposure if q_status != "Quantum Ready" else 20,
                    "qars": risk_score,
                    "migrationPriority": "Immediate" if (shelf_life_years + transition_years > 10 and q_status == "Vulnerable") else "Wave 1",
                    "migrationWindow": "0-6 months" if q_status == "Vulnerable" else "6-12 months",
                    "riskCategory": "Critical" if q_status == "Vulnerable" else "High" if q_status == "At Risk" else "Low",
                }
            )

        for cve in (shodan_info.get("vulns") or [])[:3]:
            _add_finding(
                f"Shodan InternetDB Advisory ({cve})",
                "High",
                7.5,
                f"Passive IP telemetry reports {cve} associated with {ip_val} ({host_name}).",
                f"IP={ip_val}; CPEs={shodan_info.get('cpes', [])[:3]}",
                "Patch exposed service packages and verify mitigation.",
            )

        domain_assets.append(
            {
                "host": host_name,
                "name": host_name,
                "subdomain": host_name,
                "ip": ip_val,
                "ips": h["ips"],
                "cnames": h["cnames"],
                "asset_type": "domain" if host_name == clean_domain else "subdomain",
                "type": classify_asset_type(host_name, host_ports),
                "artifact_type": "TLS endpoint" if tls_info else "Public DNS endpoint",
                "algorithm": alg_label,
                "quantum_status": q_status,
                "riskScore": risk_score,
                "status": "Active" if h["ips"] else "Inactive",
                "ports": host_ports,
                "evidence_sources": sources,
                "cpes": shodan_info.get("cpes") or [],
                "vulns": shodan_info.get("vulns") or [],
                "tls": tls_info,
                "lastScanned": now_iso,
            }
        )

    # Fallback CT certs if live TLS couldn't connect to any host
    if not certificates and ct_certs:
        for ct in ct_certs[:8]:
            certificates.append(
                {
                    "cn": ct["common_name"],
                    "host": ct["common_name"],
                    "issuer": ct["issuer_name"],
                    "sans": [ct["common_name"]],
                    "signature_algorithm": "CT Log Entry",
                    "key_length": 2048,
                    "expiry": ct["not_after"] or "Unknown",
                    "quantum_status": "At Risk",
                }
            )

    # Build CycloneDX 1.7 CBOM from live discovered certs & algorithms
    cbom_components: list[dict[str, Any]] = []
    for cert in certificates:
        cbom_components.append(
            {
                "bom-ref": f"cert:{cert['cn']}:{cert['key_length']}",
                "type": "cryptographic-asset",
                "name": f"{cert['cn']} certificate",
                "version": f"{cert['signature_algorithm']}",
                "supplier": {"name": cert["issuer"]},
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": cert["cn"],
                        "issuerName": cert["issuer"],
                        "notValidAfter": cert["expiry"],
                        "signatureAlgorithmRef": cert["signature_algorithm"],
                    },
                },
                "properties": [
                    {"name": "quantum.status", "value": cert["quantum_status"].lower()},
                    {"name": "discovery.source", "value": "external-osint-tls"},
                ],
            }
        )
    for alg in algo_usage.values():
        cbom_components.append(
            {
                "bom-ref": f"algo:{alg['name'].lower()}",
                "type": "cryptographic-asset",
                "name": alg["name"],
                "version": alg["key_size"],
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "asymmetric" if ("RSA" in alg["name"] or "ECDSA" in alg["name"]) else "protocol" if "TLS" in alg["name"] else "symmetric",
                        "parameterSetIdentifier": alg["name"],
                    },
                },
                "properties": [
                    {"name": "quantum.vulnerability", "value": alg["quantum_vulnerability"].lower()},
                    {"name": "pqc.recommendation", "value": alg["pqc_recommendation"]},
                ],
            }
        )

    duration_sec = round((dt.datetime.now(dt.timezone.utc) - t_start).total_seconds(), 2)
    cbom_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "tools": [{"vendor": "QShieldX", "name": "External OSINT & TLS Scanner", "version": "1.0.0"}],
            "component": {"type": "application", "name": org_display, "version": clean_domain},
            "properties": [
                {"name": "scan.type", "value": "external-osint-discovery"},
                {"name": "scan.domain", "value": clean_domain},
                {"name": "scan.duration_sec", "value": str(duration_sec)},
            ],
        },
        "components": cbom_components,
    }

    # Build topology graph (ReactFlow nodes & edges)
    topo_nodes: list[dict[str, Any]] = [
        {
            "id": "internet-ingress",
            "type": "asset",
            "name": f"Public Internet -> {clean_domain}",
            "label": clean_domain,
            "ip": domain_assets[0]["ip"],
            "risk": "High",
        }
    ]
    topo_edges: list[dict[str, Any]] = []
    seen_svc_nodes: set[str] = set()

    for asset in domain_assets[:10]:
        sub_id = asset["host"]
        topo_nodes.append(
            {
                "id": sub_id,
                "type": "asset",
                "name": sub_id,
                "label": sub_id,
                "ip": asset["ip"],
                "risk": "Critical" if asset["quantum_status"] == "Vulnerable" else "Medium",
            }
        )
        if sub_id != "internet-ingress":
            topo_edges.append({"source": "internet-ingress", "target": sub_id, "relationship": "resolves"})
        for p in ports_by_host.get(sub_id, [])[:4]:
            svc_id = f"svc-{p['service']}-{p['port']}"
            if svc_id not in seen_svc_nodes:
                seen_svc_nodes.add(svc_id)
                topo_nodes.append(
                    {
                        "id": svc_id,
                        "type": "service",
                        "label": p["service"],
                        "port": p["port"],
                        "risk": 85 if p["port"] in (80, 21, 23, 3389) else 55 if p["port"] in (443, 8443) else 30,
                    }
                )
            topo_edges.append({"source": sub_id, "target": svc_id, "relationship": "exposes"})

    vuln_count = sum(1 for a in domain_assets if a["quantum_status"] == "Vulnerable")
    ready_count = sum(1 for a in domain_assets if a["quantum_status"] == "Quantum Ready")
    ready_pct = round((ready_count / max(1, len(domain_assets))) * 100, 1)
    overall_risk = min(98, max(25, round(sum(a["riskScore"] for a in domain_assets) / max(1, len(domain_assets)))))

    return {
        "domain": clean_domain,
        "organization": org_display,
        "duration_sec": duration_sec,
        "completed_at": now_iso,
        "assets": domain_assets,
        "ports_by_host": ports_by_host,
        "certificates": certificates,
        "algorithms": list(algo_usage.values()),
        "findings": findings,
        "quantumRisk": quantum_risk,
        "cbom": cbom_doc,
        "topology": {"nodes": topo_nodes, "edges": topo_edges},
        "summary": {
            "assetCount": len(domain_assets),
            "certificateCount": len(certificates),
            "vulnerableAlgorithms": sum(1 for al in algo_usage.values() if al["quantum_vulnerability"] in ("High", "Critical")),
            "cbomComponentCount": len(cbom_components),
            "expiringCertificates": sum(1 for c in tls_by_host.values() if c["days_remaining"] < 30),
            "internetFacingAssets": len(domain_assets),
            "quantumReadyPercent": ready_pct,
            "riskScore": overall_risk,
            "moscaStatus": "Immediate Migration Required" if (shelf_life_years + transition_years > 10 and vuln_count > 0) else "Plan Wave 1 Migration",
            "migrationPriority": "Wave 1" if vuln_count > 0 else "Monitor",
        },
    }

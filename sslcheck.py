#!/usr/bin/env python3
"""SSL Certificate & Domain Expiry Monitor — passive checks.

Defensive only: a DNS lookup and a TLS handshake (what a browser does when
it visits a site) plus a WHOIS query. Only monitor domains you own, manage
for a client, or have written permission to monitor. Every check fails
gracefully offline — an unreachable target gives UNKNOWN, never a crash.
"""
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

# Alert thresholds (days before expiry).
WARN_DAYS = 30
CRITICAL_DAYS = 14
URGENT_DAYS = 7


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _today():
    return datetime.now(timezone.utc)


def normalize_domain(domain):
    """Strip scheme, path and port: 'https://www.example.com/x' -> 'example.com'."""
    domain = domain.strip().lower()
    if "://" in domain:
        domain = urlparse(domain).hostname or domain
    return domain.split("/")[0].split(":")[0]


def parse_not_after(text):
    """Parse an SSL 'notAfter' string like 'Dec  8 03:30:56 2027 GMT'."""
    return datetime.strptime(text, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def days_until(expiry, now=None):
    """Whole days from now until expiry; None when expiry is unknown."""
    if expiry is None:
        return None
    now = now or _today()
    return (expiry - now).days


def status_for_days(days):
    """OK / WARNING / CRITICAL / URGENT / EXPIRED / UNKNOWN for days left."""
    if days is None:
        return "unknown"
    if days < 0:
        return "expired"
    if days <= URGENT_DAYS:
        return "urgent"
    if days <= CRITICAL_DAYS:
        return "critical"
    if days <= WARN_DAYS:
        return "warning"
    return "ok"


def resolve_dns(domain, timeout=5):
    """Resolve a domain. Returns (ips, error); error is None on success.

    Uses the system resolver via socket — no extra dependency, and it fails
    gracefully when offline or when the domain does not exist.
    """
    try:
        infos = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
        ips = sorted({info[4][0] for info in infos})
        return ips, None
    except (socket.gaierror, OSError) as exc:
        return [], str(exc)


def _read_tlv(data, offset):
    """Read one DER tag-length-value element. Returns (tag, value, next_offset)."""
    tag = data[offset]
    offset += 1
    length = data[offset]
    offset += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[offset:offset + n], "big")
        offset += n
    return tag, data[offset:offset + length], offset + length


def parse_der_not_after(der):
    """Extract the notAfter expiry date from a DER-encoded certificate.

    Minimal ASN.1 walk: Certificate -> tbsCertificate -> validity ->
    notAfter (UTCTime or GeneralizedTime). Returns a datetime or None.
    """
    try:
        _, cert_body, _ = _read_tlv(der, 0)
        _, tbs, _ = _read_tlv(cert_body, 0)
        offset = 0
        # tbsCertificate children: [0] version, serial, signature, issuer,
        # validity, subject, ... — validity is the 5th element (index 4).
        elements = []
        while offset < len(tbs):
            tag, value, offset = _read_tlv(tbs, offset)
            elements.append((tag, value))
        _, validity = elements[4]
        validity_items = []
        offset = 0
        while offset < len(validity):
            tag, value, offset = _read_tlv(validity, offset)
            validity_items.append((tag, value))
        tag, raw = validity_items[1]  # notAfter
        text = raw.decode("ascii")
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            year = int(text[:2])
            year += 2000 if year < 50 else 1900
            return datetime(year, int(text[2:4]), int(text[4:6]),
                            int(text[6:8]), int(text[8:10]), int(text[10:12]),
                            tzinfo=timezone.utc)
        if tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
            return datetime(int(text[:4]), int(text[4:6]), int(text[6:8]),
                            int(text[8:10]), int(text[10:12]), int(text[12:14]),
                            tzinfo=timezone.utc)
    except Exception:  # noqa: BLE001 - unparsable cert means "unknown"
        return None
    return None


def _fetch_cert(host, port, timeout, verify):
    """One TLS handshake. Returns (cert_dict, cert_der)."""
    ctx = (ssl.create_default_context() if verify
           else ssl._create_unverified_context())
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert(), tls.getpeercert(binary_form=True)


def get_ssl_info(host, port=443, timeout=10, verify=True):
    """Read a server's TLS certificate.

    Returns a dict: expiry (datetime|None), days_left (int|None),
    issuer (str|None), error (str|None). Never raises.
    A verified handshake is tried first; if the chain is untrusted
    (self-signed, expired) it retries unverified and reads the expiry
    from the raw certificate, so an expired cert is reported as EXPIRED
    instead of UNKNOWN. `verify=False` skips straight to the unverified
    read (only for a local test server — never for real domains).
    """
    cert, der = {}, b""
    try:
        cert, der = _fetch_cert(host, port, timeout, verify)
    except Exception as exc:  # noqa: BLE001 - any network/TLS failure
        if not verify:
            return {"expiry": None, "days_left": None, "issuer": None,
                    "error": str(exc)}
        try:
            cert, der = _fetch_cert(host, port, timeout, verify=False)
        except Exception as exc2:  # noqa: BLE001
            return {"expiry": None, "days_left": None, "issuer": None,
                    "error": str(exc2)}
    expiry = None
    if cert.get("notAfter"):
        try:
            expiry = parse_not_after(cert["notAfter"])
        except ValueError:
            expiry = None
    if expiry is None and der:
        expiry = parse_der_not_after(der)
    issuer = None
    if cert.get("issuer"):
        issuer = ", ".join(
            f"{k}={v}" for part in cert["issuer"] for k, v in part)
    return {"expiry": expiry, "days_left": days_until(expiry),
            "issuer": issuer, "error": None}


def parse_whois_expiry(text):
    """Extract the earliest expiry date from raw WHOIS text, or None."""
    patterns = [
        r"Registry Expiry Date:\s*([0-9T:.\-]+Z?)",
        r"Expiry Date:\s*([0-9T:.\-]+Z?)",
        r"Expiry date:\s*([0-9T:.\-]+Z?)",
        r"expire:\s*([0-9\-]+)",
        r"paid-till:\s*([0-9T:.\-]+Z?)",
    ]
    found = []
    for pattern in patterns:
        for match in re.findall(pattern, text, re.IGNORECASE):
            found.append(match.strip())
    for raw in found:
        for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S",
                    "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S.%fZ"):
            try:
                return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def _whois_query(server, query, timeout=10):
    """One WHOIS query over a plain socket. Returns the raw text or ''."""
    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.sendall((query + "\r\n").encode())
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
        return b"".join(chunks).decode("utf-8", errors="ignore")
    except OSError:
        return ""


def whois_expiry(domain, timeout=10):
    """Domain expiry date from WHOIS, or None (best effort, offline-safe).

    Asks whois.iana.org which server handles the TLD, then asks that server.
    """
    tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
    if not tld:
        return None
    iana = _whois_query("whois.iana.org", tld, timeout=timeout)
    if not iana:
        return None
    match = re.search(r"whois:\s*(\S+)", iana)
    if not match:
        return None
    raw = _whois_query(match.group(1), domain, timeout=timeout)
    if not raw:
        return None
    return parse_whois_expiry(raw)


def check_domain(domain, ssl_port=443, timeout=10, check_whois=True):
    """Run all passive checks for one domain. Returns a plain dict."""
    domain = normalize_domain(domain)
    result = {
        "domain": domain,
        "checked_at": _now(),
        "dns_ips": [],
        "dns_ok": False,
        "dns_error": None,
        "ssl_expiry": None,
        "ssl_days_left": None,
        "ssl_status": "unknown",
        "ssl_issuer": None,
        "ssl_error": None,
        "domain_expiry": None,
        "domain_days_left": None,
        "domain_status": "unknown",
        "alerts": [],
    }
    ips, error = resolve_dns(domain)
    result["dns_ips"] = ips
    result["dns_ok"] = bool(ips)
    result["dns_error"] = error
    if not ips:
        result["alerts"].append(f"DNS does not resolve: {error or 'unknown error'}")
        return result  # without DNS there is nothing else to check

    ssl_info = get_ssl_info(domain, port=ssl_port, timeout=timeout)
    result["ssl_expiry"] = (ssl_info["expiry"].strftime("%Y-%m-%d %H:%M:%S UTC")
                            if ssl_info["expiry"] else None)
    result["ssl_days_left"] = ssl_info["days_left"]
    result["ssl_status"] = status_for_days(ssl_info["days_left"])
    result["ssl_issuer"] = ssl_info["issuer"]
    result["ssl_error"] = ssl_info["error"]
    if ssl_info["error"]:
        result["alerts"].append(f"Could not read SSL certificate: {ssl_info['error']}")
    elif result["ssl_status"] in ("urgent", "critical", "warning"):
        result["alerts"].append(
            f"SSL certificate expires in {ssl_info['days_left']} day(s) "
            f"({result['ssl_status'].upper()}).")
    elif result["ssl_status"] == "expired":
        result["alerts"].append("SSL certificate has EXPIRED.")

    if check_whois:
        expiry = whois_expiry(domain, timeout=timeout)
        if expiry:
            result["domain_expiry"] = expiry.strftime("%Y-%m-%d %H:%M:%S UTC")
            result["domain_days_left"] = days_until(expiry)
            result["domain_status"] = status_for_days(result["domain_days_left"])
            if result["domain_status"] in ("urgent", "critical", "warning"):
                result["alerts"].append(
                    f"Domain expires in {result['domain_days_left']} day(s) "
                    f"({result['domain_status'].upper()}).")
            elif result["domain_status"] == "expired":
                result["alerts"].append("Domain registration has EXPIRED.")
    return result

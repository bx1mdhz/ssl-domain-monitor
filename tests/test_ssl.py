"""Tests for the SSL & Domain Expiry Monitor v1.

Uses a local TLS server with an embedded self-signed test certificate
(generated for localhost, test-only — no real credential) plus pure-function
tests. No internet is needed.
"""
import socket
import ssl
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

import db as dbmod  # noqa: E402
import ssl_cli  # noqa: E402
from report import build_markdown  # noqa: E402
from sslcheck import (  # noqa: E402
    check_domain,
    days_until,
    get_ssl_info,
    normalize_domain,
    parse_der_not_after,
    parse_not_after,
    parse_whois_expiry,
    resolve_dns,
    status_for_days,
    whois_expiry,
)

# Test-only self-signed certificate for localhost (expires 2027-12-08).
TEST_CERT = """-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUEhLgV4QN1eYn+Skf1GvzL7XY4RowDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIwODAzMzA1NloXDTI3MTIw
ODAzMzA1NlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAm1I3wHS7GyVrdcNVYbDhCA5GCanf6QssygrKPsfszQx2
yMlHw8goRD5nvG9gkRNEoNR19yqE9har5+Dt/aTNtvFMg69YJw5Lm1uf96jJT2Rj
4KXkJRYc7Nwrp0SR4ft0MRYhI/p7/XcuT9iZCLjRmenAA1KN1m9rnxt7tsxWXA+M
T37oRL7K54mPiUL4V089DGFv3V6VH26slUAWMLI0hfWjLy6DM9im+upiaWX4ExWR
QAcg4+iGCvtoQ9GjiwP8hUfUk43XUMwPaodB3flpRy0kImdPNJigEDXWnvX5bFGS
KLG5mHwZ0rk9ECexQdxMcoi9aDFYvwu4iygS+VnwoQIDAQABo1MwUTAdBgNVHQ4E
FgQUWgtI1Op0z7mVHT05ZUbPcKBl3IwwHwYDVR0jBBgwFoAUWgtI1Op0z7mVHT05
ZUbPcKBl3IwwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAOzkW
PjV/KVn1CvBbV3cQAcs5pbAmSKHyaHKjCLU4y0iCoDXTR1673d0By7mPFyISIJeo
P+Is6mhDMcg7exGT/uUlW7v2YPt0EFYLb1wj8k9E0T/RCYOG9xRljuV6il7ghMII
eamZcavVBrS4pImfsKOaMYTryL4i94x6GS8pMSzziIz3ym5VY/FlIFSZ+tXcasQ3
jP24QqL3caZAanRdCtAAgINYjck9zraicyv9i/kl5JqPXXqItAHptVdJhdTcSz1Q
tvx+Y+chGkbokwC8OhUIBqPvYIELKU3p2iz1+VA0iVKVt0omtWpr/5a+etdyIyxK
E16Sps2uJ92hdNHKVQ==
-----END CERTIFICATE-----
"""

TEST_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCbUjfAdLsbJWt1
w1VhsOEIDkYJqd/pCyzKCso+x+zNDHbIyUfDyChEPme8b2CRE0Sg1HX3KoT2Fqvn
4O39pM228UyDr1gnDkubW5/3qMlPZGPgpeQlFhzs3CunRJHh+3QxFiEj+nv9dy5P
2JkIuNGZ6cADUo3Wb2ufG3u2zFZcD4xPfuhEvsrniY+JQvhXTz0MYW/dXpUfbqyV
QBYwsjSF9aMvLoMz2Kb66mJpZfgTFZFAByDj6IYK+2hD0aOLA/yFR9STjddQzA9q
h0Hd+WlHLSQiZ080mKAQNdae9flsUZIosbmYfBnSuT0QJ7FB3ExyiL1oMVi/C7iL
KBL5WfChAgMBAAECggEACfk0T8UfG53iQdhWY/S/6mzCNg4krNn1GQ8qz++2Bq+p
c/iqxUlVvpYUQq8TMBWg50PlREcEbSnlBXl1xr79n6TscRtCCZX7KGFwiu5ZaOHt
IOh+FxyNpG751Z6LUIu9OQau/5iuvAaaYHGr1/nIKb4vAHedWHrkmf2hisohtH0I
Xtk9kDauvtWuT+1y187429hDEg60+8WAEKJ6hDPIsHN8amfFgx7uSpF82qUK2DC4
E3IvtfBrMWKVf1T9ufO8TytiVRLc6mLvR8p+++T1yJgHo9kidM7BrF12Vr8hE5Yg
KNZSKBHzwgpn5j0ta1xxWGywqG5q9kqLoBjHH5OUbQKBgQDbmq0EYMvnLOxaFVPf
z05ZrMntVxpRcHp4ONFwQhJOpNTcpRuZtiymLAQVGCabaBYe9HwH+Ianhhbu1QPu
vQ+/rjObIEmcyH9kkOgO5pNpH1Jdy280tOMpbDo6PESQqwUztSbvoqp274kzqU7+
5CJ8/y712Sqp8QBy2/7JffzRrQKBgQC1ECdZveICzF3XqDwAp2eMeDTjwvnorcDj
AQsZ5iaK/viagMFLaHHWSTuYLezT3v2qhmnjZONb9AhTyEoXPE6mXE504vWC9Dnj
6a4d6ODECMfD9Z6tBLT+PrAW83orIimSogzR0HX8ncw6k4nseXGPCWCt1Y6mnDDn
BQSACurBRQKBgHvym4EDGVNLucNGkmaaXYCj0/0P0pzwvU8p0pxnzmlxA2veDOv/
NMg9w7gcP34ri4DBQVhGX8oiFsOKm4OeVks8CYie+q1xROYAG9p9LeqBcT3bWtMG
3cg9e8fuyExXGsKKloVe7JPgszHjd+DJ5uViKqE8h6YPjs9FeFNFtvKpAoGAfky1
Vkk45YDPGQa2TDJ57adQJWw1TRQez3pD1x4O1rhCi+uyabqCZdqRonauk6AhzBiU
tlUCr3rLcD3vSMP9jNgotio23dEkrJGtrhlq5/PD/TJRLBlzc0IhLPFLz9i1rR4y
2QyTsNIVyupttDGGgCMneDrWleuvxQZf/D0hQg0CgYEAjf7fzx2mpEhzE3JwZWqh
UXXIml+HrbeJt3Xsa5Xkzaw6P7s/2Pif996fNyG29t9gPhPska6WxZ6cDYHncod9
XzH9WIrhKjyGcQ+jAFhua3P+a7EdWZP9aAxRhxxcu2gXu4jh5Vn6vF+g10hgiDyy
CpuvB129ofqLVfANA9lynjs=
-----END PRIVATE KEY-----
"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def tls_server(tmp_path_factory):
    """Local TLS server with the test certificate (valid until 2027-12-08)."""
    tmp = tmp_path_factory.mktemp("tls")
    cert = tmp / "cert.pem"
    key = tmp / "key.pem"
    cert.write_text(TEST_CERT)
    key.write_text(TEST_KEY)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1]
    httpd.shutdown()


@pytest.fixture
def db(tmp_path):
    return str(tmp_path / "test.db")


@pytest.fixture
def no_invalid_dns(monkeypatch):
    """The sandbox resolver answers every name (wildcard 198.18.0.12), so
    make *.invalid genuinely unresolvable, as a normal resolver would."""
    orig = socket.getaddrinfo

    def fake(host, port, *args, **kwargs):
        if str(host).endswith(".invalid"):
            raise socket.gaierror(-2, "Name or service not known")
        return orig(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake)


def test_normalize_domain():
    assert normalize_domain("https://www.example.com/path") == "www.example.com"
    assert normalize_domain("EXAMPLE.COM") == "example.com"
    assert normalize_domain("example.com:8443") == "example.com"


def test_parse_not_after_and_days_until():
    expiry = parse_not_after("Dec  8 03:30:56 2027 GMT")
    assert expiry.year == 2027 and expiry.month == 12 and expiry.day == 8
    now = datetime(2027, 12, 1, tzinfo=timezone.utc)
    assert days_until(expiry, now=now) == 7
    assert days_until(None) is None
    assert days_until(expiry, now=datetime(2028, 1, 1, tzinfo=timezone.utc)) < 0


def test_status_thresholds():
    assert status_for_days(None) == "unknown"
    assert status_for_days(-1) == "expired"
    assert status_for_days(0) == "urgent"
    assert status_for_days(7) == "urgent"
    assert status_for_days(8) == "critical"
    assert status_for_days(14) == "critical"
    assert status_for_days(15) == "warning"
    assert status_for_days(30) == "warning"
    assert status_for_days(31) == "ok"
    assert status_for_days(365) == "ok"


def test_resolve_dns_localhost():
    ips, error = resolve_dns("localhost")
    assert error is None
    assert "127.0.0.1" in ips


def test_resolve_dns_nonexistent_graceful(no_invalid_dns):
    ips, error = resolve_dns("nonexistent.invalid")
    assert ips == []
    assert error


def test_get_ssl_info_local_tls_server(tls_server):
    info = get_ssl_info("127.0.0.1", port=tls_server, verify=False)
    assert info["error"] is None
    assert info["expiry"] is not None
    assert info["expiry"].year == 2027 and info["expiry"].month == 12
    assert info["days_left"] is not None and info["days_left"] > 300
    assert status_for_days(info["days_left"]) == "ok"
    # With verification on, the self-signed chain fails but the fallback
    # still reads the expiry from the raw certificate.
    info2 = get_ssl_info("127.0.0.1", port=tls_server, verify=True)
    assert info2["error"] is None
    assert info2["expiry"] is not None
    assert info2["days_left"] == info["days_left"]


def test_parse_der_not_after():
    der = ssl.PEM_cert_to_DER_cert(TEST_CERT)
    expiry = parse_der_not_after(der)
    assert expiry is not None
    assert (expiry.year, expiry.month, expiry.day) == (2027, 12, 8)
    assert parse_der_not_after(b"not a cert") is None


def test_get_ssl_info_unreachable_graceful():
    info = get_ssl_info("127.0.0.1", port=9, timeout=2)
    assert info["expiry"] is None
    assert info["days_left"] is None
    assert info["error"]


def test_parse_whois_expiry():
    sample = ("Domain Name: EXAMPLE.COM\n"
              "Registry Expiry Date: 2027-08-13T04:00:00Z\n"
              "Registrar: Example Registrar\n")
    expiry = parse_whois_expiry(sample)
    assert expiry is not None
    assert (expiry.year, expiry.month, expiry.day) == (2027, 8, 13)
    assert parse_whois_expiry("no dates here at all") is None
    assert parse_whois_expiry(
        "Expiry date: 2028-01-31\n") is not None


def test_whois_expiry_offline_graceful(monkeypatch):
    def boom(*args, **kwargs):
        raise OSError("network down")

    monkeypatch.setattr(socket, "create_connection", boom)
    assert whois_expiry("example.com") is None


def test_check_domain_dns_failure(no_invalid_dns):
    result = check_domain("nonexistent.invalid", check_whois=False)
    assert result["dns_ok"] is False
    assert result["ssl_status"] == "unknown"
    assert any("DNS" in a for a in result["alerts"])


def test_check_domain_localhost_no_ssl():
    result = check_domain("localhost", check_whois=False)
    assert result["dns_ok"] is True
    assert "127.0.0.1" in result["dns_ips"]
    # Port 443 has no TLS server here: SSL unknown, alert recorded, no crash.
    assert result["ssl_status"] == "unknown"
    assert any("SSL" in a for a in result["alerts"])


def test_db_roundtrip(db, no_invalid_dns):
    domain_id = dbmod.add_domain("example.com", "Demo", path=db)
    assert domain_id
    assert dbmod.add_domain("example.com", "Demo", path=db) == domain_id
    assert len(dbmod.list_domains(path=db)) == 1
    result = check_domain("nonexistent.invalid", check_whois=False)
    dbmod.save_check(domain_id, result, path=db)
    last = dbmod.last_check(domain_id, path=db)
    assert last["dns_ok"] == 0
    assert last["ssl_status"] == "unknown"
    assert len(dbmod.list_checks(domain_id, path=db)) == 1


def test_report_contains_domain_and_status(db, no_invalid_dns):
    domain_id = dbmod.add_domain("example.com", "Demo", path=db)
    result = check_domain("nonexistent.invalid", check_whois=False)
    dbmod.save_check(domain_id, result, path=db)
    domain = dbmod.get_domain(domain_id, path=db)
    md = build_markdown(domain, dbmod.list_checks(domain_id, path=db))
    assert "example.com" in md
    assert "DOES NOT RESOLVE" in md
    assert "KADIM Mohamed" in md


def test_cli_add_list_and_check(db, monkeypatch):
    monkeypatch.setattr(dbmod, "DB_PATH", Path(db))
    assert ssl_cli.main(["add", "localhost", "--label", "Local"]) == 0
    assert ssl_cli.main(["list"]) == 0
    assert ssl_cli.main(["check", "--all", "--no-whois"]) == 0
    domains = dbmod.list_domains(path=db)
    assert len(domains) == 1
    assert dbmod.last_check(domains[0]["id"], path=db) is not None


def test_flask_index_loads(monkeypatch, tmp_path):
    import app as appmod

    monkeypatch.setattr(dbmod, "DB_PATH", tmp_path / "web.db")
    client = appmod.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"SSL" in resp.data
    assert b"KADIM Mohamed" in resp.data
    resp = client.post("/add", data={"domain": "localhost", "label": "Local"},
                       follow_redirects=True)
    assert resp.status_code == 200
    assert b"localhost" in resp.data
    resp = client.post("/check-all", follow_redirects=True)
    assert resp.status_code == 200

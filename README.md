# SSL & Domain Expiry Monitor v1

**Never let a certificate or a domain expire on you again.**

A defensive Python tool for website owners and freelancers who manage sites
for clients. It tracks a list of domains, checks each SSL certificate's
expiry date and each domain's expiry date, and warns you 30, 14 and 7 days
before anything expires.

> ⚠️ **Legal warning — read this first.**
> Only monitor domains **you own**, manage for a client, or have written
> permission to monitor. All checks are passive (a DNS lookup and a TLS
> handshake — the same thing a browser does when it visits the site).
> This tool contains no exploit code, no attack features, and never changes
> anything on a remote server. It does not log in anywhere and does not
> probe for vulnerabilities.

## Alert thresholds

| Status | Meaning |
|---|---|
| OK | More than 30 days left |
| WARNING | 30 days or less |
| CRITICAL | 14 days or less |
| URGENT | 7 days or less |
| EXPIRED | Already expired |
| UNKNOWN | Could not be checked (offline, unreachable, no certificate) |

## What it checks per domain

- **DNS resolution** — does the domain resolve to an IP? (fails gracefully offline)
- **SSL certificate** — expiry date, days left, issuer (Python `ssl` module)
- **Domain expiry** — expiry date from WHOIS (best effort, fails gracefully offline)

## Run it

```bash
cd ssl-domain-monitor
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

1. Add a domain you own (for example `hjwmedia.com`).
2. Click **Check now** — the dashboard shows days left and a status badge.
3. Check again regularly, or run the CLI daily via cron.

## CLI

```bash
python ssl_cli.py add example.com --label "Demo"
python ssl_cli.py list
python ssl_cli.py check --all        # check every domain (run daily via cron)
python ssl_cli.py check --domain example.com
python ssl_cli.py report 1 --output report.md
python ssl_cli.py demo               # seeds example.com, wikipedia.org, python.org
```

Daily check with cron (Linux):

```cron
0 9 * * * cd /path/to/ssl-domain-monitor && /path/to/.venv/bin/python ssl_cli.py check --all
```

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (dashboard for many clients, reports) |
| `ssl_cli.py` | Command-line interface (add / list / check / report) |
| `sslcheck.py` | SSL + DNS + WHOIS checks, thresholds |
| `db.py` | SQLite storage: domains, checks (`ssl.db`) |
| `report.py` | Markdown report builder |
| `templates/`, `static/` | Web UI |
| `tests/test_ssl.py` | Unit tests (pytest, local TLS test server — no internet needed) |

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**

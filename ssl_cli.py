#!/usr/bin/env python3
"""SSL & Domain Expiry Monitor — command-line interface.

Defensive / legal only: only monitor domains you own, manage for a client,
or have written permission to monitor.

    python ssl_cli.py add example.com --label "Demo"
    python ssl_cli.py list
    python ssl_cli.py check --all        # daily check (cron)
    python ssl_cli.py check --domain example.com
    python ssl_cli.py report 1 --output report.md
    python ssl_cli.py demo               # seeds example domains
"""
import argparse
import sys

import db as dbmod
from report import build_report_for_domain
from sslcheck import check_domain, normalize_domain

DEMO_DOMAINS = [
    ("example.com", "Demo domain"),
    ("wikipedia.org", "Demo domain"),
    ("python.org", "Demo domain"),
]


def _check_one(domain_row, check_whois=True):
    result = check_domain(domain_row["domain"], check_whois=check_whois)
    dbmod.save_check(domain_row["id"], result)
    ssl = (f"SSL {result['ssl_days_left']}d ({result['ssl_status']})"
           if result["ssl_days_left"] is not None
           else f"SSL {result['ssl_status']}")
    dom = (f" | domain {result['domain_days_left']}d ({result['domain_status']})"
           if result["domain_days_left"] is not None else "")
    print(f"[{domain_row['id']}] {domain_row['domain']} — "
          f"DNS {'OK' if result['dns_ok'] else 'FAIL'} | {ssl}{dom}")
    for alert in result["alerts"]:
        print(f"    ALERT: {alert}")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="SSL & Domain Expiry Monitor (defensive only)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_add = sub.add_parser("add", help="Add a domain you own/manage")
    p_add.add_argument("domain")
    p_add.add_argument("--label", default="")

    sub.add_parser("list", help="List tracked domains")

    p_check = sub.add_parser("check", help="Check domain(s) now")
    p_check.add_argument("--all", action="store_true", help="Check every domain")
    p_check.add_argument("--domain", help="Check one domain by name")
    p_check.add_argument("--no-whois", action="store_true",
                         help="Skip the WHOIS domain-expiry lookup")

    p_report = sub.add_parser("report", help="Markdown report for a domain")
    p_report.add_argument("domain_id", type=int)
    p_report.add_argument("--output", default=None)

    sub.add_parser("demo", help="Seed demo domains and check them")

    args = parser.parse_args(argv)

    if args.command == "add":
        domain = normalize_domain(args.domain)
        domain_id = dbmod.add_domain(domain, args.label)
        print(f"Added domain #{domain_id}: {domain}")
    elif args.command == "list":
        domains = dbmod.list_domains()
        if not domains:
            print("No domains yet. Add one: python ssl_cli.py add example.com")
        for d in domains:
            last = dbmod.last_check(d["id"])
            state = ""
            if last:
                state = (f" — last: SSL {last['ssl_days_left']}d "
                         f"({last['ssl_status']}) at {last['checked_at']}")
            print(f"[{d['id']}] {d['domain']} {d['label']}{state}")
    elif args.command == "check":
        whois = not args.no_whois
        if args.all:
            domains = dbmod.list_domains()
            if not domains:
                print("No domains to check. Add one first.")
                return 0
            for domain_row in domains:
                _check_one(domain_row, check_whois=whois)
        elif args.domain:
            domain_row = dbmod.get_domain_by_name(normalize_domain(args.domain))
            if not domain_row:
                print(f"Domain not tracked: {args.domain}. Add it first.")
                return 1
            _check_one(domain_row, check_whois=whois)
        else:
            parser.error("check needs --all or --domain <name>")
    elif args.command == "report":
        md = build_report_for_domain(args.domain_id)
        if md is None:
            print(f"No domain with id {args.domain_id}.")
            return 1
        if args.output:
            open(args.output, "w", encoding="utf-8").write(md)
            print(f"Report written to {args.output}")
        else:
            print(md)
    elif args.command == "demo":
        for domain, label in DEMO_DOMAINS:
            domain_id = dbmod.add_domain(domain, label)
            print(f"Demo domain: {domain}")
            _check_one(dbmod.get_domain(domain_id), check_whois=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Markdown report builder for the SSL & Domain Expiry Monitor."""
import db as dbmod


def build_markdown(domain, checks):
    lines = [
        "# SSL & Domain Expiry Monitor — Report",
        "",
        f"- **Domain:** {domain['domain']}" + (f" ({domain['label']})" if domain.get("label") else ""),
        f"- **Checks recorded:** {len(checks)}",
        "",
    ]
    latest = checks[0] if checks else None
    if latest:
        lines += [
            "## Latest check",
            "",
            f"- **When:** {latest['checked_at']}",
            f"- **DNS:** {'resolves' if latest['dns_ok'] else 'DOES NOT RESOLVE'}"
            + (f" ({latest['dns_ips']})" if latest['dns_ips'] else ""),
            f"- **SSL expiry:** {latest['ssl_expiry'] or 'unknown'}",
            f"- **SSL days left:** {latest['ssl_days_left'] if latest['ssl_days_left'] is not None else 'unknown'} ({latest['ssl_status'].upper()})",
            f"- **SSL issuer:** {latest['ssl_issuer'] or 'unknown'}",
            f"- **Domain expiry:** {latest['domain_expiry'] or 'unknown'}",
            f"- **Domain days left:** {latest['domain_days_left'] if latest['domain_days_left'] is not None else 'unknown'} ({latest['domain_status'].upper()})",
            "",
        ]
        if latest["alerts"]:
            lines += ["## Alerts", ""]
            for alert in latest["alerts"].split("\n"):
                lines.append(f"- {alert}")
            lines.append("")
    lines += ["## Check history", "",
              "| When | DNS | SSL days | SSL status | Domain days | Domain status |",
              "|---|---|---|---|---|---|"]
    for c in checks:
        lines.append(
            f"| {c['checked_at']} | {'yes' if c['dns_ok'] else 'NO'} | "
            f"{c['ssl_days_left'] if c['ssl_days_left'] is not None else 'n/a'} | "
            f"{c['ssl_status']} | "
            f"{c['domain_days_left'] if c['domain_days_left'] is not None else 'n/a'} | "
            f"{c['domain_status']} |")
    lines += ["",
              "_Defensive use only — only monitor domains you own or have written "
              "permission to monitor. BY: KADIM Mohamed._"]
    return "\n".join(lines)


def build_report_for_domain(domain_id, path=None):
    domain = dbmod.get_domain(domain_id, path=path)
    if not domain:
        return None
    return build_markdown(domain, dbmod.list_checks(domain_id, path=path))

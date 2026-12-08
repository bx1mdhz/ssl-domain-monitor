#!/usr/bin/env python3
"""SSL & Domain Expiry Monitor v1 — Flask web UI.

Defensive / legal only. Only monitor domains you own, manage for a client,
or have written permission to monitor.
"""
from flask import Flask, redirect, render_template, request, url_for

import db as dbmod
from report import build_report_for_domain
from sslcheck import check_domain, normalize_domain

app = Flask(__name__)
app.secret_key = "ssl-monitor-local-only-change-me"


def _dashboard_data():
    rows = []
    for domain in dbmod.list_domains():
        rows.append({"domain": domain, "last": dbmod.last_check(domain["id"])})
    return rows


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", rows=_dashboard_data(), message=None)


@app.route("/add", methods=["POST"])
def add_domain():
    domain = normalize_domain(request.form.get("domain", "").strip())
    label = request.form.get("label", "").strip()
    message = None
    if not domain:
        message = "Please enter a domain."
    else:
        dbmod.add_domain(domain, label)
        message = f"Added {domain}."
    return render_template("index.html", rows=_dashboard_data(), message=message)


@app.route("/check/<int:domain_id>", methods=["POST"])
def check_one(domain_id):
    domain = dbmod.get_domain(domain_id)
    if domain:
        dbmod.save_check(domain_id, check_domain(domain["domain"]))
    return redirect(url_for("index"))


@app.route("/check-all", methods=["POST"])
def check_all():
    for domain in dbmod.list_domains():
        dbmod.save_check(domain["id"], check_domain(domain["domain"]))
    return redirect(url_for("index"))


@app.route("/domain/<int:domain_id>", methods=["GET"])
def domain_detail(domain_id):
    domain = dbmod.get_domain(domain_id)
    if not domain:
        return "Domain not found.", 404
    checks = dbmod.list_checks(domain_id)
    return render_template("domain.html", domain=domain, checks=checks)


@app.route("/report/<int:domain_id>", methods=["GET"])
def report(domain_id):
    md = build_report_for_domain(domain_id)
    if md is None:
        return "Domain not found.", 404
    return md, 200, {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition": f"attachment; filename=ssl-report-{domain_id}.md",
    }


if __name__ == "__main__":
    print("SSL & Domain Expiry Monitor v1 — http://127.0.0.1:3131")
    print("Defensive use only: only monitor domains you own or have permission for.")
    app.run(host="127.0.0.1", port=3131, debug=False)

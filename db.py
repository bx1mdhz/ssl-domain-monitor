#!/usr/bin/env python3
"""SQLite storage for the SSL & Domain Expiry Monitor: domains, checks."""
import sqlite3
from pathlib import Path

import sslcheck

DB_PATH = Path(__file__).parent / "ssl.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE IF NOT EXISTS domains (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               domain TEXT UNIQUE NOT NULL,
               label TEXT DEFAULT '',
               added_at TEXT NOT NULL)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS checks (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               domain_id INTEGER NOT NULL,
               checked_at TEXT NOT NULL,
               dns_ok INTEGER, dns_ips TEXT, dns_error TEXT,
               ssl_expiry TEXT, ssl_days_left INTEGER,
               ssl_status TEXT, ssl_issuer TEXT, ssl_error TEXT,
               domain_expiry TEXT, domain_days_left INTEGER,
               domain_status TEXT, alerts TEXT)"""
    )
    conn.commit()
    return conn


def add_domain(domain, label="", path=None):
    conn = get_db(path)
    cur = conn.execute(
        "INSERT OR IGNORE INTO domains (domain, label, added_at) VALUES (?, ?, ?)",
        (domain, label, sslcheck._now()),
    )
    conn.commit()
    domain_id = cur.lastrowid
    if domain_id == 0:
        row = conn.execute("SELECT id FROM domains WHERE domain = ?",
                           (domain,)).fetchone()
        domain_id = row["id"]
    conn.close()
    return domain_id


def list_domains(path=None):
    conn = get_db(path)
    rows = conn.execute("SELECT * FROM domains ORDER BY id").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_domain(domain_id, path=None):
    conn = get_db(path)
    row = conn.execute("SELECT * FROM domains WHERE id = ?",
                       (domain_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def get_domain_by_name(domain, path=None):
    conn = get_db(path)
    row = conn.execute("SELECT * FROM domains WHERE domain = ?",
                       (domain,)).fetchone()
    conn.close()
    return dict(row) if row else None


def save_check(domain_id, result, path=None):
    conn = get_db(path)
    cur = conn.execute(
        """INSERT INTO checks (domain_id, checked_at, dns_ok, dns_ips,
               dns_error, ssl_expiry, ssl_days_left, ssl_status, ssl_issuer,
               ssl_error, domain_expiry, domain_days_left, domain_status,
               alerts)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (domain_id, result["checked_at"], int(result["dns_ok"]),
         ",".join(result["dns_ips"]), result["dns_error"],
         result["ssl_expiry"], result["ssl_days_left"], result["ssl_status"],
         result["ssl_issuer"], result["ssl_error"],
         result["domain_expiry"], result["domain_days_left"],
         result["domain_status"], "\n".join(result["alerts"])),
    )
    check_id = cur.lastrowid
    conn.commit()
    conn.close()
    return check_id


def last_check(domain_id, path=None):
    conn = get_db(path)
    row = conn.execute(
        "SELECT * FROM checks WHERE domain_id = ? ORDER BY id DESC LIMIT 1",
        (domain_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def list_checks(domain_id, limit=50, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT * FROM checks WHERE domain_id = ? ORDER BY id DESC LIMIT ?",
        (domain_id, limit)).fetchall()
    conn.close()
    return [dict(r) for r in rows]

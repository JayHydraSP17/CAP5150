#!/usr/bin/env python3
import os
import re
import sqlite3

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

# Mock copies of the two EBS tables, using the columns hunt.sql reads
TEMPLATE_COLS = ["template_code", "application_short_name", "template_type_code",
                 "creation_date", "created_by", "last_update_date"]
LOB_COLS = ["lob_code", "lob_type", "file_name", "creation_date", "last_update_date"]

# Attacker templates stored during the exploitation window
TEMPLATES_ATTACK = [
    ("TMP4142434445", "XDO", "XSL-TEXT", "2025-08-09", "0", "2025-08-09"),
    ("DEF0102030405", "XDO", "XSL-TEXT", "2025-08-14", "0", "2025-08-14"),
]
LOBS_ATTACK = [
    ("TMP4142434445", "TEMPLATE_SOURCE", "TMP4142434445.xsl", "2025-08-09", "2025-08-09"),
    ("DEF0102030405", "TEMPLATE_SOURCE", "DEF0102030405.xsl", "2025-08-14", "2025-08-14"),
]

# Normal templates, including near-misses
TEMPLATES_BENIGN = [
    ("XXAP_INVOICE", "SQLAP", "RTF", "2023-03-02", "1013", "2024-11-20"),
    ("XXPO_ORDER", "PO", "RTF", "2024-06-11", "1013", "2024-06-11"),
    ("XXTMP_REPORT", "XXCUST", "RTF", "2024-09-30", "1022", "2024-09-30"),   # contains TMP, but not at the start
    ("XXAR_STATEMENT", "AR", "RTF", "2025-08-20", "1013", "2025-08-20"),   # legitimate template created during the window
]
LOBS_BENIGN = [
    ("XXAP_INVOICE", "TEMPLATE_SOURCE", "XXAP_INVOICE.rtf", "2023-03-02", "2024-11-20"),
    ("XXPO_ORDER", "TEMPLATE_SOURCE", "XXPO_ORDER.rtf", "2024-06-11", "2024-06-11"),
    ("XXTMP_REPORT", "TEMPLATE_SOURCE", "XXTMP_REPORT.rtf", "2024-09-30", "2024-09-30"),
    ("XXAR_STATEMENT", "TEMPLATE_SOURCE", "XXAR_STATEMENT.rtf", "2025-08-20", "2025-08-20"),
]


# Load the mock tables into an in-memory SQLite database
def make_db(templates, lobs):
    db = sqlite3.connect(":memory:")
    db.execute("PRAGMA case_sensitive_like = ON")
    db.execute("CREATE TABLE xdo_templates_b (" + ", ".join(f"{c} TEXT" for c in TEMPLATE_COLS) + ")")
    db.execute("CREATE TABLE xdo_lobs (" + ", ".join(f"{c} TEXT" for c in LOB_COLS) + ")")
    db.executemany(f"INSERT INTO xdo_templates_b VALUES ({','.join('?' * len(TEMPLATE_COLS))})", templates)
    db.executemany(f"INSERT INTO xdo_lobs VALUES ({','.join('?' * len(LOB_COLS))})", lobs)
    return db


# Split hunt.sql into its three queries and adapt Oracle date literals for SQLite
def load_queries():
    text = open(os.path.join(ROOT, "sql", "hunt.sql")).read()
    text = "\n".join(l for l in text.splitlines() if not l.strip().startswith("--"))
    text = re.sub(r"DATE\s+'", "'", text)
    return [q.strip() for q in text.split(";") if q.strip()]


# Run each query on the attack and benign tables and print hits and false positives
def main():
    names = ["Q1 templates TMP/DEF", "Q2 stored content TMP/DEF", "Q3 window triage list"]
    targets = [len(TEMPLATES_ATTACK), len(LOBS_ATTACK), len(TEMPLATES_ATTACK)]
    print(f"{'Query':28} {'Attack hits':>12} {'Benign rows':>12}")
    print("-" * 54)
    for name, target, sql in zip(names, targets, load_queries()):
        hits = len(make_db(TEMPLATES_ATTACK, LOBS_ATTACK).execute(sql).fetchall())
        fps = len(make_db(TEMPLATES_BENIGN, LOBS_BENIGN).execute(sql).fetchall())
        print(f"{name:28} {hits:>5}/{target:<6} {fps:>5}/{len(TEMPLATES_BENIGN):<6}")
    print("-" * 54)
    print("Q3 is a triage list for an analyst, so benign rows there are expected.")


if __name__ == "__main__":
    main()

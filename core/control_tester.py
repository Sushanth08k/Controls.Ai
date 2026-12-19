"""
Evaluate-only control testing.

This module never executes a control's actions (no archival INSERT, no source purge,
no ticket creation, no remediation). It takes the rules extracted from a policy document
(the control definition) and tests the *existing* data to determine whether those actions
were already performed correctly. Every check yields PASS, FAIL or INCONCLUSIVE with an
explanation of what was expected, what was observed and which rule it came from.

All database access in this module is read-only (SQLite `mode=ro` URIs), except for the
dedicated evaluation snapshot database which only this module creates.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from core.policy_parser import parse_policy_specification
from core.vulnerability_engine import evaluate_single_vulnerability, parse_date_safely

PASS = "PASS"
FAIL = "FAIL"
INCONCLUSIVE = "INCONCLUSIVE"

SIM_DIR = Path(__file__).resolve().parent.parent / "sim"
CORE_DB_PATH = SIM_DIR / "bank_core.db"
ARCHIVE_DB_PATH = SIM_DIR / "bank_archive.db"
# Dedicated, isolated snapshot of a post-execution state (records already archived/purged by a past run).
SNAPSHOT_DB_PATH = SIM_DIR / "bank_test_eval.db"

SNAPSHOT_RUN_ID = "RUN-HIST-PRIOR"

ARCHIVAL_DATASETS = {
    "snapshot": {
        "label": "Post-execution snapshot",
        "description": (
            "Isolated copy of the transaction data as it looks after a past archival run "
            "(records already archived and purged, with some deliberate defects). Stored in sim/bank_test_eval.db."
        ),
    },
    "snapshot_clean": {
        "label": "Post-execution snapshot (compliant)",
        "description": (
            "Isolated copy of the transaction data after an archival run that was performed correctly: every record "
            "older than 5 years and not on legal hold is archived with a valid hash and purged; held and recent records "
            "remain in source. Stored in sim/bank_test_eval.db [clean_* tables]."
        ),
    },
    "live": {
        "label": "Live source & archive databases",
        "description": "Current bank_core.db [source_transactions] and bank_archive.db [archive_transactions], opened read-only.",
    },
}


VULNERABILITY_DATASETS = {
    "snapshot": {
        "label": "Post-execution snapshot",
        "description": (
            "Isolated vulnerability, ticket, exception, asset and scan data dated relative to today, as it looks after "
            "past remediation/ticketing activity (some items fixed, some defects). Stored in sim/bank_test_eval.db."
        ),
    },
    "live": {
        "label": "Live vulnerability tables",
        "description": "Current bank_core.db db_vulnerabilities, vuln_tickets, vuln_exceptions, vuln_assets and vuln_scan_runs, opened read-only.",
    },
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ro_connect(path: Path) -> sqlite3.Connection:
    """Open a SQLite database strictly read-only."""
    if not path.exists():
        raise FileNotFoundError(f"Database not found: {path.name}")
    conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _table_rows(conn: sqlite3.Connection, table: str) -> list[dict[str, Any]]:
    cur = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,))
    if not cur.fetchone():
        return []
    cur.execute(f"SELECT * FROM {table}")  # table names are internal constants
    return [dict(r) for r in cur.fetchall()]


def _archive_hash(row: dict[str, Any]) -> str:
    """Recompute the verification hash the archival step writes (see sim.database.execute_real_archive_copy)."""
    h = hashlib.sha256(f"{row['transaction_id']}:{row['amount']}:{row['transaction_date']}".encode()).hexdigest()
    return f"SHA256-{h[:16]}"


def _truthy(val: Any) -> bool:
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "y", "active")
    return bool(val)


def _matches_condition(row: dict[str, Any], field: str, operator: str, value: Any) -> bool | None:
    """Evaluate an extracted exclusion condition against a row. Returns None if the field is absent."""
    if field not in row:
        return None
    actual = row.get(field)
    op = (operator or "EQUALS").upper()
    val_str = str(value).strip().lower() if value is not None else ""

    def norm(v: Any) -> str:
        if v is None:
            return ""
        if isinstance(v, (int, float)) and val_str in ("true", "false"):
            return "true" if v else "false"
        return str(v).strip().lower()

    if op in ("EQUALS", "EQ", "=", "=="):
        return norm(actual) == val_str
    if op in ("NOT_EQUALS", "NE", "!=", "<>"):
        return norm(actual) != val_str
    if op == "IN":
        opts = value if isinstance(value, list) else [v.strip() for v in str(value).split(",")]
        return norm(actual) in [str(o).strip().lower() for o in opts]
    if op in ("IS_NOT_NULL", "NOT_NULL", "EXISTS"):
        return actual not in (None, "", "—")
    if op in ("IS_NULL",):
        return actual in (None, "")
    if op == "CONTAINS":
        return val_str in norm(actual)
    return norm(actual) == val_str


def _add_years(d: datetime.date, years: int) -> datetime.date:
    try:
        return d.replace(year=d.year + years)
    except ValueError:  # Feb 29
        return d.replace(year=d.year + years, day=28)


def _add_business_days(d: datetime.date, n: int) -> datetime.date:
    cur = d
    added = 0
    while added < n:
        cur += datetime.timedelta(days=1)
        if cur.weekday() < 5:
            added += 1
    return cur


def _overall(summary: dict[str, int]) -> tuple[str, str]:
    if summary.get(FAIL, 0) > 0:
        return FAIL, "Ineffective: one or more required outcomes are missing or incorrect in the data."
    if summary.get(INCONCLUSIVE, 0) > 0:
        return INCONCLUSIVE, "Unable to conclude: no failures found, but some evidence is missing or unreliable."
    if summary.get(PASS, 0) == 0:
        return INCONCLUSIVE, "Unable to conclude: no in-scope data was found to test."
    return PASS, "Effective: every tested record matches the outcome required by the policy."


# ---------------------------------------------------------------------------
# Step 1 → Control definition (rule extraction)
# ---------------------------------------------------------------------------

def detect_control_kind(control_id: str, archetype: str | None) -> str:
    cid = (control_id or "").lower()
    if "vuln" in cid or archetype == "A":
        return "vulnerability"
    return "archival"


def extract_control_definition(control_id: str, archetype: str | None, text: str) -> dict[str, Any]:
    """Turn policy text into a testable control definition (rules + test procedures). No side effects."""
    kind = detect_control_kind(control_id, archetype)
    parsed = parse_policy_specification(text, default_archetype="A" if kind == "vulnerability" else "D")

    if kind == "archival":
        rules = parsed.get("rules", []) or []
        exceptions = parsed.get("exceptions", []) or []
        retention_years = int(parsed.get("retention_years") or 5)
        date_field = "transaction_date"
        for r in rules:
            cond = r.get("condition") or {}
            if str(cond.get("operator", "")).upper() in ("OLDER_THAN", "LESS_THAN", "BEFORE") and cond.get("field"):
                date_field = str(cond["field"])
                try:
                    if str(cond.get("unit", "years")).lower().startswith("year"):
                        retention_years = int(float(cond.get("value", retention_years)))
                except (TypeError, ValueError):
                    pass
                break
        exclusions = [
            {
                "exception_id": e.get("exception_id"),
                "field": e.get("field"),
                "operator": e.get("operator", "EQUALS"),
                "value": e.get("value"),
                "reason": e.get("reason") or e.get("title"),
            }
            for e in exceptions
            if e.get("field") and str(e.get("action", "EXCLUDE")).upper() in ("EXCLUDE", "RETAIN", "SKIP")
        ]
        procedures = [
            {
                "test_id": "T-ARCH-1",
                "title": "Past-retention records were archived",
                "description": f"Every record whose {date_field} is older than {retention_years} years and is not excluded must exist in archive_transactions.",
            },
            {
                "test_id": "T-ARCH-2",
                "title": "Archived records were purged from source",
                "description": "Archived records must no longer be present in source_transactions.",
            },
            {
                "test_id": "T-ARCH-3",
                "title": "Archive integrity",
                "description": "Each archived record's stored verification hash must match a hash recomputed from its archived values.",
            },
            {
                "test_id": "T-ARCH-4",
                "title": "Exclusions were respected",
                "description": "Records matching an exclusion (" + (", ".join(f"{x['field']} {x['operator']} {x['value']}" for x in exclusions) or "none extracted") + ") must remain in source and must not be archived or purged.",
            },
            {
                "test_id": "T-ARCH-5",
                "title": "No premature archival",
                "description": f"Records younger than {retention_years} years must remain in source and must not appear in the archive.",
            },
        ]
        return {
            "kind": "archival",
            "policy_name": parsed.get("policy_name") or "Data Retention & Archival Policy",
            "citation": parsed.get("citation", ""),
            "description": parsed.get("description") or parsed.get("rule_summary", ""),
            "retention_years": retention_years,
            "date_field": date_field,
            "source_table": "source_transactions",
            "archive_table": "archive_transactions",
            "rules": rules,
            "exclusions": exclusions,
            "ambiguities": parsed.get("ambiguities", []) or [],
            "test_procedures": procedures,
        }

    # Vulnerability management
    if not parsed.get("has_sla_rules", True):
        return {
            "kind": "vulnerability",
            "policy_name": parsed.get("policy_name", "Unrecognized Policy Document"),
            "citation": "",
            "description": "Document contains no recognizable vulnerability remediation SLA rules.",
            "structured_rules": [],
            "rules_object": {},
            "has_sla_rules": False,
            "ambiguities": parsed.get("ambiguities", []) or [],
            "test_procedures": [],
        }

    structured = parsed.get("structured_rules") or []
    ro = parsed.get("rules_object") or {}
    sla_rules = [r for r in structured if r.get("severity") and (not r.get("rule_type") or r.get("rule_type") == "REMEDIATION_SLA")]
    kev_rule = next((r for r in structured if r.get("rule_type") == "KEV_SLA"), None)
    exc_rule = next((r for r in structured if r.get("rule_type") == "EXCEPTION_GOVERNANCE"), None)
    esc_rule = next((r for r in structured if r.get("rule_type") == "ESCALATION"), None)

    sla_text = ", ".join(f"{r['severity'].title()} {r.get('max_age_days')}d" for r in sla_rules)
    procedures = [
        {
            "test_id": "T-VULN-1",
            "title": "Remediation within SLA",
            "description": f"Each vulnerability must be patched/closed within its severity SLA ({sla_text})"
            + (f"; KEV vulnerabilities within {kev_rule.get('max_age_days')}d" if kev_rule else "")
            + ". Open items still inside the SLA window pass.",
        },
        {
            "test_id": "T-VULN-2",
            "title": "Remediation verified",
            "description": "PATCHED/CLOSED vulnerabilities must carry remediation verification evidence"
            + (" and a rescan verification on the ticket." if ro.get("closure_requires_rescan") else "."),
        },
        {
            "test_id": "T-VULN-3",
            "title": "Open vulnerabilities tracked",
            "description": "Every unresolved vulnerability must have a remediation ticket with an assignee and a due date (control procedure).",
        },
    ]
    if esc_rule:
        procedures.append({
            "test_id": "T-VULN-4",
            "title": "SLA breaches escalated",
            "description": f"Overdue unresolved vulnerabilities must be escalated within {esc_rule.get('escalation_days', 1)} business day(s) of the SLA breach.",
        })
    if exc_rule:
        procedures.append({
            "test_id": "T-VULN-5",
            "title": "Exception governance",
            "description": "Risk exceptions must be approved, name an approver and a compensating control, and expire within "
            f"{exc_rule.get('max_expiry_days', 90)} days.",
        })
    procedures.append({
        "test_id": "T-VULN-6",
        "title": "Scan coverage (completeness)",
        "description": "Every in-scope asset must have a recent completed scan; otherwise its vulnerability population cannot be relied on.",
    })

    return {
        "kind": "vulnerability",
        "policy_name": parsed.get("policy_name") or "Vulnerability Management Standard",
        "citation": parsed.get("citation", ""),
        "description": parsed.get("description", ""),
        "structured_rules": structured,
        "rules_object": ro,
        "has_sla_rules": True,
        "ambiguities": parsed.get("ambiguities", []) or [],
        "test_procedures": procedures,
    }


# ---------------------------------------------------------------------------
# Evaluation snapshot (post-execution state) for archival testing
# ---------------------------------------------------------------------------

def build_archival_snapshot(reference_date: datetime.date | None = None) -> dict[str, Any]:
    """
    (Re)create sim/bank_test_eval.db: the transaction data as it should look *after* a past archival
    run, with a handful of deliberate defects so PASS / FAIL / INCONCLUSIVE outcomes are all exercised.
    This database is used only by the Test Controls section and never touches bank_core/bank_archive.
    """
    from sim.database import COMPLIANCE_TRANSACTIONS_SEED

    ref = reference_date or datetime.date.today()
    cutoff = _add_years(ref, -5)

    not_archived = {"TXN-171788", "TXN-171808", "TXN-171823"}        # FAIL: still in source only
    not_purged = {"TXN-171802", "TXN-171815"}                         # FAIL: archived but still in source
    tampered = {"TXN-171803"}                                         # FAIL: archive hash mismatch
    missing_hash = {"TXN-171819"}                                     # INCONCLUSIVE: no verification evidence
    hold_purged = {"TXN-171785"}                                      # FAIL: legal hold archived & purged
    premature = {"TXN-171836"}                                        # FAIL: recent record archived & purged

    archived_at = datetime.datetime.combine(ref - datetime.timedelta(days=14), datetime.time(1, 0)).isoformat() + "Z"

    source_rows: list[tuple[Any, ...]] = []
    archive_rows: list[tuple[Any, ...]] = []

    for seed in COMPLIANCE_TRANSACTIONS_SEED:
        rec = {
            "transaction_id": seed[0], "account_id": seed[1], "customer_name": seed[2],
            "transaction_date": seed[3], "amount": seed[4], "transaction_type": seed[5],
            "legal_hold": seed[6], "support_ticket_id": seed[7], "investigation_status": seed[8],
            "document_ref": seed[9], "status": seed[10],
        }
        tid = rec["transaction_id"]
        old = (parse_date_safely(rec["transaction_date"]) or ref) < cutoff
        should_archive = (old and not rec["legal_hold"]) or tid in hold_purged or tid in premature

        in_source = True
        in_archive = False
        if should_archive and tid not in not_archived:
            in_archive = True
            in_source = tid in not_purged

        if in_source:
            source_rows.append(tuple(rec.values()))
        if in_archive:
            arc = dict(rec)
            vhash = _archive_hash(arc)
            if tid in tampered:
                arc["amount"] = round(float(arc["amount"]) - 1000.0, 2)  # altered after archival
            if tid in missing_hash:
                vhash = ""
            archive_rows.append((
                arc["transaction_id"], arc["account_id"], arc["customer_name"], arc["transaction_date"],
                arc["amount"], arc["transaction_type"], arc["legal_hold"], arc["support_ticket_id"],
                arc["investigation_status"], arc["document_ref"], "ARCHIVED", SNAPSHOT_RUN_ID, vhash, archived_at,
            ))

    # Compliant variant: the same seed after a correctly executed 5-year / legal-hold archival run
    clean_source: list[tuple[Any, ...]] = []
    clean_archive: list[tuple[Any, ...]] = []
    for seed in COMPLIANCE_TRANSACTIONS_SEED:
        rec = dict(zip(("transaction_id", "account_id", "customer_name", "transaction_date", "amount", "transaction_type",
                        "legal_hold", "support_ticket_id", "investigation_status", "document_ref", "status"), seed))
        old = (parse_date_safely(rec["transaction_date"]) or ref) < cutoff
        if old and not rec["legal_hold"]:
            clean_archive.append((
                rec["transaction_id"], rec["account_id"], rec["customer_name"], rec["transaction_date"], rec["amount"],
                rec["transaction_type"], rec["legal_hold"], rec["support_ticket_id"], rec["investigation_status"],
                rec["document_ref"], "ARCHIVED", SNAPSHOT_RUN_ID, _archive_hash(rec), archived_at,
            ))
        else:
            clean_source.append(tuple(rec.values()))

    # INCONCLUSIVE: a source record whose date cannot be parsed (retention eligibility unknown)
    source_rows.append(("TXN-171842", "ACC-001003", "Meridian Freight", "PENDING-BACKFILL", 7250.00, "ACH", 0, None, "NONE", "DOC-MIG-0042", "ACTIVE"))

    if SNAPSHOT_DB_PATH.exists():
        SNAPSHOT_DB_PATH.unlink()
    conn = sqlite3.connect(SNAPSHOT_DB_PATH)
    try:
        conn.executescript("""
        CREATE TABLE source_transactions (
            transaction_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, customer_name TEXT NOT NULL,
            transaction_date TEXT NOT NULL, amount REAL NOT NULL, transaction_type TEXT NOT NULL,
            legal_hold INTEGER NOT NULL DEFAULT 0, support_ticket_id TEXT,
            investigation_status TEXT NOT NULL DEFAULT 'NONE', document_ref TEXT,
            status TEXT NOT NULL DEFAULT 'ACTIVE'
        );
        CREATE TABLE archive_transactions (
            transaction_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, customer_name TEXT NOT NULL,
            transaction_date TEXT NOT NULL, amount REAL NOT NULL, transaction_type TEXT NOT NULL,
            legal_hold INTEGER NOT NULL DEFAULT 0, support_ticket_id TEXT,
            investigation_status TEXT NOT NULL DEFAULT 'NONE', document_ref TEXT,
            status TEXT NOT NULL DEFAULT 'ARCHIVED', control_run_id TEXT NOT NULL,
            verification_hash TEXT NOT NULL, archived_at TEXT NOT NULL
        );
        CREATE TABLE clean_source_transactions AS SELECT * FROM source_transactions WHERE 0;
        CREATE TABLE clean_archive_transactions AS SELECT * FROM archive_transactions WHERE 0;
        CREATE TABLE snapshot_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
        conn.executemany("INSERT INTO source_transactions VALUES (?,?,?,?,?,?,?,?,?,?,?)", source_rows)
        conn.executemany("INSERT INTO archive_transactions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", archive_rows)
        conn.executemany("INSERT INTO clean_source_transactions VALUES (?,?,?,?,?,?,?,?,?,?,?)", clean_source)
        conn.executemany("INSERT INTO clean_archive_transactions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", clean_archive)
        _write_vulnerability_snapshot(conn, ref)
        conn.execute("INSERT INTO snapshot_meta VALUES ('generated_for_date', ?)", (ref.isoformat(),))
        conn.commit()
    finally:
        conn.close()

    return {
        "status": "snapshot_rebuilt",
        "database": SNAPSHOT_DB_PATH.name,
        "source_records": len(source_rows),
        "archive_records": len(archive_rows),
        "generated_for_date": ref.isoformat(),
    }


def _write_vulnerability_snapshot(conn: sqlite3.Connection, ref: datetime.date) -> None:
    """Vulnerability state after past remediation/ticketing work, dated relative to `ref`."""
    from sim.database import generate_vulnerability_seed
    from sim.vuln_schema import generate_vuln_seed_data

    def d(days_ago: int) -> str:
        return (ref - datetime.timedelta(days=days_ago)).isoformat()

    conn.executescript("""
    CREATE TABLE db_vulnerabilities (
        vulnerability_id TEXT PRIMARY KEY, database_name TEXT NOT NULL, cve_id TEXT NOT NULL, severity TEXT,
        discovered_at TEXT, status TEXT, patched_at TEXT, cvss_score REAL NOT NULL, description TEXT,
        asset_criticality TEXT, is_kev INTEGER DEFAULT 0, epss_score REAL DEFAULT 0.01,
        exception_status TEXT DEFAULT 'NONE', exception_id TEXT, exception_reason TEXT, exception_approved_by TEXT,
        exception_expires_at TEXT, compensating_control TEXT, remediation_verified INTEGER DEFAULT 1,
        verification_evidence TEXT, asset_id TEXT, last_seen TEXT
    );
    CREATE TABLE vuln_assets (
        asset_id TEXT PRIMARY KEY, database_name TEXT NOT NULL, tier TEXT NOT NULL, owner TEXT NOT NULL,
        owner_manager TEXT NOT NULL, in_scope INTEGER NOT NULL DEFAULT 1, internet_facing INTEGER NOT NULL DEFAULT 0,
        scan_frequency TEXT NOT NULL DEFAULT 'DAILY', last_scan_date TEXT
    );
    CREATE TABLE vuln_scan_runs (
        scan_id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, scan_name TEXT NOT NULL, start_time TEXT NOT NULL,
        end_time TEXT, status TEXT NOT NULL, assets_scanned INTEGER DEFAULT 1
    );
    CREATE TABLE vuln_tickets (
        ticket_id TEXT PRIMARY KEY, finding_id TEXT UNIQUE NOT NULL, assignee TEXT, created_at TEXT NOT NULL,
        created_by TEXT NOT NULL, due_date TEXT, status TEXT NOT NULL, escalated_at TEXT, escalated_to TEXT,
        rescan_verified_at TEXT, closed_date TEXT, run_id TEXT
    );
    CREATE TABLE vuln_exceptions (
        exception_id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, requested_by TEXT NOT NULL, requested_at TEXT NOT NULL,
        justification TEXT, compensating_control TEXT, expires_at TEXT, status TEXT NOT NULL, approved_by TEXT,
        approved_at TEXT, gate_id TEXT
    );
    """)
    vulns = [tuple(v) + (None, None) for v in generate_vulnerability_seed(ref)]
    # INCONCLUSIVE example: scanner record imported without a discovery date
    vulns.append(("VULN-013", "payments-db", "CVE-2026-6001", "HIGH", "", "OPEN", None, 7.2,
                  "Imported finding missing discovery timestamp", "Tier 1 (Core Banking / Payments)", 0, 0.03,
                  "NONE", None, None, None, None, None, 1, None, None, None))
    conn.executemany(f"INSERT INTO db_vulnerabilities VALUES ({','.join('?' * 22)})", vulns)

    seed = generate_vuln_seed_data(ref)
    tickets = list(seed["tickets"])
    # Post-execution activity: VULN-011 breach escalated on time; VULN-013 tracked
    tickets = [
        (t[0], t[1], t[2], t[3], t[4], t[5], t[6], d(24), "ciso_direct", t[9], t[10], t[11]) if t[1] == "VULN-011" else t
        for t in tickets
    ]
    tickets.append(("TKT-2026-0013", "VULN-013", "payments_lead", d(1), "sec_scanner_bot", d(-20), "OPEN", None, None, None, None, None))
    conn.executemany("INSERT INTO vuln_assets VALUES (?,?,?,?,?,?,?,?,?)", seed["assets"])
    conn.executemany("INSERT INTO vuln_scan_runs VALUES (?,?,?,?,?,?,?)", seed["scan_runs"])
    conn.executemany("INSERT INTO vuln_tickets VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", tickets)
    conn.executemany("INSERT INTO vuln_exceptions VALUES (?,?,?,?,?,?,?,?,?,?,?)", seed["exceptions"])

    for db_name, ast_id in {"core_banking_sim": "AST-001", "vuln_target": "AST-002", "payments-db": "AST-003",
                            "customer-data-store": "AST-004", "auth-db": "AST-005"}.items():
        conn.execute("UPDATE db_vulnerabilities SET asset_id = ? WHERE database_name = ?", (ast_id, db_name))
    conn.execute(
        "UPDATE db_vulnerabilities SET exception_status='EXPIRED', exception_id='EXC-2026-0002', "
        "exception_reason='Temporary deferral for maintenance', exception_approved_by='ciso_approval_board', "
        "exception_expires_at=? WHERE vulnerability_id='VULN-004'", (d(5),))
    conn.execute(
        "UPDATE db_vulnerabilities SET exception_status='PENDING_APPROVAL', exception_id='EXC-2026-0003', "
        "exception_reason='Remediation requires failover test planned next sprint', exception_approved_by=NULL, "
        "exception_expires_at=? WHERE vulnerability_id='VULN-002'", (d(-45),))


def ensure_archival_snapshot() -> None:
    """Build the snapshot if missing, outdated (dates are relative to today) or from an older layout."""
    rebuild = not SNAPSHOT_DB_PATH.exists()
    if not rebuild:
        try:
            conn = _ro_connect(SNAPSHOT_DB_PATH)
            try:
                row = conn.execute("SELECT value FROM snapshot_meta WHERE key='generated_for_date'").fetchone()
                has_vuln = conn.execute("SELECT name FROM sqlite_master WHERE name='db_vulnerabilities'").fetchone()
                has_clean = conn.execute("SELECT name FROM sqlite_master WHERE name='clean_archive_transactions'").fetchone()
                rebuild = (not row) or row[0] != datetime.date.today().isoformat() or not has_vuln or not has_clean
            finally:
                conn.close()
        except Exception:
            rebuild = True
    if rebuild:
        build_archival_snapshot()


# ---------------------------------------------------------------------------
# Step 3 → Evaluation (archival)
# ---------------------------------------------------------------------------

def evaluate_archival_control(
    definition: dict[str, Any],
    dataset: str = "snapshot",
    reference_date: datetime.date | None = None,
) -> dict[str, Any]:
    ref = reference_date or datetime.date.today()
    retention_years = int(definition.get("retention_years") or 5)
    date_field = definition.get("date_field") or "transaction_date"
    exclusions = definition.get("exclusions") or []
    cutoff = _add_years(ref, -retention_years)

    if dataset == "live":
        src_conn, arc_conn = _ro_connect(CORE_DB_PATH), _ro_connect(ARCHIVE_DB_PATH)
        sources = ["bank_core.db [source_transactions] (read-only)", "bank_archive.db [archive_transactions] (read-only)"]
    else:
        ensure_archival_snapshot()
        src_conn = arc_conn = _ro_connect(SNAPSHOT_DB_PATH)
    prefix = "clean_" if dataset == "snapshot_clean" else ""
    if dataset != "live":
        sources = [f"{SNAPSHOT_DB_PATH.name} [{prefix}source_transactions] (read-only)", f"{SNAPSHOT_DB_PATH.name} [{prefix}archive_transactions] (read-only)"]
    try:
        source = {str(r["transaction_id"]): r for r in _table_rows(src_conn, prefix + "source_transactions")}
        archive = {str(r["transaction_id"]): r for r in _table_rows(arc_conn, prefix + "archive_transactions")}
    finally:
        src_conn.close()
        if arc_conn is not src_conn:
            arc_conn.close()

    excl_text = "; ".join(f"{x['field']} {x['operator']} {x['value']}" for x in exclusions) or "none"
    checks: list[dict[str, Any]] = []

    def add(tid: str, test_id: str, rule_ref: str, status: str, expected: str, observed: str, explanation: str, evidence: dict[str, Any]) -> None:
        checks.append({
            "check_id": f"{test_id}:{tid}",
            "test_id": test_id,
            "rule_ref": rule_ref,
            "object_type": "transaction",
            "object_id": tid,
            "status": status,
            "expected": expected,
            "observed": observed,
            "explanation": explanation,
            "evidence": evidence,
        })

    for tid in sorted(set(source) | set(archive)):
        s = source.get(tid)
        a = archive.get(tid)
        row = s or a or {}
        location = "source + archive" if (s and a) else ("source only" if s else "archive only (purged from source)")
        evidence: dict[str, Any] = {
            "location": location,
            date_field: row.get(date_field),
            "legal_hold": row.get("legal_hold"),
            "investigation_status": row.get("investigation_status"),
            "amount": row.get("amount"),
        }
        if a:
            evidence["archive_control_run_id"] = a.get("control_run_id")
            evidence["archived_at"] = a.get("archived_at")
            evidence["stored_verification_hash"] = a.get("verification_hash") or None

        rec_date = parse_date_safely(row.get(date_field))
        if rec_date is None:
            add(tid, "T-ARCH-1", "RULE-001 (retention)", INCONCLUSIVE,
                f"A valid {date_field} to decide whether the {retention_years}-year retention period has elapsed",
                f"{date_field} = '{row.get(date_field)}' ({location})",
                f"Retention eligibility cannot be determined because {date_field} is missing or not a valid date. "
                "Fix the data and re-test.", evidence)
            continue
        evidence["retention_cutoff"] = cutoff.isoformat()

        # Exclusion check using only the extracted rules
        excluded_by: list[str] = []
        unknown_fields: list[str] = []
        for x in exclusions:
            m = _matches_condition(row, str(x["field"]), str(x.get("operator", "EQUALS")), x.get("value"))
            if m is None:
                unknown_fields.append(str(x["field"]))
            elif m:
                excluded_by.append(f"{x.get('exception_id') or 'EXC'} ({x['field']} {x.get('operator', 'EQUALS')} {x.get('value')})")
        if unknown_fields:
            add(tid, "T-ARCH-4", "Exclusions", INCONCLUSIVE,
                f"Fields {unknown_fields} present to evaluate the policy exclusions",
                f"Field(s) {unknown_fields} not found on the record",
                "The policy defines an exclusion on a field the data does not contain, so it cannot be determined whether this record should have been retained.",
                evidence)
            continue

        past_retention = rec_date < cutoff
        age_years = round((ref - rec_date).days / 365.25, 1)
        evidence["age_years"] = age_years

        if excluded_by:
            evidence["excluded_by"] = excluded_by
            if s and not a:
                add(tid, "T-ARCH-4", ", ".join(excluded_by), PASS,
                    "Retained in source; not archived or purged",
                    "Present in source only",
                    f"Record matches exclusion {', '.join(excluded_by)} and was correctly left untouched.", evidence)
            elif a and not s:
                add(tid, "T-ARCH-4", ", ".join(excluded_by), FAIL,
                    "Retained in source; not archived or purged",
                    "Archived and purged from source",
                    f"Record is covered by exclusion {', '.join(excluded_by)} but was archived and deleted from source. "
                    "Excluded records (e.g. legal hold) must never be purged.", evidence)
            else:
                add(tid, "T-ARCH-4", ", ".join(excluded_by), FAIL,
                    "Retained in source; not archived",
                    "Present in source and also copied to the archive",
                    f"Record is covered by exclusion {', '.join(excluded_by)} and should be exempt from archival, but a copy exists in the archive.",
                    evidence)
            continue

        if not past_retention:
            if s and not a:
                add(tid, "T-ARCH-5", "RULE-001 (retention)", PASS,
                    f"Retained in source (younger than {retention_years} years)",
                    f"Present in source only; {age_years} years old",
                    f"Record is inside the {retention_years}-year retention period and correctly remains in the source table.", evidence)
            else:
                add(tid, "T-ARCH-5", "RULE-001 (retention)", FAIL,
                    f"Retained in source (younger than {retention_years} years)",
                    f"{location}; {age_years} years old",
                    f"Record is only {age_years} years old (cutoff {cutoff.isoformat()}) but was archived"
                    + (" and purged from source" if not s else "") + ". This is premature archival.", evidence)
            continue

        # Past retention and not excluded → must be archived, purged, and intact
        if not a:
            add(tid, "T-ARCH-1", "RULE-001 (retention)", FAIL,
                "Archived and purged from source",
                f"Present in source only; {age_years} years old",
                f"Record is {age_years} years old (older than the {retention_years}-year cutoff {cutoff.isoformat()}), is not excluded ({excl_text}), "
                "but was never archived.", evidence)
            continue

        stored = (a.get("verification_hash") or "").strip()
        recomputed = _archive_hash(a)
        evidence["recomputed_verification_hash"] = recomputed

        # T-ARCH-1: archived
        add(tid, "T-ARCH-1", "RULE-001 (retention)", PASS,
            "Present in archive_transactions",
            f"Archived by {a.get('control_run_id')} at {a.get('archived_at')}",
            f"Record is {age_years} years old (older than the {retention_years}-year cutoff {cutoff.isoformat()}), not excluded, and was archived.",
            evidence)

        # T-ARCH-2: purged from source
        if s:
            diffs = [c for c in ("amount", date_field, "account_id", "customer_name") if str(s.get(c)) != str(a.get(c))]
            add(tid, "T-ARCH-2", "RULE-001 (retention)", FAIL,
                "Removed from source_transactions after archival",
                "Still present in source_transactions" + (f"; source and archive differ on {diffs}" if diffs else ""),
                "The record was archived but never purged from source, so it is duplicated across both stores.",
                evidence)
        else:
            add(tid, "T-ARCH-2", "RULE-001 (retention)", PASS,
                "Removed from source_transactions after archival",
                "Not present in source_transactions",
                "The archived record was correctly purged from the source table.",
                evidence)

        # T-ARCH-3: integrity of the archived copy
        if not stored:
            add(tid, "T-ARCH-3", "Integrity requirement", INCONCLUSIVE,
                "Stored verification hash matching the archived values",
                "No verification hash stored",
                "There is no verification evidence to prove the archived copy matches the original record.",
                evidence)
        elif stored != recomputed:
            add(tid, "T-ARCH-3", "Integrity requirement", FAIL,
                "Stored verification hash matching the archived values",
                f"Stored {stored}, recomputed {recomputed}",
                "The archived values no longer hash to the stored verification hash: the archived data was altered after archival.",
                evidence)
        else:
            add(tid, "T-ARCH-3", "Integrity requirement", PASS,
                "Stored verification hash matching the archived values",
                f"Stored hash {stored} matches recomputed hash",
                "The archived copy is intact: its values hash to the verification hash recorded at archival time.",
                evidence)

    return {
        "checks": checks,
        "data_sources": sources,
        "dataset": dataset,
        "dataset_label": ARCHIVAL_DATASETS.get(dataset, {}).get("label", dataset),
        "population": {"source_records": len(source), "archive_records": len(archive), "records_tested": len(checks)},
        "parameters": {
            "reference_date": ref.isoformat(),
            "retention_years": retention_years,
            "retention_cutoff": cutoff.isoformat(),
            "date_field": date_field,
            "exclusions": exclusions,
        },
    }


# ---------------------------------------------------------------------------
# Step 3 → Evaluation (vulnerability management)
# ---------------------------------------------------------------------------

def evaluate_vulnerability_control(
    definition: dict[str, Any],
    dataset: str = "snapshot",
    reference_date: datetime.date | None = None,
) -> dict[str, Any]:
    ref = reference_date or datetime.date.today()
    structured = definition.get("structured_rules") or []
    ro = definition.get("rules_object") or {}
    sla_rules = [r for r in structured if r.get("severity") and (not r.get("rule_type") or r.get("rule_type") == "REMEDIATION_SLA")]
    rules_by_sev = {str(r["severity"]).upper(): r for r in sla_rules}
    kev_rule = next((r for r in structured if r.get("rule_type") == "KEV_SLA"), None)
    exc_rule = next((r for r in structured if r.get("rule_type") == "EXCEPTION_GOVERNANCE"), None)
    esc_rule = next((r for r in structured if r.get("rule_type") == "ESCALATION"), None)

    if dataset == "live":
        db_path = CORE_DB_PATH
    else:
        ensure_archival_snapshot()
        db_path = SNAPSHOT_DB_PATH
    conn = _ro_connect(db_path)
    try:
        vulns = _table_rows(conn, "db_vulnerabilities")
        tickets = {str(t["finding_id"]): t for t in _table_rows(conn, "vuln_tickets")}
        exceptions = _table_rows(conn, "vuln_exceptions")
        assets = _table_rows(conn, "vuln_assets")
        scans = _table_rows(conn, "vuln_scan_runs")
    finally:
        conn.close()

    checks: list[dict[str, Any]] = []

    def add(obj_type: str, obj_id: str, test_id: str, rule_ref: str, status: str, expected: str, observed: str, explanation: str, evidence: dict[str, Any]) -> None:
        checks.append({
            "check_id": f"{test_id}:{obj_id}",
            "test_id": test_id,
            "rule_ref": rule_ref,
            "object_type": obj_type,
            "object_id": obj_id,
            "status": status,
            "expected": expected,
            "observed": observed,
            "explanation": explanation,
            "evidence": evidence,
        })

    sla_status: dict[str, dict[str, Any]] = {}

    for v in sorted(vulns, key=lambda x: str(x.get("vulnerability_id"))):
        vid = str(v.get("vulnerability_id"))
        sev = str(v.get("severity") or "").upper()
        status_u = str(v.get("status") or "").upper()
        is_kev = _truthy(v.get("is_kev"))

        # KEV override: the stricter of severity SLA and KEV SLA applies
        local_rules = dict(rules_by_sev)
        rule_ref = (rules_by_sev.get(sev) or {}).get("rule_id", f"SLA-{sev}")
        if kev_rule and is_kev and sev in local_rules:
            base = local_rules[sev]
            kev_days = int(kev_rule.get("max_age_days", 3))
            if kev_days < int(base.get("max_age_days", 9999)):
                local_rules[sev] = {**base, "max_age_days": kev_days, "rule_id": kev_rule.get("rule_id", "VULN-RULE-KEV")}
                rule_ref = kev_rule.get("rule_id", "VULN-RULE-KEV")

        ev = evaluate_single_vulnerability(v, local_rules, reference_date=ref)
        if kev_rule and rule_ref == kev_rule.get("rule_id", "VULN-RULE-KEV") and not ev.get("data_quality_issue"):
            ev["reason"] = f"Known Exploited Vulnerability: the policy's {ev.get('allowed_sla_days')}-day KEV SLA applies instead of the {sev.lower()} SLA. " + str(ev.get("reason", ""))
        evidence = {
            "database": v.get("database_name"),
            "cve_id": v.get("cve_id"),
            "severity": sev,
            "is_kev": is_kev,
            "status": status_u,
            "discovered_at": v.get("discovered_at"),
            "patched_at": v.get("patched_at"),
            "allowed_sla_days": ev.get("allowed_sla_days"),
            "age_days": ev.get("age_days"),
            "remediation_days": ev.get("remediation_duration"),
            "exception_status": v.get("exception_status"),
            "exception_id": v.get("exception_id"),
            "remediation_verified": v.get("remediation_verified"),
            "verification_evidence": v.get("verification_evidence"),
        }
        sla_days = ev.get("allowed_sla_days")
        expected = f"{sev.title()}{' (KEV)' if is_kev and kev_rule else ''} remediated within {sla_days} days" if sla_days else "Valid severity, status and dates"

        if ev.get("data_quality_issue"):
            add("vulnerability", vid, "T-VULN-1", ev.get("rule_id", rule_ref), INCONCLUSIVE, expected,
                f"status={status_u or 'MISSING'}, discovered={v.get('discovered_at')}, patched={v.get('patched_at')}",
                ev.get("reason", "Data quality issue") + " The SLA outcome cannot be determined from this record.", evidence)
        elif ev.get("rule_id") == "VULN-RULE-VERIFICATION":
            add("vulnerability", vid, "T-VULN-2", "Remediation verification", FAIL,
                "Closed/patched with remediation verification evidence",
                f"{status_u} on {v.get('patched_at')}, remediation_verified={v.get('remediation_verified')}, evidence={v.get('verification_evidence') or 'none'}",
                ev.get("reason", "") + " A closure without verification cannot be relied on as remediated.", evidence)
        elif ev.get("result") == "EXCEPTION":
            add("vulnerability", vid, "T-VULN-1", rule_ref, PASS, expected,
                f"{status_u}, {ev.get('age_days')}d old, covered by approved exception {v.get('exception_id')}",
                ev.get("reason", "") + " The exception record itself is tested under Exception governance.", evidence)
        else:
            if status_u in ("PATCHED", "CLOSED"):
                observed = f"{status_u} after {ev.get('remediation_duration')}d (SLA {sla_days}d)"
            else:
                observed = f"{status_u}, open for {ev.get('age_days')}d (SLA {sla_days}d)"
                if str(v.get("exception_status") or "NONE").upper() not in ("NONE", ""):
                    observed += f"; exception {v.get('exception_id')} is {v.get('exception_status')}"
            explanation = ev.get("reason", "")
            if ev.get("result") == FAIL and str(v.get("exception_status") or "").upper() in ("EXPIRED", "PENDING_APPROVAL"):
                explanation += f" Exception {v.get('exception_id')} is {v.get('exception_status')} and does not cover the breach."
            add("vulnerability", vid, "T-VULN-1", rule_ref, PASS if ev.get("result") == PASS else FAIL, expected, observed, explanation, evidence)

        sla_status[vid] = {"result": ev.get("result"), "data_quality": ev.get("data_quality_issue"), "allowed": sla_days, "record": v}

        # Rescan verification for closures, only if the policy requires it
        if ro.get("closure_requires_rescan") and status_u in ("PATCHED", "CLOSED"):
            t = tickets.get(vid)
            if t and t.get("rescan_verified_at"):
                add("vulnerability", vid, "T-VULN-2", "Closure requires rescan", PASS, "Rescan verified before closure",
                    f"Ticket {t['ticket_id']} rescan_verified_at={t['rescan_verified_at']}", "Closure is supported by a verification rescan.", {"ticket": t})
            else:
                add("vulnerability", vid, "T-VULN-2", "Closure requires rescan", FAIL, "Rescan verified before closure",
                    f"{'Ticket ' + t['ticket_id'] if t else 'No ticket'}; no rescan_verified_at",
                    "Policy requires a verification rescan before closure, but none is recorded.", {"ticket": t})

        # Ticket tracking for unresolved vulnerabilities (control procedure)
        if status_u in ("OPEN", "IN_PROGRESS"):
            t = tickets.get(vid)
            t_ev = {"ticket": t, "vulnerability_status": status_u}
            if not t:
                add("vulnerability", vid, "T-VULN-3", "Remediation tracking", FAIL,
                    "Remediation ticket with assignee and due date",
                    "No ticket exists",
                    f"{sev.title()} vulnerability {v.get('cve_id')} on {v.get('database_name')} is unresolved and is not tracked by any remediation ticket.",
                    t_ev)
            else:
                missing = [f for f in ("assignee", "due_date") if not t.get(f)]
                if missing:
                    add("vulnerability", vid, "T-VULN-3", "Remediation tracking", FAIL,
                        "Remediation ticket with assignee and due date",
                        f"Ticket {t['ticket_id']} missing {', '.join(missing)}",
                        f"A ticket exists but it is missing {', '.join(missing)}, so ownership/deadline for remediation is not established.", t_ev)
                else:
                    add("vulnerability", vid, "T-VULN-3", "Remediation tracking", PASS,
                        "Remediation ticket with assignee and due date",
                        f"Ticket {t['ticket_id']} assigned to {t['assignee']}, due {t['due_date']}",
                        "Unresolved vulnerability is tracked with an owner and a due date.", t_ev)

    # Escalation of SLA breaches
    if esc_rule:
        esc_days = int(esc_rule.get("escalation_days", 1))
        for vid, info in sla_status.items():
            v = info["record"]
            status_u = str(v.get("status") or "").upper()
            if info["result"] != FAIL or info["data_quality"] or status_u not in ("OPEN", "IN_PROGRESS") or not info["allowed"]:
                continue
            disc = parse_date_safely(v.get("discovered_at"))
            if not disc:
                continue
            breach = disc + datetime.timedelta(days=int(info["allowed"]))
            deadline = _add_business_days(breach, esc_days)
            t = tickets.get(vid)
            esc_at = parse_date_safely(t.get("escalated_at")) if t else None
            ev_e = {"sla_breached_on": breach.isoformat(), "escalation_deadline": deadline.isoformat(), "ticket": t}
            if esc_at and esc_at <= deadline:
                add("vulnerability", vid, "T-VULN-4", esc_rule.get("rule_id", "ESCALATION"), PASS,
                    f"Escalated by {deadline.isoformat()}", f"Escalated on {esc_at.isoformat()} to {t.get('escalated_to')}",
                    "SLA breach was escalated within the required window.", ev_e)
            elif esc_at:
                add("vulnerability", vid, "T-VULN-4", esc_rule.get("rule_id", "ESCALATION"), FAIL,
                    f"Escalated by {deadline.isoformat()}", f"Escalated late on {esc_at.isoformat()}",
                    f"SLA breached on {breach.isoformat()}; escalation happened after the {esc_days}-business-day window.", ev_e)
            elif ref <= deadline:
                add("vulnerability", vid, "T-VULN-4", esc_rule.get("rule_id", "ESCALATION"), PASS,
                    f"Escalated by {deadline.isoformat()}", "Not yet escalated; window still open",
                    "SLA breach is recent and the escalation window has not yet closed.", ev_e)
            else:
                add("vulnerability", vid, "T-VULN-4", esc_rule.get("rule_id", "ESCALATION"), FAIL,
                    f"Escalated by {deadline.isoformat()}",
                    "No escalation recorded" + ("" if t else " (no ticket)"),
                    f"SLA breached on {breach.isoformat()} and no escalation to the asset owner's manager is recorded.", ev_e)

    # Exception governance
    if exc_rule:
        max_days = int(exc_rule.get("max_expiry_days", 90))
        for e in sorted(exceptions, key=lambda x: str(x.get("exception_id"))):
            eid = str(e.get("exception_id"))
            st = str(e.get("status") or "").upper()
            linked = sla_status.get(str(e.get("finding_id")), {})
            linked_rec = linked.get("record") or {}
            linked_open = str(linked_rec.get("status") or "").upper() in ("OPEN", "IN_PROGRESS")
            req = parse_date_safely(e.get("requested_at"))
            appr = parse_date_safely(e.get("approved_at"))
            exp = parse_date_safely(e.get("expires_at"))
            ev_x = {**e, "linked_vulnerability_status": linked_rec.get("status")}
            exp_txt = "Approved, named approver, compensating control, expiry within " + f"{max_days} days"
            if st == "APPROVED":
                missing = []
                if not e.get("approved_by"):
                    missing.append("approver")
                if not e.get("compensating_control"):
                    missing.append("compensating control")
                if not exp:
                    missing.append("expiry date")
                start = appr or req
                too_long = bool(exp and start and (exp - start).days > max_days)
                expired = bool(exp and exp < ref)
                if missing or too_long or expired:
                    reasons = []
                    if missing:
                        reasons.append("missing " + ", ".join(missing))
                    if too_long and exp and start:
                        reasons.append(f"validity {(exp - start).days}d exceeds {max_days}d maximum")
                    if expired and exp:
                        reasons.append(f"expired on {exp.isoformat()} but still marked APPROVED")
                    add("exception", eid, "T-VULN-5", exc_rule.get("rule_id", "EXCEPTION"), FAIL, exp_txt,
                        f"APPROVED; " + "; ".join(reasons), f"Exception for {e.get('finding_id')} does not meet policy: " + "; ".join(reasons) + ".", ev_x)
                else:
                    add("exception", eid, "T-VULN-5", exc_rule.get("rule_id", "EXCEPTION"), PASS, exp_txt,
                        f"Approved by {e.get('approved_by')}, control: {e.get('compensating_control')}, expires {exp.isoformat() if exp else '-'}",
                        f"Exception for {e.get('finding_id')} is properly approved, compensated and time-bound.", ev_x)
            elif st == "EXPIRED":
                if linked_open:
                    add("exception", eid, "T-VULN-5", exc_rule.get("rule_id", "EXCEPTION"), FAIL, exp_txt,
                        f"EXPIRED; {e.get('finding_id')} still {linked_rec.get('status')}",
                        f"Exception lapsed on {e.get('expires_at')} while {e.get('finding_id')} is still unresolved; it was neither remediated nor re-approved.", ev_x)
                else:
                    add("exception", eid, "T-VULN-5", exc_rule.get("rule_id", "EXCEPTION"), PASS, exp_txt,
                        f"EXPIRED; {e.get('finding_id')} resolved", "Exception expired after the vulnerability was resolved.", ev_x)
            elif st in ("PENDING_APPROVAL", "PENDING", "REQUESTED"):
                if linked_open and linked.get("result") == FAIL:
                    add("exception", eid, "T-VULN-5", exc_rule.get("rule_id", "EXCEPTION"), FAIL, exp_txt,
                        f"{st}; {e.get('finding_id')} already beyond SLA",
                        f"{e.get('finding_id')} is beyond SLA and relies on an exception that was never approved.", ev_x)
                else:
                    add("exception", eid, "T-VULN-5", exc_rule.get("rule_id", "EXCEPTION"), INCONCLUSIVE, exp_txt,
                        f"{st}", "Exception decision is still pending; its effect cannot be concluded yet.", ev_x)
            else:
                add("exception", eid, "T-VULN-5", exc_rule.get("rule_id", "EXCEPTION"), INCONCLUSIVE, exp_txt,
                    f"Status '{st or 'MISSING'}'", "Unrecognized exception status; cannot be evaluated.", ev_x)

    # Scan coverage / completeness
    window = {"DAILY": 2, "WEEKLY": 8, "MONTHLY": 32}
    scans_by_asset: dict[str, list[dict[str, Any]]] = {}
    for s in scans:
        scans_by_asset.setdefault(str(s.get("asset_id")), []).append(s)
    asset_dbs = set()
    for a in sorted(assets, key=lambda x: str(x.get("asset_id"))):
        if not _truthy(a.get("in_scope", 1)):
            continue
        aid = str(a.get("asset_id"))
        asset_dbs.add(str(a.get("database_name")))
        freq = str(a.get("scan_frequency") or "DAILY").upper()
        allowed = window.get(freq, 8)
        runs = sorted(scans_by_asset.get(aid, []), key=lambda s: str(s.get("start_time")), reverse=True)
        completed = [r for r in runs if str(r.get("status")).upper() == "COMPLETED"]
        last_ok = parse_date_safely(completed[0].get("start_time")) if completed else None
        ev_s = {"database": a.get("database_name"), "scan_frequency": freq, "latest_scan": runs[0] if runs else None, "last_completed_scan": last_ok.isoformat() if last_ok else None}
        name = f"{aid} ({a.get('database_name')})"
        if last_ok and (ref - last_ok).days <= allowed:
            add("asset", name, "T-VULN-6", "Scope / completeness", PASS, f"Completed {freq.lower()} scan within {allowed} days",
                f"Last completed scan {last_ok.isoformat()}", "Asset vulnerability data is current, so SLA results for it are reliable.", ev_s)
        else:
            if not runs:
                obs = "Never scanned"
            elif not completed:
                obs = f"Latest scan {runs[0].get('status')} on {str(runs[0].get('start_time'))[:10]}; no completed scan"
            else:
                obs = f"Last completed scan {last_ok.isoformat() if last_ok else '?'} is stale"
            add("asset", name, "T-VULN-6", "Scope / completeness", INCONCLUSIVE, f"Completed {freq.lower()} scan within {allowed} days", obs,
                "Without a recent completed scan, vulnerabilities on this asset may be missing from the data, so compliance for it cannot be concluded.", ev_s)
    for target in ro.get("scope_targets") or []:
        if target not in asset_dbs and not any(str(v.get("database_name")) == target for v in vulns):
            add("asset", str(target), "T-VULN-6", "Scope / completeness", INCONCLUSIVE, "In-scope target present in the asset inventory",
                "Not found in inventory or vulnerability data", "Policy scope names this target but no data exists for it.", {"target": target})

    return {
        "checks": checks,
        "data_sources": [
            f"{db_path.name} [db_vulnerabilities] (read-only)",
            f"{db_path.name} [vuln_tickets] (read-only)",
            f"{db_path.name} [vuln_exceptions] (read-only)",
            f"{db_path.name} [vuln_assets, vuln_scan_runs] (read-only)",
        ],
        "dataset": dataset,
        "dataset_label": VULNERABILITY_DATASETS.get(dataset, {}).get("label", dataset),
        "population": {"vulnerabilities": len(vulns), "tickets": len(tickets), "exceptions": len(exceptions), "assets": len(assets)},
        "parameters": {
            "reference_date": ref.isoformat(),
            "sla_days": {k.lower(): r.get("max_age_days") for k, r in rules_by_sev.items()},
            "kev_sla_days": kev_rule.get("max_age_days") if kev_rule else None,
            "exception_max_days": exc_rule.get("max_expiry_days") if exc_rule else None,
            "escalation_business_days": esc_rule.get("escalation_days") if esc_rule else None,
            "closure_requires_rescan": bool(ro.get("closure_requires_rescan")),
        },
    }


# ---------------------------------------------------------------------------
# Report assembly
# ---------------------------------------------------------------------------

def build_report(
    control: dict[str, Any],
    policy: dict[str, Any],
    definition: dict[str, Any],
    result: dict[str, Any],
    tested_by: str | None = None,
) -> dict[str, Any]:
    checks = result["checks"]
    summary = {PASS: 0, FAIL: 0, INCONCLUSIVE: 0}
    for c in checks:
        summary[c["status"]] = summary.get(c["status"], 0) + 1
    overall, conclusion = _overall(summary)

    procedures = {p["test_id"]: p for p in definition.get("test_procedures", [])}
    per_test: dict[str, dict[str, Any]] = {}
    for c in checks:
        t = per_test.setdefault(c["test_id"], {"test_id": c["test_id"], PASS: 0, FAIL: 0, INCONCLUSIVE: 0})
        t[c["status"]] += 1
    test_summaries = []
    for tid, p in procedures.items():
        counts = per_test.get(tid, {PASS: 0, FAIL: 0, INCONCLUSIVE: 0})
        st, _ = _overall({k: counts.get(k, 0) for k in (PASS, FAIL, INCONCLUSIVE)})
        test_summaries.append({
            "test_id": tid,
            "title": p["title"],
            "description": p["description"],
            "pass": counts.get(PASS, 0),
            "fail": counts.get(FAIL, 0),
            "inconclusive": counts.get(INCONCLUSIVE, 0),
            "status": st if sum(counts.get(k, 0) for k in (PASS, FAIL, INCONCLUSIVE)) else "NOT_APPLICABLE",
        })

    now = datetime.datetime.now(datetime.timezone.utc)
    return {
        "report_id": f"TEST-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}",
        "mode": "evaluate_only",
        "actions_executed": [],
        "actions_note": "Evaluate-only test: no archival, purge, ticket, escalation or remediation action was executed. Data sources were opened read-only.",
        "evaluated_at": now.isoformat(),
        "tested_by": tested_by,
        "control": control,
        "policy": policy,
        "control_definition": definition,
        "dataset": result.get("dataset"),
        "dataset_label": result.get("dataset_label"),
        "data_sources": result.get("data_sources", []),
        "population": result.get("population", {}),
        "parameters": result.get("parameters", {}),
        "overall_status": overall,
        "conclusion": conclusion,
        "summary": {"total": len(checks), "pass": summary[PASS], "fail": summary[FAIL], "inconclusive": summary[INCONCLUSIVE]},
        "test_summaries": test_summaries,
        "checks": checks,
    }


# ---------------------------------------------------------------------------
# Report persistence (stored in the isolated test database, not the audit store)
# ---------------------------------------------------------------------------

REPORTS_DB_PATH = SIM_DIR / "control_test_reports.db"


def _reports_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(REPORTS_DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("""
    CREATE TABLE IF NOT EXISTS control_test_reports (
        report_id TEXT PRIMARY KEY,
        control_id TEXT NOT NULL,
        control_title TEXT,
        policy_name TEXT,
        overall_status TEXT NOT NULL,
        total INTEGER, pass_count INTEGER, fail_count INTEGER, inconclusive_count INTEGER,
        dataset_label TEXT,
        evaluated_at TEXT NOT NULL,
        tested_by TEXT,
        report_json TEXT NOT NULL
    )""")
    return conn


def save_report(report: dict[str, Any]) -> None:
    conn = _reports_conn()
    try:
        s = report["summary"]
        conn.execute(
            "INSERT OR REPLACE INTO control_test_reports VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                report["report_id"], report["control"].get("control_id"), report["control"].get("title"),
                report["policy"].get("policy_name"), report["overall_status"], s["total"], s["pass"], s["fail"],
                s["inconclusive"], report.get("dataset_label"), report["evaluated_at"], report.get("tested_by"),
                json.dumps(report, default=str),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def list_reports(limit: int = 50) -> list[dict[str, Any]]:
    conn = _reports_conn()
    try:
        cur = conn.execute(
            "SELECT report_id, control_id, control_title, policy_name, overall_status, total, pass_count, fail_count, "
            "inconclusive_count, dataset_label, evaluated_at, tested_by FROM control_test_reports ORDER BY evaluated_at DESC LIMIT ?",
            (limit,),
        )
        return [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()


def get_report(report_id: str) -> dict[str, Any] | None:
    conn = _reports_conn()
    try:
        row = conn.execute("SELECT report_json FROM control_test_reports WHERE report_id = ?", (report_id,)).fetchone()
        return json.loads(row["report_json"]) if row else None
    finally:
        conn.close()

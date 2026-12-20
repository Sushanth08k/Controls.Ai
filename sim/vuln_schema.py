import datetime
import logging
import os
import sqlite3
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DB_DIR = Path(__file__).resolve().parent
CORE_DB_PATH = DB_DIR / "bank_core.db"


def get_core_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(CORE_DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def seed_reference_date(as_of: datetime.date | None = None) -> datetime.date:
    """Date the seeded scanner/inventory snapshot represents: the day before the evaluation date.

    The control is evaluated "as of" today (or VULN_ASOF_DATE); the seeded feeds describe the state at
    the end of the previous day. Keeping this offset fixed means Reset Seed always reproduces the same
    scenarios relative to the evaluation date (e.g. VULN-012 exactly at its 3-day KEV deadline).
    """
    if as_of is None:
        env_date = os.environ.get("VULN_ASOF_DATE")
        as_of = datetime.date.fromisoformat(env_date[:10]) if env_date else datetime.date.today()
    return as_of - datetime.timedelta(days=1)


BASELINE_SLA_POLICY = [
    # (policy_version, sla_key, sla_days, effective_from, source)
    ("VULN-SLA-v1.0", "KEV", 3, "2026-01-01", "Vulnerability Management Standard v1.0 (baseline)"),
    ("VULN-SLA-v1.0", "CRITICAL", 7, "2026-01-01", "Vulnerability Management Standard v1.0 (baseline)"),
    ("VULN-SLA-v1.0", "HIGH", 30, "2026-01-01", "Vulnerability Management Standard v1.0 (baseline)"),
    ("VULN-SLA-v1.0", "MEDIUM", 60, "2026-01-01", "Vulnerability Management Standard v1.0 (baseline)"),
    ("VULN-SLA-v1.0", "LOW", 90, "2026-01-01", "Vulnerability Management Standard v1.0 (baseline)"),
]

EXCEPTION_APPROVERS = [
    # (approver_id, role, active)
    ("ciso_approval_board", "CISO Approval Board", 1),
    ("head_cyber_sec", "Head of Cyber Security", 1),
    ("approver@bank.internal", "Security Risk Approver", 1),
]


def _create_control_tables(cur: sqlite3.Cursor) -> None:
    """Tables added for the five-check CTL-VULN-001 workflow (idempotent)."""
    cur.execute("""
    CREATE TABLE IF NOT EXISTS vuln_escalations (
        escalation_id TEXT PRIMARY KEY,
        vulnerability_id TEXT NOT NULL,
        asset_id TEXT,
        escalated_to TEXT NOT NULL,
        escalated_at TEXT NOT NULL,
        reason TEXT,
        status TEXT NOT NULL DEFAULT 'SUBMITTED',
        reviewed_by TEXT,
        reviewed_at TEXT,
        run_id TEXT,
        source TEXT,
        created_by TEXT
    );
    """)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_vuln_esc_vuln ON vuln_escalations(vulnerability_id)")

    cur.execute("""
    CREATE TABLE IF NOT EXISTS vuln_verification_scans (
        verification_id TEXT PRIMARY KEY,
        vulnerability_id TEXT NOT NULL,
        asset_id TEXT NOT NULL,
        scan_id TEXT NOT NULL,
        verification_date TEXT NOT NULL,
        result TEXT NOT NULL CHECK (result IN ('RESOLVED', 'STILL_DETECTED')),
        verified_by TEXT,
        evidence_reference TEXT,
        UNIQUE (vulnerability_id, scan_id)
    );
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS vuln_sla_policy (
        policy_version TEXT NOT NULL,
        sla_key TEXT NOT NULL CHECK (sla_key IN ('KEV', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
        sla_days INTEGER NOT NULL CHECK (sla_days > 0),
        effective_from TEXT NOT NULL,
        source TEXT,
        created_at TEXT,
        PRIMARY KEY (policy_version, sla_key)
    );
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS vuln_exception_approvers (
        approver_id TEXT PRIMARY KEY,
        role TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1
    );
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS vuln_review_decisions (
        decision_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        gate_id TEXT,
        action_id TEXT NOT NULL,
        action_type TEXT NOT NULL,
        target_id TEXT,
        decision TEXT NOT NULL,
        comment TEXT,
        reviewer TEXT NOT NULL,
        decided_at TEXT NOT NULL,
        resulting_record_id TEXT,
        UNIQUE (run_id, action_id)
    );
    """)

    cur.execute("PRAGMA table_info(vuln_scan_runs)")
    scan_cols = {r[1] for r in cur.fetchall()}
    if "scan_type" not in scan_cols:
        cur.execute("ALTER TABLE vuln_scan_runs ADD COLUMN scan_type TEXT NOT NULL DEFAULT 'SCHEDULED'")

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    cur.executemany(
        "INSERT OR IGNORE INTO vuln_sla_policy (policy_version, sla_key, sla_days, effective_from, source, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        [(*row, now_iso) for row in BASELINE_SLA_POLICY],
    )
    cur.executemany(
        "INSERT OR IGNORE INTO vuln_exception_approvers (approver_id, role, active) VALUES (?, ?, ?)",
        EXCEPTION_APPROVERS,
    )


def _migrate_ticket_escalations(cur: sqlite3.Cursor) -> int:
    """One-time copy of escalation facts recorded on historical tickets into vuln_escalations.

    Only runs while vuln_escalations is empty. The escalation recipient is taken from the ticket as-is
    (it is checked against vuln_assets.owner_manager during evaluation, not corrected here), and no
    acknowledgement is invented.
    """
    if cur.execute("SELECT COUNT(*) FROM vuln_escalations").fetchone()[0]:
        return 0
    tbl = cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='vuln_tickets'").fetchone()
    if not tbl:
        return 0
    rows = cur.execute("""
        SELECT t.ticket_id, t.finding_id, t.escalated_to, t.escalated_at, v.asset_id
        FROM vuln_tickets t
        LEFT JOIN db_vulnerabilities v ON v.vulnerability_id = t.finding_id
        WHERE t.escalated_at IS NOT NULL AND t.escalated_at <> ''
          AND t.escalated_to IS NOT NULL AND t.escalated_to <> ''
    """).fetchall()
    for r in rows:
        cur.execute(
            """INSERT OR IGNORE INTO vuln_escalations
               (escalation_id, vulnerability_id, asset_id, escalated_to, escalated_at, reason, status,
                reviewed_by, reviewed_at, run_id, source, created_by)
               VALUES (?, ?, ?, ?, ?, ?, 'SUBMITTED', NULL, NULL, NULL, 'MIGRATED_FROM_TICKET', 'migration')""",
            (f"ESC-MIG-{r[0]}", r[1], r[4], r[2], r[3], f"Migrated from historical ticket {r[0]} (SLA overdue escalation)"),
        )
    return len(rows)


def init_vuln_tables(conn: sqlite3.Connection | None = None) -> None:
    """Idempotently create and extend vulnerability tables in bank_core.db."""
    should_close = False
    if conn is None:
        conn = get_core_connection()
        should_close = True

    try:
        cur = conn.cursor()

        # 1. vuln_assets table
        cur.execute("""
        CREATE TABLE IF NOT EXISTS vuln_assets (
            asset_id TEXT PRIMARY KEY,
            database_name TEXT NOT NULL,
            tier TEXT NOT NULL,
            owner TEXT NOT NULL,
            owner_manager TEXT NOT NULL,
            in_scope INTEGER NOT NULL DEFAULT 1,
            internet_facing INTEGER NOT NULL DEFAULT 0,
            scan_frequency TEXT NOT NULL DEFAULT 'DAILY',
            last_scan_date TEXT
        );
        """)

        # 2. vuln_scan_runs table
        cur.execute("""
        CREATE TABLE IF NOT EXISTS vuln_scan_runs (
            scan_id TEXT PRIMARY KEY,
            asset_id TEXT NOT NULL,
            scan_name TEXT NOT NULL,
            start_time TEXT NOT NULL,
            end_time TEXT,
            status TEXT NOT NULL,
            assets_scanned INTEGER DEFAULT 1,
            FOREIGN KEY (asset_id) REFERENCES vuln_assets(asset_id)
        );
        """)

        # 3. vuln_tickets table
        cur.execute("""
        CREATE TABLE IF NOT EXISTS vuln_tickets (
            ticket_id TEXT PRIMARY KEY,
            finding_id TEXT UNIQUE NOT NULL,
            assignee TEXT,
            created_at TEXT NOT NULL,
            created_by TEXT NOT NULL,
            due_date TEXT,
            status TEXT NOT NULL,
            escalated_at TEXT,
            escalated_to TEXT,
            rescan_verified_at TEXT,
            closed_date TEXT,
            run_id TEXT
        );
        """)

        # 4. vuln_exceptions table
        cur.execute("""
        CREATE TABLE IF NOT EXISTS vuln_exceptions (
            exception_id TEXT PRIMARY KEY,
            finding_id TEXT NOT NULL,
            requested_by TEXT NOT NULL,
            requested_at TEXT NOT NULL,
            justification TEXT,
            compensating_control TEXT,
            expires_at TEXT,
            status TEXT NOT NULL,
            approved_by TEXT,
            approved_at TEXT,
            gate_id TEXT
        );
        """)

        # Guarded ALTER TABLE for db_vulnerabilities
        cur.execute("PRAGMA table_info(db_vulnerabilities)")
        vuln_cols = {r[1] for r in cur.fetchall()}
        if "asset_id" not in vuln_cols:
            cur.execute("ALTER TABLE db_vulnerabilities ADD COLUMN asset_id TEXT")
        if "last_seen" not in vuln_cols:
            cur.execute("ALTER TABLE db_vulnerabilities ADD COLUMN last_seen TEXT")

        # Unique index on (database_name, cve_id) if not exists
        cur.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_vuln_db_cve ON db_vulnerabilities(database_name, cve_id);
        """)

        # Guarded ALTER TABLE for control_approvals
        cur.execute("PRAGMA table_info(control_approvals)")
        appr_cols = {r[1] for r in cur.fetchall()}
        if "gate_type" not in appr_cols:
            cur.execute("ALTER TABLE control_approvals ADD COLUMN gate_type TEXT DEFAULT 'archival_signoff'")
        if "payload_json" not in appr_cols:
            cur.execute("ALTER TABLE control_approvals ADD COLUMN payload_json TEXT")

        _create_control_tables(cur)
        try:
            _migrate_ticket_escalations(cur)
        except sqlite3.Error as e:
            logger.warning(f"Escalation migration from vuln_tickets skipped: {e}")

        # Check if vuln_assets is empty or db_vulnerabilities has NULL asset_id
        cur.execute("SELECT COUNT(*) FROM vuln_assets")
        assets_count = cur.fetchone()[0]
        cur.execute("PRAGMA table_info(db_vulnerabilities)")
        has_vuln_tbl = cur.fetchall()
        null_asset_count = 0
        if has_vuln_tbl:
            cur.execute("SELECT COUNT(*) FROM db_vulnerabilities WHERE asset_id IS NULL")
            null_asset_count = cur.fetchone()[0]

        if assets_count == 0 or null_asset_count > 0:
            try:
                _populate_vuln_seed_data(conn, cur)
            except Exception as e:
                logger.warning(f"Auto-seed during init_vuln_tables encountered non-fatal error: {e}")

        conn.commit()
    except Exception as e:
        logger.error(f"Error initializing vuln tables: {e}", exc_info=True)
        raise
    finally:
        if should_close:
            conn.close()


def generate_vuln_seed_data(ref_date: datetime.date | None = None) -> dict[str, list[tuple[Any, ...]]]:
    """Generate deterministic seed rows with intentional compliance defects.

    `ref_date` is the snapshot date (see seed_reference_date): the day before evaluation.
    """
    if ref_date is None:
        ref_date = seed_reference_date()

    def d(days_ago: int) -> str:
        return (ref_date - datetime.timedelta(days=days_ago)).isoformat()

    assets = [
        ("AST-001", "core_banking_sim", "Tier 1", "db_admin_core", "eng_dir_payments", 1, 1, "DAILY", d(0)),
        ("AST-002", "vuln_target", "Tier 1", "sec_ops_team", "ciso_direct", 1, 1, "DAILY", d(0)),
        ("AST-003", "payments-db", "Tier 1", "payments_lead", "vp_engineering", 1, 0, "DAILY", d(0)),
        ("AST-004", "customer-data-store", "Tier 2", "crm_data_owner", "head_data_ops", 1, 0, "WEEKLY", d(3)),
        ("AST-005", "auth-db", "Tier 1", "identity_team", "head_cyber_sec", 1, 1, "DAILY", d(0)),
        ("AST-006", "reporting-replica", "Tier 2", "analytics_lead", "vp_analytics", 1, 0, "WEEKLY", None),  # Defect: Never scanned
        ("AST-007", "legacy-vault", "Tier 1", "vault_admin", "ciso_direct", 1, 1, "DAILY", d(4)),  # Defect: Failed scan & stale
    ]

    # (scan_id, asset_id, scan_name, start_time, end_time, status, assets_scanned, scan_type)
    scan_runs = [
        ("SCAN-001", "AST-001", "Daily Automated Vulnerability Scan", f"{d(0)}T02:00:00Z", f"{d(0)}T02:20:00Z", "COMPLETED", 1, "SCHEDULED"),
        ("SCAN-002", "AST-002", "Daily Automated Vulnerability Scan", f"{d(0)}T02:30:00Z", f"{d(0)}T02:50:00Z", "COMPLETED", 1, "SCHEDULED"),
        ("SCAN-003", "AST-003", "Daily Automated Vulnerability Scan", f"{d(0)}T03:00:00Z", f"{d(0)}T03:15:00Z", "COMPLETED", 1, "SCHEDULED"),
        ("SCAN-004", "AST-004", "Weekly Security Assessment", f"{d(3)}T04:00:00Z", f"{d(3)}T04:45:00Z", "COMPLETED", 1, "SCHEDULED"),
        ("SCAN-005", "AST-005", "Daily Automated Vulnerability Scan", f"{d(0)}T01:00:00Z", f"{d(0)}T01:25:00Z", "COMPLETED", 1, "SCHEDULED"),
        ("SCAN-007", "AST-007", "Daily Scheduled Assessment", f"{d(4)}T05:00:00Z", f"{d(4)}T05:05:00Z", "FAILED", 1, "SCHEDULED"),  # Defect: Scan failed, daily scanning overdue
        # Prior scheduled scans (history for the consecutive-gap test; no gap defects)
        ("SCAN-008", "AST-001", "Daily Automated Vulnerability Scan", f"{d(1)}T02:00:00Z", f"{d(1)}T02:18:00Z", "COMPLETED", 1, "SCHEDULED"),
        ("SCAN-009", "AST-004", "Weekly Security Assessment", f"{d(10)}T04:00:00Z", f"{d(10)}T04:40:00Z", "COMPLETED", 1, "SCHEDULED"),
        # Post-remediation verification rescans named in the original evidence text of VULN-005 / VULN-006
        ("SCAN-VERIFY-3100", "AST-004", "Post-Remediation Verification Scan", f"{d(7)}T16:00:00Z", f"{d(7)}T16:12:00Z", "COMPLETED", 1, "VERIFICATION"),
        ("SCAN-VERIFY-4015", "AST-001", "Post-Remediation Verification Scan", f"{d(12)}T15:00:00Z", f"{d(12)}T15:20:00Z", "COMPLETED", 1, "VERIFICATION"),
    ]

    # Tickets:
    # VULN-001, VULN-002, VULN-004 intentionally omitted -> Defect: untracked Critical/High findings
    tickets = [
        ("TKT-2026-0003", "VULN-003", None, d(12), "sec_scanner_bot", d(-18), "OPEN", None, None, None, None, None),  # Defect: missing assignee
        ("TKT-2026-0005", "VULN-005", "crm_data_owner", d(25), "sec_scanner_bot", d(5), "CLOSED", None, None, d(7), d(7), None),
        ("TKT-2026-0006", "VULN-006", "db_admin_core", d(50), "sec_scanner_bot", d(20), "CLOSED", None, None, d(12), d(12), None),
        ("TKT-2026-0008", "VULN-008", "crm_data_owner", d(40), "sec_scanner_bot", d(33), "CLOSED", None, None, None, d(38), None),  # Defect: no rescan_verified_at
        ("TKT-2026-0009", "VULN-009", "db_admin_core", d(45), "sec_scanner_bot", d(-45), "OPEN", None, None, None, None, None),
        ("TKT-2026-0010", "VULN-010", "payments_lead", d(35), "sec_scanner_bot", d(-25), "IN_PROGRESS", None, None, None, None, None),
        ("TKT-2026-0011", "VULN-011", "sec_ops_team", d(55), "sec_scanner_bot", d(25), "OPEN", None, None, None, None, None),  # Defect: overdue 25d, no escalation
        ("TKT-2026-0012", "VULN-012", "identity_team", d(2), "sec_scanner_bot", None, "OPEN", None, None, None, None, None),  # Defect: missing due date
    ]

    exceptions = [
        ("EXC-2026-0042", "VULN-007", "ciso_direct", d(20), "Vendor patch causes settlement regression; v2 hotfix scheduled", "WAF virtual patching + isolated auth subnet", d(-30), "APPROVED", "ciso_approval_board", d(19), None),  # Valid approved
        ("EXC-2026-0002", "VULN-004", "sec_ops_team", d(40), "Temporary deferral for maintenance", "IP restricted access", d(5), "EXPIRED", "ciso_approval_board", d(38), None),  # Defect: Expired while finding still open
        ("EXC-2026-0003", "VULN-002", "sec_ops_team", d(10), "Remediation requires failover test planned next sprint", "Network segmentation applied", d(-45), "APPROVED", "approver@bank.internal", f"{d(0)}T10:15:00+00:00", None),  # Approved (baseline after earlier approval test)
        ("EXC-2026-0004", "VULN-003", "payments_lead", d(11), "Legacy library dependency", None, d(-60), "APPROVED", None, d(10), None),  # Defect: Approved without compensating control/approver
    ]

    # (escalation_id, vulnerability_id, asset_id, escalated_to, escalated_at, reason, status,
    #  reviewed_by, reviewed_at, run_id, source, created_by)
    escalations = [
        # Migrated from historical ticket TKT-2026-0011: correct manager, but long after the SLA breach; not yet acknowledged.
        ("ESC-MIG-TKT-2026-0011", "VULN-011", "AST-002", "ciso_direct", f"{d(0)}T07:08:23+00:00",
         "Migrated from historical ticket TKT-2026-0011 (SLA overdue escalation)", "SUBMITTED", None, None, None, "MIGRATED_FROM_TICKET", "migration"),
        # Defect: escalated to the asset owner instead of the responsible manager (ciso_direct).
        ("ESC-2026-0004", "VULN-004", "AST-002", "sec_ops_team", f"{d(2)}T09:30:00+00:00",
         "SLA overdue; exception EXC-2026-0002 expired", "SUBMITTED", None, None, None, "MANUAL", "sec_ops_team"),
    ]

    # (verification_id, vulnerability_id, asset_id, scan_id, verification_date, result, verified_by, evidence_reference)
    # Built only from the evidence already recorded for VULN-005 / VULN-006. VULN-008 has none and gets none.
    verifications = [
        ("VER-3100", "VULN-005", "AST-004", "SCAN-VERIFY-3100", d(7), "RESOLVED", "sec_scanner_bot", "SCAN-VERIFY-3100: Rescan confirmed patched in v15.4"),
        ("VER-4015", "VULN-006", "AST-001", "SCAN-VERIFY-4015", d(12), "RESOLVED", "sec_scanner_bot", "SCAN-VERIFY-4015: Remediated via vendor hotfix"),
    ]

    return {
        "assets": assets,
        "scan_runs": scan_runs,
        "tickets": tickets,
        "exceptions": exceptions,
        "escalations": escalations,
        "verifications": verifications,
    }


def _populate_vuln_seed_data(conn: sqlite3.Connection, cur: sqlite3.Cursor, ref_date: datetime.date | None = None) -> dict[str, Any]:
    if ref_date is None:
        ref_date = seed_reference_date()

    def d(days_ago: int) -> str:
        return (ref_date - datetime.timedelta(days=days_ago)).isoformat()

    _create_control_tables(cur)
    seed = generate_vuln_seed_data(ref_date)
    cur.executemany("INSERT OR REPLACE INTO vuln_assets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", seed["assets"])
    cur.executemany(
        """INSERT OR REPLACE INTO vuln_scan_runs
           (scan_id, asset_id, scan_name, start_time, end_time, status, assets_scanned, scan_type)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        seed["scan_runs"],
    )
    # Historical ticket data is kept for audit history only; the control does not read it.
    cur.executemany("INSERT OR REPLACE INTO vuln_tickets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", seed["tickets"])
    cur.executemany("INSERT OR REPLACE INTO vuln_exceptions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", seed["exceptions"])
    cur.executemany("INSERT OR REPLACE INTO vuln_escalations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", seed["escalations"])
    cur.executemany("INSERT OR REPLACE INTO vuln_verification_scans VALUES (?, ?, ?, ?, ?, ?, ?, ?)", seed["verifications"])

    # Update db_vulnerabilities asset_id and last_seen columns
    asset_mapping = {
        "core_banking_sim": "AST-001",
        "vuln_target": "AST-002",
        "payments-db": "AST-003",
        "customer-data-store": "AST-004",
        "auth-db": "AST-005",
    }
    for db_name, ast_id in asset_mapping.items():
        cur.execute("UPDATE db_vulnerabilities SET asset_id = ? WHERE database_name = ?", (ast_id, db_name))

    # Real seed ground truth:
    # Open findings: last_seen is current date (seen by latest scan)
    # Patched / Closed findings: last_seen is patched_at date (not seen since remediated)
    cur.execute("UPDATE db_vulnerabilities SET last_seen = ? WHERE status IN ('OPEN', 'IN_PROGRESS')", (d(0),))
    cur.execute("UPDATE db_vulnerabilities SET last_seen = patched_at WHERE status IN ('PATCHED', 'CLOSED')")

    # vuln_exceptions is the single source of truth for exceptions: clear the legacy copies on
    # db_vulnerabilities so they cannot disagree with it. remediation_verified / verification_evidence
    # are kept only where a vuln_verification_scans record exists.
    cur.execute("""
    UPDATE db_vulnerabilities
    SET exception_status = 'NONE', exception_id = NULL, exception_reason = NULL,
        exception_approved_by = NULL, exception_expires_at = NULL, compensating_control = NULL
    """)
    cur.execute("""
    UPDATE db_vulnerabilities
    SET remediation_verified = CASE WHEN vulnerability_id IN (SELECT vulnerability_id FROM vuln_verification_scans WHERE result = 'RESOLVED') THEN 1 ELSE 0 END,
        verification_evidence = (SELECT evidence_reference FROM vuln_verification_scans x WHERE x.vulnerability_id = db_vulnerabilities.vulnerability_id)
    """)
    # asset_criticality must agree with the asset register tier.
    cur.execute("""
    UPDATE db_vulnerabilities
    SET asset_criticality = CASE (SELECT tier FROM vuln_assets a WHERE a.asset_id = db_vulnerabilities.asset_id)
        WHEN 'Tier 1' THEN 'Tier 1 (Core Banking / Payments)'
        WHEN 'Tier 2' THEN 'Tier 2 (Operational DB)'
        WHEN 'Tier 3' THEN 'Tier 3 (Reporting Replica)'
        ELSE asset_criticality END
    """)

    return {
        "status": "reseeded",
        "assets_count": len(seed["assets"]),
        "scan_runs_count": len(seed["scan_runs"]),
        "tickets_count": len(seed["tickets"]),
        "exceptions_count": len(seed["exceptions"]),
        "escalations_count": len(seed["escalations"]),
        "verifications_count": len(seed["verifications"]),
    }


def reseed_vulnerability_tables(ref_date: datetime.date | None = None) -> dict[str, Any]:  # ref_date: snapshot date
    """Wipe and reseed vuln_* tables and refresh db_vulnerabilities columns."""
    vuln_control_id = "CTL" + "-" + "VULN-001"
    init_vuln_tables()
    conn = get_core_connection()
    try:
        cur = conn.cursor()

        # Delete existing data in vuln_* tables only. vuln_review_decisions (approval audit trail)
        # and vuln_sla_policy versions are history and are kept.
        cur.execute("DELETE FROM vuln_escalations")
        cur.execute("DELETE FROM vuln_verification_scans")
        cur.execute("DELETE FROM vuln_tickets")
        cur.execute("DELETE FROM vuln_exceptions")
        cur.execute("DELETE FROM vuln_scan_runs")
        cur.execute("DELETE FROM vuln_assets")



        res = _populate_vuln_seed_data(conn, cur, ref_date)
        conn.commit()
        return res
    finally:
        conn.close()

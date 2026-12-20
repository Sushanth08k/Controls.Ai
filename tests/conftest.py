import datetime
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

AS_OF = datetime.date(2026, 12, 20)


def build_seeded_db(path: Path, as_of: datetime.date = AS_OF) -> Path:
    """Create an isolated bank_core.db containing only the vulnerability tables, seeded for `as_of`."""
    from sim.database import ensure_vulnerabilities_table, generate_vulnerability_seed
    from sim.vuln_schema import _create_control_tables, _populate_vuln_seed_data, init_vuln_tables, seed_reference_date

    ref = seed_reference_date(as_of)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("CREATE TABLE control_approvals (gate_id TEXT PRIMARY KEY)")
    ensure_vulnerabilities_table(conn)
    cur.execute("DELETE FROM db_vulnerabilities")
    cur.executemany(
        """INSERT INTO db_vulnerabilities
        (vulnerability_id, database_name, cve_id, severity, discovered_at, status, patched_at, cvss_score, description,
         asset_criticality, is_kev, epss_score, exception_status, exception_id, exception_reason, exception_approved_by,
         exception_expires_at, compensating_control, remediation_verified, verification_evidence)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        generate_vulnerability_seed(ref),
    )
    conn.commit()
    init_vuln_tables(conn)  # creates tables + auto-seeds (relative to env/today)
    for t in ("vuln_escalations", "vuln_verification_scans", "vuln_tickets", "vuln_exceptions", "vuln_scan_runs", "vuln_assets"):
        cur.execute(f"DELETE FROM {t}")
    _create_control_tables(cur)
    _populate_vuln_seed_data(conn, cur, ref)  # deterministic re-seed for the test date
    conn.commit()
    conn.close()
    return path


@pytest.fixture()
def seeded_db(tmp_path):
    return build_seeded_db(tmp_path / "bank_core.db")

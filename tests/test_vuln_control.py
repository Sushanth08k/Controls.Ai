"""Tests for the CTL-VULN-001 four-check workflow (engine, decisions, API flow).

Every test runs against an isolated, freshly seeded copy of the vulnerability tables (see conftest.py),
evaluated as of 2026-12-20. The real sim/bank_core.db is never touched.
"""

import datetime
import hashlib
import sqlite3
from pathlib import Path

import pytest

from conftest import AS_OF, build_seeded_db
from core import vuln_control_checks as vcc

POLICY = vcc.BASELINE_POLICY_VERSION
ROOT = Path(__file__).resolve().parent.parent


def evaluate(db, as_of=AS_OF, **kw):
    return vcc.evaluate_control(as_of, POLICY, rules=kw.get("rules"), scope_targets=kw.get("scope"), db_path=db)


def by_id(review):
    return {c["id"]: c for c in review["checks"]}


def codes(check):
    return {r[check["id_column"]]: r["result_code"] for r in check["rows"]}


def table_digest(db):
    conn = sqlite3.connect(db)
    h = hashlib.sha256()
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
        for row in conn.execute(f"SELECT * FROM {name} ORDER BY 1"):
            h.update(repr(tuple(row)).encode())
    conn.close()
    return h.hexdigest()


# ---------------------------------------------------------------- 1. independence / errors

def test_four_checks_run_and_return_required_fields(seeded_db):
    review = evaluate(seeded_db)
    assert [c["id"] for c in review["checks"]] == ["Q1", "Q2", "Q3", "Q4"]
    assert "Verification" not in " ".join(c["title"] for c in review["checks"])
    for c in review["checks"]:
        for key in ("requirement_id", "requirement", "sql", "params", "records_evaluated",
                    "passing_count", "failing_count", "rows", "status", "explanation"):
            assert key in c, (c["id"], key)
        assert c["error"] is None
        assert c["status"] in (vcc.PASS, vcc.FAIL, vcc.INCONCLUSIVE)
        assert c["passing_count"] + c["failing_count"] + c["inconclusive_count"] == c["records_evaluated"]
        assert all(r["result_display"] for r in c["rows"])


def test_missing_table_makes_only_that_check_inconclusive(seeded_db):
    conn = sqlite3.connect(seeded_db)
    conn.execute("DROP TABLE vuln_escalations")
    conn.commit()
    conn.close()
    checks = by_id(evaluate(seeded_db))
    assert checks["Q3"]["status"] == vcc.INCONCLUSIVE
    assert "vuln_escalations" in checks["Q3"]["error"]
    assert all(checks[i]["error"] is None for i in ("Q1", "Q2", "Q4"))


# ---------------------------------------------------------------- 2/3. full populations, pass vs fail

def test_every_relevant_record_is_returned(seeded_db):
    checks = by_id(evaluate(seeded_db))
    assert checks["Q1"]["records_evaluated"] == 7       # every in-scope asset, scanned or not
    assert checks["Q2"]["records_evaluated"] == 12      # every in-scope vulnerability
    assert set(codes(checks["Q3"])) == {"VULN-001", "VULN-002", "VULN-004", "VULN-007", "VULN-011"}
    assert checks["Q4"]["records_evaluated"] == 4       # every exception, valid or not


def test_expected_seeded_scenarios(seeded_db):
    checks = by_id(evaluate(seeded_db))
    q1, q2, q3, q5 = (codes(checks[i]) for i in ("Q1", "Q2", "Q3", "Q4"))

    assert q1["AST-006"] == "NEVER_SCANNED"                       # reporting-replica
    assert q1["AST-007"] == "LATEST_SCAN_FAILED_AND_OVERDUE"      # legacy-vault
    assert all(q1[a] == "COMPLIANT" for a in ("AST-001", "AST-002", "AST-003", "AST-004", "AST-005"))

    assert q2["VULN-001"] == "OVERDUE"
    assert q2["VULN-004"] == "OVERDUE_EXCEPTION_INVALID"
    assert q2["VULN-011"] == "OVERDUE"
    assert q2["VULN-012"] == "WITHIN_SLA"
    assert q2["VULN-002"] == q2["VULN-007"] == "OVERDUE_EXCEPTION_COVERED"
    assert q2["VULN-006"] == "REMEDIATED_LATE"

    assert q3["VULN-004"] == "WRONG_RECIPIENT"
    assert q3["VULN-011"] == "ESCALATED_LATE"
    assert q3["VULN-001"] == "ESCALATION_DUE"
    assert q3["VULN-002"] == q3["VULN-007"] == "NOT_REQUIRED_VALID_EXCEPTION"

    assert q5["EXC-2026-0042"] == "VALID"
    assert q5["EXC-2026-0002"] == "EXPIRED"
    assert q5["EXC-2026-0003"] == "VALID"
    assert q5["EXC-2026-0004"] == "APPROVED_WITHOUT_APPROVER"

    row = next(r for r in checks["Q4"]["rows"] if r["exception_id"] == "EXC-2026-0004")
    assert "compensating control required but missing" in row["issues"]
    for c in checks.values():
        for r in c["rows"]:
            assert r["row_outcome"] in (vcc.PASS, vcc.FAIL, vcc.INCONCLUSIVE)
            assert r["reason"]


def test_proposed_actions_and_overall(seeded_db):
    review = evaluate(seeded_db)
    actions = {a["vulnerability_id"]: a for a in review["proposed_actions"]}
    assert set(actions) == {"VULN-001", "VULN-004"}
    assert actions["VULN-001"]["escalate_to"] == "eng_dir_payments"
    assert actions["VULN-004"]["escalate_to"] == "ciso_direct"
    assert review["summary"]["overall_result"] == vcc.FAIL
    assert review["summary"]["failed"] == 4


def test_result_display_labels(seeded_db):
    checks = by_id(evaluate(seeded_db))
    disp = {c: {r[checks[c]["id_column"]]: r["result_display"] for r in checks[c]["rows"]} for c in checks}
    assert disp["Q1"]["AST-006"] == "Never scanned"
    assert disp["Q2"]["VULN-001"] == "+1d overdue"
    assert disp["Q2"]["VULN-011"] == "+26d overdue"
    assert disp["Q2"]["VULN-004"] == "+13d overdue (exception invalid)"
    assert disp["Q2"]["VULN-012"] == "Due today"
    assert disp["Q3"]["VULN-004"] == "Wrong recipient"
    assert disp["Q4"]["EXC-2026-0004"] == "No approver · no compensating control"
    q2 = next(r for r in checks["Q2"]["rows"] if r["vulnerability_id"] == "VULN-001")
    assert (q2["age_days"], q2["sla_days"]) == (4, 3)


# ---------------------------------------------------------------- 4. displayed SQL == executed SQL

def test_reported_sql_reproduces_rows(seeded_db):
    review = evaluate(seeded_db)
    conn = vcc.open_read_only(seeded_db)
    try:
        for c in review["checks"]:
            rows = [dict(r) for r in conn.execute(c["sql"], c["params"]).fetchall()]
            assert [r[c["result_column"]] for r in rows] == [r["result_code"] for r in c["rows"]]
    finally:
        conn.close()


# ---------------------------------------------------------------- 6. deadline boundary

def test_kev_deadline_boundary(seeded_db):
    q2_today = codes(by_id(evaluate(seeded_db))["Q2"])
    q2_tomorrow = codes(by_id(evaluate(seeded_db, as_of=AS_OF + datetime.timedelta(days=1)))["Q2"])
    assert q2_today["VULN-012"] == "WITHIN_SLA"     # deadline = 2026-12-20
    assert q2_tomorrow["VULN-012"] == "OVERDUE"


def test_kev_precedence_over_severity(seeded_db):
    row = next(r for r in by_id(evaluate(seeded_db))["Q2"]["rows"] if r["vulnerability_id"] == "VULN-006")
    assert row["severity"] == "HIGH" and row["sla_basis"] == "KEV" and row["sla_days"] == 3


# ---------------------------------------------------------------- 7. escalation without tickets

def test_escalation_does_not_depend_on_tickets(seeded_db):
    before = codes(by_id(evaluate(seeded_db))["Q3"])
    conn = sqlite3.connect(seeded_db)
    conn.execute("DROP TABLE vuln_tickets")
    conn.commit()
    conn.close()
    review = evaluate(seeded_db)
    assert codes(by_id(review)["Q3"]) == before
    assert all(c["error"] is None for c in review["checks"])


def test_no_active_code_reads_vuln_tickets():
    src = (ROOT / "core/vuln_control_checks.py").read_text(encoding="utf-8")
    assert "vuln_verification_scans" not in src.split("CHECKS: list")[1]   # verification check removed
    for rel in ("core/vuln_control_checks.py", "api/routers/vulnerability.py", "api/routers/gates.py",
                "core/vulnerability_pipeline.py"):
        src = (ROOT / rel).read_text(encoding="utf-8")
        code_lines = [ln for ln in src.splitlines() if "vuln_tickets" in ln and not ln.strip().startswith(("#", "-"))]
        assert not [ln for ln in code_lines if "not used" not in ln], (rel, code_lines)


# ---------------------------------------------------------------- 9. exception governance

def test_unauthorised_approver_and_pending(seeded_db):
    conn = sqlite3.connect(seeded_db)
    conn.execute("UPDATE vuln_exceptions SET approved_by = 'random_person' WHERE exception_id = 'EXC-2026-0042'")
    conn.execute("UPDATE vuln_exceptions SET status = 'PENDING_APPROVAL', approved_by = NULL, approved_at = NULL WHERE exception_id = 'EXC-2026-0003'")
    conn.commit()
    conn.close()
    checks = by_id(evaluate(seeded_db))
    q5 = codes(checks["Q4"])
    assert q5["EXC-2026-0042"] == "UNAUTHORIZED_APPROVER"
    assert q5["EXC-2026-0003"] == "PENDING_APPROVAL"
    # Invalid exceptions no longer cover their findings in the SLA check.
    q2 = codes(checks["Q2"])
    assert q2["VULN-007"] == q2["VULN-002"] == "OVERDUE_EXCEPTION_INVALID"


def test_legacy_exception_columns_are_ignored(seeded_db):
    conn = sqlite3.connect(seeded_db)
    conn.execute("UPDATE db_vulnerabilities SET exception_status = 'APPROVED', exception_expires_at = '2099-01-01' WHERE vulnerability_id = 'VULN-001'")
    conn.commit()
    conn.close()
    assert codes(by_id(evaluate(seeded_db))["Q2"])["VULN-001"] == "OVERDUE"


# ---------------------------------------------------------------- read-only evaluation

def test_evaluation_does_not_modify_database(seeded_db):
    before = table_digest(seeded_db)
    evaluate(seeded_db)
    assert table_digest(seeded_db) == before


@pytest.mark.parametrize("sql", [
    "DELETE FROM vuln_assets",
    "SELECT 1; DROP TABLE vuln_assets",
    "WITH x AS (SELECT 1) INSERT INTO vuln_assets SELECT * FROM x",
    "SELECT 1 -- comment",
])
def test_validator_rejects_writes(sql):
    with pytest.raises(ValueError):
        vcc.validate_read_only_sql(sql)


def test_read_only_connection_cannot_write(seeded_db):
    conn = vcc.open_read_only(seeded_db)
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("DELETE FROM vuln_assets")
    conn.close()


# ---------------------------------------------------------------- 10. decisions

def _decide(db, run_id, review, decisions, notes=None):
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    try:
        return vcc.record_review_decisions(conn, run_id, f"gate-{run_id}", "approver@bank.internal",
                                           review["proposed_actions"], decisions, notes, "Reviewed")
    finally:
        conn.close()


def test_rejection_requires_reason_and_all_actions_need_decisions(seeded_db):
    review = evaluate(seeded_db)
    with pytest.raises(ValueError):
        _decide(seeded_db, "RUN-T1", review, {"ESCALATE-VULN-001": {"decision": "APPROVED"}})
    with pytest.raises(ValueError):
        _decide(seeded_db, "RUN-T1", review, {
            "ESCALATE-VULN-001": {"decision": "APPROVED"},
            "ESCALATE-VULN-004": {"decision": "REJECTED", "comment": " "},
        })
    conn = sqlite3.connect(seeded_db)
    assert conn.execute("SELECT COUNT(*) FROM vuln_review_decisions").fetchone()[0] == 0
    conn.close()


def test_approval_creates_escalation_without_curing_breach(seeded_db):
    review = evaluate(seeded_db)
    res = _decide(seeded_db, "RUN-T2", review, {
        "ESCALATE-VULN-001": {"decision": "APPROVED", "comment": ""},
        "ESCALATE-VULN-004": {"decision": "REJECTED", "comment": "Owner already engaged; re-check tomorrow"},
    }, notes={"EXCEPTION-EXC-2026-0004": "Raise with payments_lead"})
    assert res["approved_count"] == 1 and res["rejected_count"] == 1
    assert [e["vulnerability_id"] for e in res["created_escalations"]] == ["VULN-001"]

    conn = sqlite3.connect(seeded_db)
    row = conn.execute("SELECT escalated_to, status, reviewed_by, reviewed_at FROM vuln_escalations WHERE vulnerability_id = 'VULN-001'").fetchone()
    decisions = conn.execute("SELECT action_id, decision, comment FROM vuln_review_decisions WHERE run_id = 'RUN-T2' ORDER BY action_id").fetchall()
    exc = conn.execute("SELECT status, approved_by FROM vuln_exceptions WHERE exception_id = 'EXC-2026-0004'").fetchone()
    vstatus = conn.execute("SELECT status FROM db_vulnerabilities WHERE vulnerability_id = 'VULN-001'").fetchone()[0]
    conn.close()
    assert row == ("eng_dir_payments", "SUBMITTED", None, None)    # no fabricated acknowledgement
    assert ("ESCALATE-VULN-004", "REJECTED", "Owner already engaged; re-check tomorrow") in decisions
    assert any(d[0] == "SIGNOFF" for d in decisions)
    assert exc == ("APPROVED", None)                                # exceptions untouched
    assert vstatus == "OPEN"                                        # vulnerability untouched

    after = by_id(evaluate(seeded_db))
    assert codes(after["Q3"])["VULN-001"] == "ESCALATED_AWAITING_ACKNOWLEDGEMENT"
    assert codes(after["Q2"])["VULN-001"] == "OVERDUE"              # still an SLA breach

    with pytest.raises(FileExistsError):
        _decide(seeded_db, "RUN-T2", review, {
            "ESCALATE-VULN-001": {"decision": "APPROVED"},
            "ESCALATE-VULN-004": {"decision": "APPROVED"},
        })


def test_repeat_runs_do_not_duplicate_escalations(seeded_db):
    review = evaluate(seeded_db)
    approve_all = {a["action_id"]: {"decision": "APPROVED"} for a in review["proposed_actions"]}
    _decide(seeded_db, "RUN-T3", review, approve_all)
    _decide(seeded_db, "RUN-T4", review, approve_all)   # same stale proposals approved again
    conn = sqlite3.connect(seeded_db)
    n = conn.execute("SELECT COUNT(*) FROM vuln_escalations WHERE vulnerability_id = 'VULN-001'").fetchone()[0]
    conn.close()
    assert n == 1


# ---------------------------------------------------------------- 11. aggregation

@pytest.mark.parametrize("statuses,expected", [
    (["PASS"] * 5, "PASS"),
    (["PASS", "FAIL", "PASS", "PASS", "PASS"], "FAIL"),
    (["PASS", "INCONCLUSIVE", "PASS", "PASS", "PASS"], "INCONCLUSIVE"),
    (["FAIL", "INCONCLUSIVE", "PASS", "PASS", "PASS"], "FAIL"),
])
def test_overall_aggregation(statuses, expected):
    checks = [{"status": s, "short_title": f"C{i}"} for i, s in enumerate(statuses)]
    out = vcc.aggregate_overall(checks)
    assert out["overall_result"] == expected
    if "INCONCLUSIVE" in statuses and expected == "FAIL":
        assert out["evidence_limitations"] == ["C1"]


def test_final_result_is_derived_from_review(seeded_db):
    review = evaluate(seeded_db)
    final = vcc.build_final_result(review, [], "RUN-T5")
    assert final["overall_result"] == review["summary"]["overall_result"]
    assert [r["failures"] for r in final["requirements"]] == [c["failing_count"] for c in review["checks"]]
    assert final["run_digest"] == vcc.build_final_result(review, [], "RUN-T5")["run_digest"]


# ---------------------------------------------------------------- 12. reset seed

def test_reseed_restores_baseline(tmp_path):
    db = build_seeded_db(tmp_path / "a.db")
    baseline = {c["id"]: codes(c) for c in evaluate(db)["checks"]}
    review = evaluate(db)
    _decide(db, "RUN-T6", review, {a["action_id"]: {"decision": "APPROVED"} for a in review["proposed_actions"]})
    assert {c["id"]: codes(c) for c in evaluate(db)["checks"]} != baseline

    from sim.vuln_schema import _create_control_tables, _populate_vuln_seed_data, seed_reference_date
    conn = sqlite3.connect(db)
    cur = conn.cursor()
    for t in ("vuln_escalations", "vuln_verification_scans", "vuln_tickets", "vuln_exceptions", "vuln_scan_runs", "vuln_assets"):
        cur.execute(f"DELETE FROM {t}")
    _create_control_tables(cur)
    _populate_vuln_seed_data(conn, cur, seed_reference_date(AS_OF))
    conn.commit()
    decisions_kept = conn.execute("SELECT COUNT(*) FROM vuln_review_decisions").fetchone()[0]
    conn.close()
    assert {c["id"]: codes(c) for c in evaluate(db)["checks"]} == baseline
    assert decisions_kept > 0   # approval audit trail survives a reseed


def test_ticket_escalation_migration(tmp_path):
    from sim.vuln_schema import _create_control_tables, _migrate_ticket_escalations
    db = build_seeded_db(tmp_path / "m.db")
    conn = sqlite3.connect(db)
    cur = conn.cursor()
    cur.execute("DELETE FROM vuln_escalations")
    cur.execute("UPDATE vuln_tickets SET escalated_at = '2026-12-20T07:08:23+00:00', escalated_to = 'ciso_direct' WHERE ticket_id = 'TKT-2026-0011'")
    _create_control_tables(cur)
    assert _migrate_ticket_escalations(cur) == 1
    assert _migrate_ticket_escalations(cur) == 0      # idempotent
    row = cur.execute("SELECT vulnerability_id, escalated_to, status, reviewed_by FROM vuln_escalations").fetchone()
    conn.close()
    assert row == ("VULN-011", "ciso_direct", "SUBMITTED", None)


# ---------------------------------------------------------------- API flow (isolated DB)

@pytest.fixture()
def api_client(tmp_path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    import sim.audit_store as audit_store
    import sim.vuln_schema as vuln_schema

    db = build_seeded_db(tmp_path / "bank_core.db")
    monkeypatch.setattr(audit_store, "CORE_DB_PATH", db)
    monkeypatch.setattr(vuln_schema, "CORE_DB_PATH", db)
    monkeypatch.setattr(vcc, "CORE_DB_PATH", db)
    monkeypatch.setenv("VULN_ASOF_DATE", AS_OF.isoformat())
    conn = sqlite3.connect(db)
    conn.execute("DROP TABLE control_approvals")
    conn.commit()
    audit_store.init_audit_tables(conn)
    conn.close()

    from api.routers import vulnerability
    app = FastAPI()
    app.include_router(vulnerability.router)
    return TestClient(app), db


def test_api_end_to_end(api_client):
    client, db = api_client
    r = client.post("/vulnerability/run/start", json={"operator_email": "tester@bank.internal"})
    assert r.status_code == 200, r.text
    run = r.json()
    run_id = run["run_id"]
    assert run["stage"] == "EVALUATED"
    assert [c["id"] for c in run["review_snapshot"]["checks"]] == ["Q1", "Q2", "Q3", "Q4"]
    assert run["named_queries"]["Q2"] == run["review_snapshot"]["checks"][1]["sql"]

    assert client.post("/vulnerability/run/finalize", json={"run_id": run_id}).status_code == 409

    r = client.post("/vulnerability/run/request_approval", json={"run_id": run_id, "maker_email": "tester@bank.internal"})
    assert r.status_code == 200, r.text
    gate = r.json()["gate"]
    assert gate["payload"]["summary"]["escalations_count"] == 2

    r = client.post("/vulnerability/run/approve", json={
        "run_id": run_id, "approver_email": "approver@bank.internal", "comment": "Reviewed all five checks",
        "decisions": [
            {"action_id": "ESCALATE-VULN-001", "decision": "APPROVED"},
            {"action_id": "ESCALATE-VULN-004", "decision": "REJECTED"},
        ],
    })
    assert r.status_code == 400   # rejection without a reason

    r = client.post("/vulnerability/run/approve", json={
        "run_id": run_id, "approver_email": "approver@bank.internal", "comment": "Reviewed all five checks",
        "decisions": [
            {"action_id": "ESCALATE-VULN-001", "decision": "APPROVED"},
            {"action_id": "ESCALATE-VULN-004", "decision": "REJECTED", "comment": "Manager already informed by phone"},
        ],
    })
    assert r.status_code == 200, r.text
    assert r.json()["stage"] == "APPLIED"

    r = client.post("/vulnerability/run/finalize", json={"run_id": run_id})
    assert r.status_code == 200, r.text
    result = r.json()["control_result"]
    assert result["overall_result"] == "FAIL"
    assert [x["result"] for x in result["requirements"]] == ["FAIL"] * 4
    assert result["reviewer"] == "approver@bank.internal"
    assert {d["decision"] for d in result["decisions"]} == {"APPROVED", "REJECTED", "REVIEWED"}

    resumed = client.get(f"/vulnerability/run/resume/{run_id}").json()
    assert resumed["stage"] == "FINALIZED"
    assert resumed["control_result"]["run_digest"] == result["run_digest"]
    assert len(resumed["review_decisions"]) == 3
    for removed in ("ticket", "verify", "apply"):
        assert client.post(f"/vulnerability/run/{removed}", json={"run_id": run_id}).status_code in (404, 405)

"""Tests for the CTL-VULN-001 four-check workflow (engine, control texts, decisions, API flow).

Every test runs against an isolated, freshly seeded copy of the vulnerability tables (see conftest.py).
The seeded data is fixed; only the control text decides the outcome:
    LENIENT_TEXT  -> all four checks PASS
    STANDARD_TEXT -> Remediation SLA fails, the other three pass (overall FAIL)
    STRICT_TEXT   -> all four checks FAIL
The real sim/bank_core.db is never touched.
"""

import datetime
import hashlib
import sqlite3
from pathlib import Path

import pytest

from conftest import AS_OF, LENIENT_TEXT, STANDARD_TEXT, STRICT_TEXT, TARGETED_TEXT, TIGHTENED_TEXT, build_seeded_db
from core import vuln_control_checks as vcc
from core.policy_parser import parse_policy_specification

ROOT = Path(__file__).resolve().parent.parent


def rules_for(text: str) -> dict:
    return parse_policy_specification(text, default_archetype="A").get("rules_object") or {}


def evaluate(db, text: str = STANDARD_TEXT, as_of=AS_OF, rules: dict | None = None):
    rules = rules if rules is not None else rules_for(text)
    conn = sqlite3.connect(db)
    version = vcc.ensure_sla_policy_version(conn, vcc.sla_values_from_rules(rules), "test", as_of)
    conn.close()
    return vcc.evaluate_control(as_of, version, rules=rules, scope_targets=[], db_path=db)


def by_id(review):
    return {c["id"]: c for c in review["checks"]}


def codes(check):
    return {r[check["id_column"]]: r["result_code"] for r in check["rows"]}


def statuses(review):
    return [c["status"] for c in review["checks"]]


def run_sql(db, sql: str) -> None:
    conn = sqlite3.connect(db)
    conn.executescript(sql)
    conn.commit()
    conn.close()


def table_digest(db):
    conn = sqlite3.connect(db)
    h = hashlib.sha256()
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
        for row in conn.execute(f"SELECT * FROM {name} ORDER BY 1"):
            h.update(repr(tuple(row)).encode())
    conn.close()
    return h.hexdigest()


# ---------------------------------------------------------------- control text extraction

def test_parser_reads_every_threshold():
    r = rules_for(STANDARD_TEXT)
    assert (r["sla_kev"], r["sla_critical"], r["sla_high"], r["sla_medium"], r["sla_low"]) == (7, 14, 30, 90, 120)
    assert (r["daily_scan_max_age_days"], r["weekly_scan_max_age_days"]) == (3, 7)
    assert (r["exception_max_days"], r["escalation_business_days"]) == (90, 2)


# ---------------------------------------------------------------- same data, outcome decided by the text

@pytest.mark.parametrize("offset", range(7))
def test_three_texts_give_pass_mixed_fail_on_any_weekday(tmp_path, offset):
    as_of = AS_OF + datetime.timedelta(days=offset)
    db = build_seeded_db(tmp_path / "w.db", as_of)
    lenient = evaluate(db, LENIENT_TEXT, as_of)
    standard = evaluate(db, STANDARD_TEXT, as_of)
    strict = evaluate(db, STRICT_TEXT, as_of)
    assert statuses(lenient) == ["PASS"] * 4 and lenient["summary"]["overall_result"] == "PASS"
    assert statuses(standard) == ["PASS", "FAIL", "PASS", "PASS"] and standard["summary"]["overall_result"] == "FAIL"
    assert statuses(strict) == ["FAIL"] * 4 and strict["summary"]["overall_result"] == "FAIL"


def test_standard_text_findings(seeded_db):
    checks = by_id(evaluate(seeded_db, STANDARD_TEXT))
    q2, q3 = codes(checks["Q2"]), codes(checks["Q3"])
    assert {k for k, v in q2.items() if v not in ("WITHIN_SLA", "REMEDIATED_ON_TIME", "OVERDUE_EXCEPTION_COVERED")} == {"VULN-001", "VULN-004"}
    assert q2["VULN-001"] == q2["VULN-004"] == "OVERDUE"
    assert q2["VULN-007"] == "OVERDUE_EXCEPTION_COVERED"
    assert q3 == {"VULN-001": "ESCALATED_ACKNOWLEDGED", "VULN-004": "ESCALATED_ACKNOWLEDGED", "VULN-007": "NOT_REQUIRED_VALID_EXCEPTION"}
    assert set(codes(checks["Q4"]).values()) == {"VALID"}


def test_strict_text_findings(seeded_db):
    checks = by_id(evaluate(seeded_db, STRICT_TEXT))
    assert set(codes(checks["Q1"]).values()) == {"SCAN_OVERDUE"}
    q3 = codes(checks["Q3"])
    assert q3["VULN-001"] == q3["VULN-004"] == "ESCALATED_LATE"
    assert "MISSING_ESCALATION" in q3.values()
    assert set(codes(checks["Q4"]).values()) == {"DURATION_EXCEEDS_POLICY"}
    assert codes(checks["Q2"])["VULN-007"] == "OVERDUE_EXCEPTION_INVALID"


# ---------------------------------------------------------------- independence / errors / fields

def test_checks_run_and_return_required_fields(seeded_db):
    review = evaluate(seeded_db)
    assert [c["id"] for c in review["checks"]] == ["Q1", "Q2", "Q3", "Q4"]
    for c in review["checks"]:
        for key in ("requirement_id", "requirement", "sql", "params", "records_evaluated",
                    "passing_count", "failing_count", "rows", "status", "explanation"):
            assert key in c, (c["id"], key)
        assert c["error"] is None
        assert c["passing_count"] + c["failing_count"] + c["inconclusive_count"] == c["records_evaluated"]
        assert all(r["result_display"] and r["reason"] for r in c["rows"])


def test_missing_table_makes_only_that_check_inconclusive(seeded_db):
    run_sql(seeded_db, "DROP TABLE vuln_escalations")
    checks = by_id(evaluate(seeded_db))
    assert checks["Q3"]["status"] == vcc.INCONCLUSIVE
    assert "vuln_escalations" in checks["Q3"]["error"]
    assert all(checks[i]["error"] is None for i in ("Q1", "Q2", "Q4"))


def test_every_relevant_record_is_returned(seeded_db):
    checks = by_id(evaluate(seeded_db, STRICT_TEXT))
    assert checks["Q1"]["records_evaluated"] == 7       # every in-scope asset
    assert checks["Q2"]["records_evaluated"] == 12      # every in-scope vulnerability
    assert checks["Q4"]["records_evaluated"] == 3       # every exception, valid or not


def test_result_display_labels(seeded_db):
    checks = by_id(evaluate(seeded_db, STANDARD_TEXT))
    disp = {c: {r[checks[c]["id_column"]]: r["result_display"] for r in checks[c]["rows"]} for c in checks}
    assert disp["Q1"]["AST-001"] == "Compliant (2d ago)"
    assert disp["Q2"]["VULN-001"] == "+13d overdue"
    assert disp["Q2"]["VULN-007"] == "Covered by EXC-2026-0042"
    assert disp["Q3"]["VULN-001"] == "Acknowledged"
    assert disp["Q4"]["EXC-2026-0004"] == "None"


def test_reported_sql_is_what_runs(seeded_db):
    """The SQL shown for a check is exactly the read-only statements it executes, and they are short."""
    review = evaluate(seeded_db)
    conn = vcc.open_read_only(seeded_db)
    try:
        for c in review["checks"]:
            assert c["sql"] == ";\n\n".join(c["queries"]) + ";"
            assert len(c["sql"].splitlines()) <= 30
            for q in c["queries"]:
                vcc.validate_read_only_sql(q)
                conn.execute(q, c["params"]).fetchall()
    finally:
        conn.close()


# ---------------------------------------------------------------- deadline boundary / KEV precedence

def test_kev_deadline_boundary(seeded_db):
    rules = dict(rules_for(STANDARD_TEXT), sla_kev=2)          # VULN-012 is a 2-day-old KEV
    today = codes(by_id(evaluate(seeded_db, rules=rules))["Q2"])
    tomorrow = codes(by_id(evaluate(seeded_db, rules=rules, as_of=AS_OF + datetime.timedelta(days=1)))["Q2"])
    assert today["VULN-012"] == "WITHIN_SLA"
    assert tomorrow["VULN-012"] == "OVERDUE"


def test_kev_precedence_over_severity(seeded_db):
    row = next(r for r in by_id(evaluate(seeded_db))["Q2"]["rows"] if r["vulnerability_id"] == "VULN-001")
    assert row["severity"] == "CRITICAL" and row["sla_basis"] == "KEV" and row["sla_days"] == 7


# ---------------------------------------------------------------- escalation rules without tickets

def test_wrong_recipient_and_missing_escalation(seeded_db):
    run_sql(seeded_db, """
        DELETE FROM vuln_escalations WHERE vulnerability_id = 'VULN-001';
        UPDATE vuln_escalations SET escalated_to = 'sec_ops_team' WHERE vulnerability_id = 'VULN-004';
    """)
    review = evaluate(seeded_db)
    q3 = codes(by_id(review)["Q3"])
    assert q3["VULN-001"] == "MISSING_ESCALATION"
    assert q3["VULN-004"] == "WRONG_RECIPIENT"
    actions = {a["vulnerability_id"]: a for a in review["proposed_actions"]}
    assert actions["VULN-001"]["escalate_to"] == "eng_dir_payments"
    assert actions["VULN-004"]["escalate_to"] == "ciso_direct"


def test_escalation_does_not_depend_on_tickets(seeded_db):
    before = codes(by_id(evaluate(seeded_db, STRICT_TEXT))["Q3"])
    run_sql(seeded_db, "DROP TABLE vuln_tickets")
    review = evaluate(seeded_db, STRICT_TEXT)
    assert codes(by_id(review)["Q3"]) == before
    assert all(c["error"] is None for c in review["checks"])


def test_no_active_code_reads_vuln_tickets():
    src = (ROOT / "core/vuln_control_checks.py").read_text(encoding="utf-8")
    assert "vuln_verification_scans" not in src.split("CHECKS: list")[1]
    for rel in ("core/vuln_control_checks.py", "api/routers/vulnerability.py", "api/routers/gates.py",
                "core/vulnerability_pipeline.py"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        code_lines = [ln for ln in text.splitlines() if "vuln_tickets" in ln and not ln.strip().startswith(("#", "-"))]
        assert not [ln for ln in code_lines if "not used" not in ln], (rel, code_lines)


# ---------------------------------------------------------------- exception governance

def test_unauthorised_approver_and_pending(seeded_db):
    run_sql(seeded_db, """
        UPDATE vuln_exceptions SET approved_by = 'random_person' WHERE exception_id = 'EXC-2026-0042';
        UPDATE vuln_exceptions SET status = 'PENDING_APPROVAL', approved_by = NULL, approved_at = NULL WHERE exception_id = 'EXC-2026-0003';
    """)
    checks = by_id(evaluate(seeded_db))
    q4 = codes(checks["Q4"])
    assert q4["EXC-2026-0042"] == "UNAUTHORIZED_APPROVER"
    assert q4["EXC-2026-0003"] == "PENDING_APPROVAL"
    assert codes(checks["Q2"])["VULN-007"] == "OVERDUE_EXCEPTION_INVALID"   # no longer covered


def test_legacy_exception_columns_are_ignored(seeded_db):
    run_sql(seeded_db, "UPDATE db_vulnerabilities SET exception_status = 'APPROVED', exception_expires_at = '2099-01-01' WHERE vulnerability_id = 'VULN-001'")
    assert codes(by_id(evaluate(seeded_db))["Q2"])["VULN-001"] == "OVERDUE"


# ---------------------------------------------------------------- read-only evaluation

def test_evaluation_does_not_modify_database(seeded_db):
    rules = rules_for(STANDARD_TEXT)
    conn = sqlite3.connect(seeded_db)
    version = vcc.ensure_sla_policy_version(conn, vcc.sla_values_from_rules(rules), "test", AS_OF)
    conn.close()
    before = table_digest(seeded_db)
    vcc.evaluate_control(AS_OF, version, rules=rules, scope_targets=[], db_path=seeded_db)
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


# ---------------------------------------------------------------- decisions

@pytest.fixture()
def db_with_proposals(seeded_db):
    run_sql(seeded_db, """
        DELETE FROM vuln_escalations WHERE vulnerability_id = 'VULN-001';
        UPDATE vuln_escalations SET escalated_to = 'sec_ops_team' WHERE vulnerability_id = 'VULN-004';
    """)
    return seeded_db


def _decide(db, run_id, review, decisions, notes=None):
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    try:
        return vcc.record_review_decisions(conn, run_id, f"gate-{run_id}", "approver@bank.internal",
                                           review["proposed_actions"], decisions, notes, "Reviewed")
    finally:
        conn.close()


def test_rejection_requires_reason_and_all_actions_need_decisions(db_with_proposals):
    review = evaluate(db_with_proposals)
    with pytest.raises(ValueError):
        _decide(db_with_proposals, "RUN-T1", review, {"ESCALATE-VULN-001": {"decision": "APPROVED"}})
    with pytest.raises(ValueError):
        _decide(db_with_proposals, "RUN-T1", review, {
            "ESCALATE-VULN-001": {"decision": "APPROVED"},
            "ESCALATE-VULN-004": {"decision": "REJECTED", "comment": " "},
        })
    conn = sqlite3.connect(db_with_proposals)
    assert conn.execute("SELECT COUNT(*) FROM vuln_review_decisions").fetchone()[0] == 0
    conn.close()


def test_approval_creates_escalation_without_curing_breach(db_with_proposals):
    db = db_with_proposals
    review = evaluate(db)
    res = _decide(db, "RUN-T2", review, {
        "ESCALATE-VULN-001": {"decision": "APPROVED", "comment": ""},
        "ESCALATE-VULN-004": {"decision": "REJECTED", "comment": "Owner already engaged; re-check tomorrow"},
    })
    assert res["approved_count"] == 1 and res["rejected_count"] == 1
    assert [e["vulnerability_id"] for e in res["created_escalations"]] == ["VULN-001"]

    conn = sqlite3.connect(db)
    row = conn.execute("SELECT escalated_to, status, reviewed_by, reviewed_at FROM vuln_escalations WHERE vulnerability_id = 'VULN-001'").fetchone()
    decisions = conn.execute("SELECT action_id, decision, comment FROM vuln_review_decisions WHERE run_id = 'RUN-T2' ORDER BY action_id").fetchall()
    vstatus = conn.execute("SELECT status FROM db_vulnerabilities WHERE vulnerability_id = 'VULN-001'").fetchone()[0]
    conn.close()
    assert row == ("eng_dir_payments", "SUBMITTED", None, None)    # no fabricated acknowledgement
    assert ("ESCALATE-VULN-004", "REJECTED", "Owner already engaged; re-check tomorrow") in decisions
    assert any(d[0] == "SIGNOFF" for d in decisions)
    assert vstatus == "OPEN"                                        # vulnerability untouched

    after = by_id(evaluate(db))
    assert codes(after["Q2"])["VULN-001"] == "OVERDUE"              # still an SLA breach
    with pytest.raises(FileExistsError):
        _decide(db, "RUN-T2", review, {a["action_id"]: {"decision": "APPROVED"} for a in review["proposed_actions"]})


def test_repeat_runs_do_not_duplicate_escalations(db_with_proposals):
    review = evaluate(db_with_proposals)
    approve_all = {a["action_id"]: {"decision": "APPROVED"} for a in review["proposed_actions"]}
    _decide(db_with_proposals, "RUN-T3", review, approve_all)
    _decide(db_with_proposals, "RUN-T4", review, approve_all)   # same stale proposals approved again
    conn = sqlite3.connect(db_with_proposals)
    n = conn.execute("SELECT COUNT(*) FROM vuln_escalations WHERE vulnerability_id = 'VULN-001'").fetchone()[0]
    conn.close()
    assert n == 1


# ---------------------------------------------------------------- aggregation

@pytest.mark.parametrize("states,expected", [
    (["PASS"] * 4, "PASS"),
    (["PASS", "FAIL", "PASS", "PASS"], "FAIL"),
    (["PASS", "INCONCLUSIVE", "PASS", "PASS"], "INCONCLUSIVE"),
    (["FAIL", "INCONCLUSIVE", "PASS", "PASS"], "FAIL"),
])
def test_overall_aggregation(states, expected):
    checks = [{"status": s, "short_title": f"C{i}"} for i, s in enumerate(states)]
    out = vcc.aggregate_overall(checks)
    assert out["overall_result"] == expected
    if "INCONCLUSIVE" in states and expected == "FAIL":
        assert out["evidence_limitations"] == ["C1"]


def test_final_result_is_derived_from_review(seeded_db):
    review = evaluate(seeded_db)
    final = vcc.build_final_result(review, [], "RUN-T5")
    assert final["overall_result"] == review["summary"]["overall_result"]
    assert [r["failures"] for r in final["requirements"]] == [c["failing_count"] for c in review["checks"]]
    assert final["run_digest"] == vcc.build_final_result(review, [], "RUN-T5")["run_digest"]


# ---------------------------------------------------------------- reset seed

def test_reseed_restores_baseline(tmp_path):
    db = build_seeded_db(tmp_path / "a.db")
    baseline = {c["id"]: codes(c) for c in evaluate(db)["checks"]}
    run_sql(db, "DELETE FROM vuln_escalations; UPDATE vuln_exceptions SET approved_by = NULL;")
    assert {c["id"]: codes(c) for c in evaluate(db)["checks"]} != baseline

    from sim.vuln_schema import _create_control_tables, _populate_vuln_seed_data, seed_reference_date
    conn = sqlite3.connect(db)
    cur = conn.cursor()
    for t in ("vuln_escalations", "vuln_verification_scans", "vuln_tickets", "vuln_exceptions", "vuln_scan_runs", "vuln_assets"):
        cur.execute(f"DELETE FROM {t}")
    _create_control_tables(cur)
    _populate_vuln_seed_data(conn, cur, seed_reference_date(AS_OF))
    conn.commit()
    conn.close()
    assert {c["id"]: codes(c) for c in evaluate(db)["checks"]} == baseline


def test_ticket_escalation_migration(tmp_path):
    from sim.vuln_schema import _create_control_tables, _migrate_ticket_escalations
    db = build_seeded_db(tmp_path / "m.db")
    conn = sqlite3.connect(db)
    cur = conn.cursor()
    cur.execute("DELETE FROM vuln_escalations")
    cur.execute("""INSERT INTO vuln_tickets VALUES ('TKT-2026-0011', 'VULN-011', 'sec_ops_team', '2026-10-25', 'bot', NULL, 'OPEN',
                   '2026-12-20T07:08:23+00:00', 'ciso_direct', NULL, NULL, NULL)""")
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

    from api.routers import runs, vulnerability
    app = FastAPI()
    app.include_router(vulnerability.router)
    app.include_router(runs.router)
    return TestClient(app), db


def _start(client, text):
    r = client.post("/vulnerability/run/start", json={"operator_email": "tester@bank.internal", "policy_text": text})
    assert r.status_code == 200, r.text
    return r.json()


def test_api_end_to_end(api_client):
    client, db = api_client
    run_sql(db, "DELETE FROM vuln_escalations WHERE vulnerability_id = 'VULN-001'")   # one proposal to decide
    run = _start(client, STANDARD_TEXT)
    run_id = run["run_id"]
    assert run["stage"] == "EVALUATED"
    assert [c["id"] for c in run["review_snapshot"]["checks"]] == ["Q1", "Q2", "Q3", "Q4"]
    assert run["named_queries"]["Q2"] == run["review_snapshot"]["checks"][1]["sql"]

    assert client.post("/vulnerability/run/finalize", json={"run_id": run_id}).status_code == 409

    r = client.post("/vulnerability/run/request_approval", json={"run_id": run_id, "maker_email": "tester@bank.internal"})
    assert r.status_code == 200, r.text
    assert r.json()["gate"]["payload"]["summary"]["escalations_count"] == 1

    r = client.post("/vulnerability/run/approve", json={
        "run_id": run_id, "approver_email": "approver@bank.internal",
        "decisions": [{"action_id": "ESCALATE-VULN-001", "decision": "REJECTED"}],
    })
    assert r.status_code == 400   # rejection without a reason

    r = client.post("/vulnerability/run/approve", json={
        "run_id": run_id, "approver_email": "approver@bank.internal",
        "decisions": [{"action_id": "ESCALATE-VULN-001", "decision": "APPROVED"}],
    })
    assert r.status_code == 200, r.text
    assert r.json()["stage"] == "APPLIED"

    r = client.post("/vulnerability/run/finalize", json={"run_id": run_id})
    assert r.status_code == 200, r.text
    result = r.json()["control_result"]
    assert result["overall_result"] == "FAIL"
    assert [x["result"] for x in result["requirements"]] == ["PASS", "FAIL", "FAIL", "PASS"]
    assert result["reviewer"] == "approver@bank.internal"
    assert {d["decision"] for d in result["decisions"]} == {"APPROVED", "REVIEWED"}

    resumed = client.get(f"/vulnerability/run/resume/{run_id}").json()
    assert resumed["stage"] == "FINALIZED"
    assert resumed["control_result"]["run_digest"] == result["run_digest"]
    listed = next(x for x in client.get("/runs").json() if x["run_id"] == run_id)
    assert listed["test_result"] == "FAIL" and listed["stage"] == "FINALIZED"
    assert "reporting-replica" in listed["targets"] and len(listed["targets"]) == 7
    for removed in ("ticket", "verify", "apply"):
        assert client.post(f"/vulnerability/run/{removed}", json={"run_id": run_id}).status_code in (404, 405)


def test_api_lenient_text_passes(api_client):
    client, _db = api_client
    run = _start(client, LENIENT_TEXT)
    assert run["review_snapshot"]["summary"]["overall_result"] == "PASS"
    assert run["review_snapshot"]["proposed_actions"] == []


def test_reset_seed_endpoint_function_rebuilds_vulnerabilities(tmp_path, monkeypatch):
    """Reset Seed must restore db_vulnerabilities as well, not only the vuln_* tables."""
    import sim.vuln_schema as vuln_schema

    db = build_seeded_db(tmp_path / "r.db")
    monkeypatch.setattr(vuln_schema, "CORE_DB_PATH", db)
    baseline = {c["id"]: codes(c) for c in evaluate(db, LENIENT_TEXT)["checks"]}
    run_sql(db, "UPDATE db_vulnerabilities SET severity = 'HIGH', is_kev = 1, discovered_at = '2026-10-30', patched_at = '2026-12-07' WHERE vulnerability_id = 'VULN-006'")
    assert evaluate(db, LENIENT_TEXT)["summary"]["overall_result"] == "FAIL"
    vuln_schema.reseed_vulnerability_tables(vuln_schema.seed_reference_date(AS_OF))
    assert {c["id"]: codes(c) for c in evaluate(db, LENIENT_TEXT)["checks"]} == baseline



@pytest.mark.parametrize("offset", range(7))
def test_targeted_and_tightened_texts_on_any_weekday(tmp_path, offset):
    """TARGETED: some requirements pass, overall FAIL, escalation mixed.
    TIGHTENED: all four requirements fail while each still has passing records."""
    as_of = AS_OF + datetime.timedelta(days=offset)
    db = build_seeded_db(tmp_path / "t.db", as_of)

    targeted = by_id(evaluate(db, TARGETED_TEXT, as_of))
    assert [targeted[i]["status"] for i in ("Q1", "Q2", "Q3", "Q4")] == ["PASS", "FAIL", "FAIL", "PASS"]
    assert codes(targeted["Q3"]) == {
        "VULN-001": "ESCALATED_ACKNOWLEDGED", "VULN-004": "ESCALATED_ACKNOWLEDGED",
        "VULN-007": "NOT_REQUIRED_VALID_EXCEPTION", "VULN-010": "MISSING_ESCALATION",
    }

    tightened = evaluate(db, TIGHTENED_TEXT, as_of)
    assert statuses(tightened) == ["FAIL"] * 4
    for c in tightened["checks"]:
        assert c["passing_count"] > 0 and c["failing_count"] > 0, c["id"]

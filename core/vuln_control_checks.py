"""CTL-VULN-001 four-check evaluation engine.

Evaluates four control requirements against the vulnerability tables in bank_core.db:

    Q1  Regular Vulnerability Scanning        (vuln_assets, vuln_scan_runs)
    Q2  Vulnerability Remediation SLA         (db_vulnerabilities, vuln_sla_policy, vuln_exceptions)
    Q3  Escalation of Overdue Vulnerabilities (db_vulnerabilities, vuln_assets, vuln_escalations)
    Q4  Exception Governance                  (vuln_exceptions, vuln_exception_approvers)

Design rules:
- Evaluation is read-only: every check runs on a `mode=ro` + `query_only` connection.
- Like the archival control test, SQL only reads the data (short, fixed, parameterised SELECTs);
  the policy rules are applied in Python. The exact statements executed are returned to the UI.
- PASS / FAIL / INCONCLUSIVE is decided here from each row's result code, never by an LLM.
- vuln_tickets is not used anywhere in this module.
- The only writes are (a) registering an SLA policy version when a run starts and
  (b) recording human approval decisions; both are explicit, transactional and idempotent.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

CORE_DB_PATH = Path(__file__).resolve().parent.parent / "sim" / "bank_core.db"

PASS = "PASS"
FAIL = "FAIL"
INCONCLUSIVE = "INCONCLUSIVE"

SLA_KEYS = ("KEV", "CRITICAL", "HIGH", "MEDIUM", "LOW")
DEFAULT_SLA_DAYS = {"KEV": 3, "CRITICAL": 7, "HIGH": 30, "MEDIUM": 60, "LOW": 90}
BASELINE_POLICY_VERSION = "VULN-SLA-v1.0"

# Parameters that are not SLA days. `source` says where the default comes from.
DEFAULT_PARAMETERS: dict[str, dict[str, Any]] = {
    "daily_scan_max_age_days": {"value": 1, "source": "Scan schedule: DAILY = at most 1 day since last successful scheduled scan"},
    "weekly_scan_max_age_days": {"value": 7, "source": "Scan schedule: WEEKLY = at most 7 days since last successful scheduled scan"},
    "monthly_scan_max_age_days": {"value": 31, "source": "Scan schedule: MONTHLY = at most 31 days since last successful scheduled scan"},
    "escalation_business_days": {"value": 1, "source": "Default (not in the control text): 1 business day"},
    "escalation_ack_business_days": {"value": 2, "source": "Default (policy silent): manager acknowledges escalation within 2 business days"},
    "exception_max_days": {"value": 90, "source": "Default (not in the control text): 90 days"},
}

ALL_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


# ==============================================================================
# SQL: plain reads only. Like the archival control test, each check reads the data
# it needs with short SELECTs and applies the policy rules in Python (below), so the
# executed SQL stays readable and the PASS / FAIL logic is in one testable place.
# ==============================================================================

SQL_ASSETS_AND_SCANS = """SELECT a.asset_id, a.database_name, a.tier, a.scan_frequency, a.in_scope,
       s.scan_id, s.scan_type, s.status, s.start_time
FROM vuln_assets a
LEFT JOIN vuln_scan_runs s ON s.asset_id = a.asset_id
ORDER BY a.asset_id, s.start_time"""

SQL_SLA_POLICY = """SELECT sla_key, sla_days
FROM vuln_sla_policy
WHERE policy_version = :policy_version"""

SQL_VULNERABILITIES = """SELECT v.vulnerability_id, v.asset_id, a.database_name, a.in_scope,
       a.owner AS asset_owner, a.owner_manager AS responsible_manager,
       v.cve_id, v.severity, v.is_kev, v.status, v.discovered_at, v.patched_at
FROM db_vulnerabilities v
JOIN vuln_assets a ON a.asset_id = v.asset_id
ORDER BY v.vulnerability_id"""

SQL_EXCEPTIONS = """SELECT e.exception_id, e.finding_id, e.status, e.requested_by, e.requested_at,
       e.approved_by, e.approved_at, e.compensating_control, e.expires_at, e.justification,
       v.vulnerability_id AS linked_vulnerability_id, v.asset_id, v.severity, v.is_kev,
       v.status AS finding_status, ap.role AS approver_role
FROM vuln_exceptions e
LEFT JOIN db_vulnerabilities v ON v.vulnerability_id = e.finding_id
LEFT JOIN vuln_exception_approvers ap ON LOWER(ap.approver_id) = LOWER(e.approved_by) AND ap.active = 1
ORDER BY e.exception_id"""

SQL_ESCALATIONS = """SELECT escalation_id, vulnerability_id, escalated_to, escalated_at, status, reviewed_by, reviewed_at
FROM vuln_escalations
ORDER BY vulnerability_id, escalated_at"""

CHECK_QUERIES: dict[str, list[str]] = {
    "Q1": [SQL_ASSETS_AND_SCANS],
    "Q2": [SQL_SLA_POLICY, SQL_VULNERABILITIES, SQL_EXCEPTIONS],
    "Q3": [SQL_SLA_POLICY, SQL_VULNERABILITIES, SQL_EXCEPTIONS, SQL_ESCALATIONS],
    "Q4": [SQL_EXCEPTIONS],
}


def _display_sql(check_id: str) -> str:
    """The exact statements a check executes, in order, as shown in the UI."""
    return ";\n\n".join(CHECK_QUERIES[check_id]) + ";"


SQL_Q1_REGULAR_SCANNING = _display_sql("Q1")
SQL_Q2_REMEDIATION_SLA = _display_sql("Q2")
SQL_Q3_ESCALATION = _display_sql("Q3")
SQL_Q4_EXCEPTION_GOVERNANCE = _display_sql("Q4")


# ==============================================================================
# RULE EVALUATION (deterministic, in Python)
# ==============================================================================

_REMEDIATED = ("PATCHED", "CLOSED")


def _d10(value: Any) -> str | None:
    """ISO date part of a stored date/timestamp, or None."""
    if value is None:
        return None
    s = str(value)[:10]
    return s or None


def _days_between(later: str | None, earlier: str | None) -> int | None:
    if not later or not earlier:
        return None
    try:
        return (datetime.date.fromisoformat(later) - datetime.date.fromisoformat(earlier)).days
    except ValueError:
        return None


def _add_days(day: str | None, n: int | None) -> str | None:
    if not day or n is None:
        return None
    try:
        return (datetime.date.fromisoformat(day) + datetime.timedelta(days=int(n))).isoformat()
    except ValueError:
        return None


def _nth_business_day_after(day: str | None, n: int) -> str | None:
    """The n-th Monday-Friday date strictly after `day`."""
    if not day:
        return None
    try:
        cur = datetime.date.fromisoformat(day)
    except ValueError:
        return None
    count = 0
    while True:
        cur += datetime.timedelta(days=1)
        if cur.weekday() < 5:
            count += 1
            if count >= max(int(n), 1):
                return cur.isoformat()


def _blank(value: Any) -> bool:
    return value is None or str(value).strip() == ""


def _upper(value: Any) -> str | None:
    return None if value is None else str(value).upper()


def _in_scope(asset: dict[str, Any], targets: list[str]) -> bool:
    if not targets:
        return asset.get("in_scope") == 1
    t = {x.lower() for x in targets}
    return str(asset.get("database_name") or "").lower() in t or str(asset.get("asset_id") or "").lower() in t


def _query(conn: sqlite3.Connection, sql: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    validate_read_only_sql(sql)
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


def _evaluate_exceptions(rows: list[dict[str, Any]], p: dict[str, Any]) -> list[dict[str, Any]]:
    as_of = p["as_of"]
    max_days = p["exception_max_days"]
    cc_required_sev = {s.upper() for s in json.loads(p["cc_required_severities"])}
    out = []
    for r in rows:
        status = _upper(r["status"])
        severity = _upper(r["severity"])
        is_kev = int(r["is_kev"] or 0)
        requested = _d10(r["requested_at"])
        expires = _d10(r["expires_at"])
        missing_approver = 1 if _blank(r["approved_by"]) else 0
        missing_approved_at = 1 if _blank(r["approved_at"]) else 0
        missing_cc = 1 if _blank(r["compensating_control"]) else 0
        authorized = 1 if r["approver_role"] is not None else 0
        cc_required = 1 if (severity in cc_required_sev or is_kev == 1) else 0
        duration = _days_between(expires, requested)
        to_expiry = _days_between(expires, as_of)

        if r["linked_vulnerability_id"] is None:
            validity = "ORPHAN_EXCEPTION"
        elif status == "PENDING_APPROVAL":
            validity = "PENDING_APPROVAL"
        elif status == "REJECTED":
            validity = "REJECTED"
        elif status not in ("APPROVED", "EXPIRED"):
            validity = "UNKNOWN_STATUS"
        elif missing_approver:
            validity = "APPROVED_WITHOUT_APPROVER"
        elif not authorized:
            validity = "UNAUTHORIZED_APPROVER"
        elif missing_approved_at:
            validity = "MISSING_APPROVAL_TIMESTAMP"
        elif cc_required and missing_cc:
            validity = "MISSING_COMPENSATING_CONTROL"
        elif not expires:
            validity = "MISSING_EXPIRY"
        elif status == "EXPIRED" or expires < as_of:
            validity = "EXPIRED"
        elif duration is not None and duration > max_days:
            validity = "DURATION_EXCEEDS_POLICY"
        else:
            validity = "VALID"

        finding_status = _upper(r["finding_status"])
        if validity == "EXPIRED" and finding_status in _REMEDIATED:
            result = "EXPIRED_FINDING_REMEDIATED"
        elif validity == "REJECTED":
            result = "REJECTED_NOT_IN_EFFECT"
        else:
            result = validity

        issues = []
        approved_like = status in ("APPROVED", "EXPIRED")
        if status == "PENDING_APPROVAL":
            issues.append("awaiting approval decision")
        if approved_like and missing_approver:
            issues.append("no approver recorded")
        if approved_like and not missing_approver and not authorized:
            issues.append(f"approver {r['approved_by']} is not on the authorised approver list")
        if approved_like and missing_approved_at:
            issues.append("no approval timestamp")
        if cc_required and missing_cc:
            issues.append("compensating control required but missing")
        if not expires:
            issues.append("no expiry date")
        elif expires < as_of:
            issues.append(f"expired on {expires}")
        if duration is not None and duration > max_days:
            issues.append(f"duration {duration}d exceeds {max_days}d limit")

        out.append({
            "exception_id": r["exception_id"],
            "finding_id": r["finding_id"],
            "asset_id": r["asset_id"],
            "severity": severity,
            "is_kev": is_kev,
            "finding_status": finding_status,
            "exception_status": status,
            "requested_by": r["requested_by"],
            "requested_at": requested,
            "approved_by": r["approved_by"],
            "approver_role": r["approver_role"],
            "approver_authorized": authorized,
            "approved_at": r["approved_at"],
            "compensating_control_required": cc_required,
            "compensating_control": r["compensating_control"],
            "expires_at": expires,
            "duration_days": duration,
            "days_to_expiry": to_expiry,
            "justification": r["justification"],
            "validity": validity,
            "exception_result": result,
            "issues": "; ".join(issues),
        })
    return out


def _evaluate_findings(
    vulns: list[dict[str, Any]], sla_rows: list[dict[str, Any]], p: dict[str, Any]
) -> list[dict[str, Any]]:
    """In-scope, governed vulnerabilities with their SLA basis and remediation deadline."""
    sla = {r["sla_key"]: r["sla_days"] for r in sla_rows}
    governed = {s.upper() for s in json.loads(p["governed_severities"])}
    targets = json.loads(p["scope_targets"])
    out = []
    for v in vulns:
        if not _in_scope(v, targets):
            continue
        severity = _upper(v["severity"])
        is_kev = int(v["is_kev"] or 0)
        if severity not in governed and is_kev != 1:
            continue
        basis = "KEV" if is_kev == 1 else severity
        sla_days = sla.get("KEV") if is_kev == 1 else sla.get(severity or "")
        discovered = _d10(v["discovered_at"])
        out.append({
            **v,
            "severity": severity,
            "is_kev": is_kev,
            "status": _upper(v["status"]),
            "discovered_at": discovered,
            "remediated_at": _d10(v["patched_at"]),
            "sla_basis": basis,
            "sla_days": sla_days,
            "remediation_deadline": _add_days(discovered, sla_days) if sla_days is not None else None,
        })
    return out


def _exception_index(exc_rows: list[dict[str, Any]]) -> tuple[dict[str, str], dict[str, str]]:
    valid: dict[str, str] = {}
    summary: dict[str, list[str]] = {}
    for e in exc_rows:
        fid = e["finding_id"]
        if e["validity"] == "VALID" and (fid not in valid or e["exception_id"] < valid[fid]):
            valid[fid] = e["exception_id"]
        summary.setdefault(fid, []).append(f"{e['exception_id']} ({e['validity']})")
    return valid, {k: ", ".join(v) for k, v in summary.items()}


def _eval_q1(conn: sqlite3.Connection, p: dict[str, Any]) -> list[dict[str, Any]]:
    targets = json.loads(p["scope_targets"])
    max_age_for = {
        "DAILY": p["daily_scan_max_age_days"],
        "WEEKLY": p["weekly_scan_max_age_days"],
        "MONTHLY": p["monthly_scan_max_age_days"],
    }
    assets: dict[str, dict[str, Any]] = {}
    scans: dict[str, list[dict[str, Any]]] = {}
    for r in _query(conn, SQL_ASSETS_AND_SCANS, p):
        assets.setdefault(r["asset_id"], r)
        if r["scan_id"] is not None and (_upper(r["scan_type"]) or "SCHEDULED") == "SCHEDULED":
            scans.setdefault(r["asset_id"], []).append(r)

    out = []
    for asset_id in sorted(assets):
        a = assets[asset_id]
        if not _in_scope(a, targets):
            continue
        freq = _upper(a["scan_frequency"])
        max_age = max_age_for.get(freq or "")
        sched = scans.get(asset_id, [])
        ok = sorted((s for s in sched if _upper(s["status"]) == "COMPLETED"), key=lambda s: s["start_time"])
        latest = max(sched, key=lambda s: (s["start_time"], s["scan_id"])) if sched else None
        last_success = ok[-1]["start_time"] if ok else None
        gaps = [_days_between(_d10(b["start_time"]), _d10(a_["start_time"])) for a_, b in zip(ok, ok[1:])]
        gaps = [g for g in gaps if g is not None]
        max_gap = max(gaps) if gaps else None
        days_since = _days_between(p["as_of"], _d10(last_success))
        latest_status = _upper(latest["status"]) if latest else None

        if max_age is None:
            code = "INCONCLUSIVE_UNKNOWN_FREQUENCY"
        elif not sched:
            code = "NEVER_SCANNED"
        elif latest_status != "COMPLETED" and (last_success is None or days_since > max_age):
            code = "LATEST_SCAN_FAILED_AND_OVERDUE"
        elif last_success is None:
            code = "NO_SUCCESSFUL_SCAN"
        elif days_since > max_age:
            code = "SCAN_OVERDUE"
        elif latest_status != "COMPLETED":
            code = "LATEST_SCAN_FAILED"
        elif max_gap is not None and max_gap > max_age:
            code = "HISTORICAL_SCAN_GAP"
        else:
            code = "COMPLIANT"

        out.append({
            "asset_id": asset_id,
            "database_name": a["database_name"],
            "tier": a["tier"],
            "scan_frequency": freq,
            "max_scan_age_days": max_age,
            "total_scheduled_scans": len(sched),
            "successful_scans": len(ok),
            "unsuccessful_scans": len(sched) - len(ok),
            "latest_scan_id": latest["scan_id"] if latest else None,
            "latest_scan_status": latest_status,
            "latest_scan_at": latest["start_time"] if latest else None,
            "last_successful_scan_at": last_success,
            "days_since_successful_scan": days_since,
            "next_scan_due": _add_days(_d10(last_success), max_age) if last_success and max_age is not None else None,
            "max_historical_gap_days": max_gap,
            "scan_result": code,
        })
    return out


def _eval_q2(conn: sqlite3.Connection, p: dict[str, Any]) -> list[dict[str, Any]]:
    as_of = p["as_of"]
    findings = _evaluate_findings(_query(conn, SQL_VULNERABILITIES, p), _query(conn, SQL_SLA_POLICY, p), p)
    valid_exc, exc_summary = _exception_index(_evaluate_exceptions(_query(conn, SQL_EXCEPTIONS, p), p))
    out = []
    for f in findings:
        deadline, rem, status = f["remediation_deadline"], f["remediated_at"], f["status"]
        remediated = status in _REMEDIATED
        vid = f["vulnerability_id"]
        if deadline is None:
            overdue = None
        elif remediated and rem and rem > deadline:
            overdue = _days_between(rem, deadline)
        elif not remediated and as_of > deadline:
            overdue = _days_between(as_of, deadline)
        else:
            overdue = 0

        if deadline is None:
            code = "INCONCLUSIVE_NO_SLA"
        elif remediated and rem is None:
            code = "INCONCLUSIVE_MISSING_REMEDIATION_DATE"
        elif remediated and rem <= deadline:
            code = "REMEDIATED_ON_TIME"
        elif remediated:
            code = "REMEDIATED_LATE"
        elif as_of <= deadline:
            code = "WITHIN_SLA"
        elif vid in valid_exc:
            code = "OVERDUE_EXCEPTION_COVERED"
        elif vid in exc_summary:
            code = "OVERDUE_EXCEPTION_INVALID"
        else:
            code = "OVERDUE"

        out.append({
            "vulnerability_id": vid,
            "asset_id": f["asset_id"],
            "database_name": f["database_name"],
            "cve_id": f["cve_id"],
            "severity": f["severity"],
            "is_kev": f["is_kev"],
            "status": status,
            "sla_basis": f["sla_basis"],
            "sla_days": f["sla_days"],
            "discovered_at": f["discovered_at"],
            "remediation_deadline": deadline,
            "remediated_at": rem,
            "age_days": _days_between(rem if remediated and rem else as_of, f["discovered_at"]),
            "days_to_deadline": _days_between(deadline, as_of),
            "days_overdue": overdue,
            "valid_exception_id": valid_exc.get(vid),
            "exceptions_on_record": exc_summary.get(vid),
            "sla_result": code,
        })
    return out


def _eval_q3(conn: sqlite3.Connection, p: dict[str, Any]) -> list[dict[str, Any]]:
    as_of = p["as_of"]
    findings = _evaluate_findings(_query(conn, SQL_VULNERABILITIES, p), _query(conn, SQL_SLA_POLICY, p), p)
    valid_exc, _ = _exception_index(_evaluate_exceptions(_query(conn, SQL_EXCEPTIONS, p), p))
    latest_esc: dict[str, dict[str, Any]] = {}
    for e in _query(conn, SQL_ESCALATIONS, p):
        cur = latest_esc.get(e["vulnerability_id"])
        if cur is None or (str(e["escalated_at"]), e["escalation_id"]) > (str(cur["escalated_at"]), cur["escalation_id"]):
            latest_esc[e["vulnerability_id"]] = e

    out = []
    for f in findings:
        deadline = f["remediation_deadline"]
        if f["status"] in _REMEDIATED or deadline is None or not as_of > deadline:
            continue
        vid = f["vulnerability_id"]
        manager = f["responsible_manager"]
        valid = valid_exc.get(vid)
        due = _nth_business_day_after(_add_days(deadline, 1), p["escalation_business_days"])
        e = latest_esc.get(vid)
        esc_status = _upper(e["status"]) if e else None
        esc_day = _d10(e["escalated_at"]) if e else None
        ack_due = _nth_business_day_after(esc_day, p["escalation_ack_business_days"]) if e else None
        acknowledged = bool(e) and not _blank(e["reviewed_by"]) and e["reviewed_at"] is not None
        wrong_to = bool(e) and str(e["escalated_to"]).strip().lower() != str(manager or "").strip().lower()

        if valid:
            code = "NOT_REQUIRED_VALID_EXCEPTION"
        elif _blank(manager):
            code = "INCONCLUSIVE_NO_RESPONSIBLE_MANAGER"
        elif not e and due and as_of > due:
            code = "MISSING_ESCALATION"
        elif not e:
            code = "ESCALATION_DUE"
        elif esc_status in ("WITHDRAWN", "CANCELLED", "REJECTED"):
            code = "ESCALATION_NOT_ACTIVE"
        elif wrong_to:
            code = "WRONG_RECIPIENT"
        elif due and esc_day and esc_day > due:
            code = "ESCALATED_LATE"
        elif acknowledged:
            code = "ESCALATED_ACKNOWLEDGED"
        elif ack_due and as_of > ack_due:
            code = "ESCALATED_NOT_ACKNOWLEDGED"
        else:
            code = "ESCALATED_AWAITING_ACKNOWLEDGEMENT"

        issues = []
        if not valid and not e:
            issues.append(f"no escalation on record (due {due or '?'})")
        if e and esc_status in ("WITHDRAWN", "CANCELLED", "REJECTED"):
            issues.append(f"latest escalation is {esc_status}")
        if e and wrong_to:
            issues.append(f"sent to {e['escalated_to']} instead of {manager or '?'}")
        if e and due and esc_day and esc_day > due:
            issues.append(f"escalated {esc_day}, after due date {due}")
        if e and _blank(e["reviewed_by"]):
            issues.append(f"not acknowledged (due {ack_due or '?'})")

        out.append({
            "vulnerability_id": vid,
            "asset_id": f["asset_id"],
            "database_name": f["database_name"],
            "cve_id": f["cve_id"],
            "severity": f["severity"],
            "is_kev": f["is_kev"],
            "status": f["status"],
            "remediation_deadline": deadline,
            "days_overdue": _days_between(as_of, deadline),
            "valid_exception_id": valid,
            "asset_owner": f["asset_owner"],
            "responsible_manager": manager,
            "escalation_due_date": due,
            "escalation_id": e["escalation_id"] if e else None,
            "escalated_to": e["escalated_to"] if e else None,
            "escalated_at": e["escalated_at"] if e else None,
            "escalation_status": esc_status,
            "acknowledged_by": e["reviewed_by"] if e else None,
            "acknowledged_at": e["reviewed_at"] if e else None,
            "acknowledgement_due_date": ack_due,
            "escalation_result": code,
            "issues": "; ".join(issues),
        })
    return out


def _eval_q4(conn: sqlite3.Connection, p: dict[str, Any]) -> list[dict[str, Any]]:
    return _evaluate_exceptions(_query(conn, SQL_EXCEPTIONS, p), p)


CHECK_EVALUATORS = {"Q1": _eval_q1, "Q2": _eval_q2, "Q3": _eval_q3, "Q4": _eval_q4}


# ==============================================================================
# CHECK DEFINITIONS
# ==============================================================================

CHECKS: list[dict[str, Any]] = [
    {
        "id": "Q1",
        "requirement_id": "VM-01",
        "key": "regular_scanning",
        "title": "Regular Vulnerability Scanning",
        "short_title": "Regular Scanning",
        "requirement": (
            "Every in-scope asset must have a successful scheduled vulnerability scan within its required "
            "frequency (DAILY ≤ {daily_scan_max_age_days} day(s), WEEKLY ≤ {weekly_scan_max_age_days} day(s)). Failed or incomplete scans do not count, and gaps "
            "between consecutive successful scans must not exceed the frequency."
        ),
        "sql": SQL_Q1_REGULAR_SCANNING,
        "id_column": "asset_id",
        "result_column": "scan_result",
        "result_label": "Scan Status",
        "population": "in-scope assets",
        "pass_codes": {"COMPLIANT"},
        "inconclusive_codes": {"INCONCLUSIVE_UNKNOWN_FREQUENCY"},
        "empty_status": INCONCLUSIVE,
        "columns": [
            ("asset_id", "Asset ID"), ("database_name", "Database Name"), ("tier", "Tier"),
            ("scan_frequency", "Scan Frequency"), ("latest_scan_status", "Latest Scan Status"),
            ("last_successful_scan_at", "Last Successful Scan"), ("days_since_successful_scan", "Days Since Scan"),
            ("max_scan_age_days", "Max Age (Days)"),
        ],
    },
    {
        "id": "Q2",
        "requirement_id": "VM-02",
        "key": "remediation_sla",
        "title": "Vulnerability Remediation SLA",
        "short_title": "Remediation SLA",
        "requirement": (
            "Each vulnerability must be remediated by its deadline (discovery date + SLA days). KEV takes "
            "precedence over severity. A finding is overdue only after the deadline date has passed. Only a "
            "valid, approved, unexpired exception removes an overdue finding from the breach population."
        ),
        "sql": SQL_Q2_REMEDIATION_SLA,
        "id_column": "vulnerability_id",
        "result_column": "sla_result",
        "result_label": "Overdue (Days)",
        "population": "in-scope vulnerabilities",
        "pass_codes": {"REMEDIATED_ON_TIME", "WITHIN_SLA", "OVERDUE_EXCEPTION_COVERED"},
        "inconclusive_codes": {"INCONCLUSIVE_NO_SLA", "INCONCLUSIVE_MISSING_REMEDIATION_DATE"},
        "empty_status": PASS,
        "columns": [
            ("vulnerability_id", "Vulnerability ID"), ("database_name", "Database Name"), ("cve_id", "CVE ID"),
            ("severity", "Severity"), ("is_kev", "KEV"), ("discovered_at", "Discovered Date"),
            ("age_days", "Age (Days)"), ("sla_days", "SLA (Days)"),
        ],
    },
    {
        "id": "Q3",
        "requirement_id": "VM-03",
        "key": "escalation",
        "title": "Escalation of Overdue Vulnerabilities",
        "short_title": "Escalation",
        "requirement": (
            "Every overdue vulnerability without a valid exception must be escalated to the responsible asset "
            "manager (vuln_assets.owner_manager) within the policy window after the SLA breach, and the "
            "escalation must be active and acknowledged."
        ),
        "sql": SQL_Q3_ESCALATION,
        "id_column": "vulnerability_id",
        "result_column": "escalation_result",
        "result_label": "Escalation Status",
        "population": "overdue vulnerabilities",
        "pass_codes": {
            "NOT_REQUIRED_VALID_EXCEPTION", "ESCALATION_DUE",
            "ESCALATED_ACKNOWLEDGED", "ESCALATED_AWAITING_ACKNOWLEDGEMENT",
        },
        "inconclusive_codes": {"INCONCLUSIVE_NO_RESPONSIBLE_MANAGER"},
        "empty_status": PASS,
        "columns": [
            ("vulnerability_id", "Vulnerability ID"), ("database_name", "Database Name"), ("severity", "Severity"),
            ("is_kev", "KEV"), ("remediation_deadline", "SLA Deadline"), ("days_overdue", "Days Overdue"),
            ("responsible_manager", "Responsible Manager"), ("escalated_to", "Escalated To"),
            ("escalated_at", "Escalated At"),
        ],
    },
    {
        "id": "Q4",
        "requirement_id": "VM-04",
        "key": "exception_governance",
        "title": "Exception Governance",
        "short_title": "Exception Governance",
        "requirement": (
            "Every exception in vuln_exceptions must be approved by an authorised approver with an approval "
            "timestamp, carry a compensating control where policy requires one, have an expiry within the "
            "policy limit, and be valid on the evaluation date. Pending exceptions do not cover findings."
        ),
        "sql": SQL_Q4_EXCEPTION_GOVERNANCE,
        "id_column": "exception_id",
        "result_column": "exception_result",
        "result_label": "Governance Issue",
        "population": "exception records",
        "pass_codes": {"VALID", "REJECTED_NOT_IN_EFFECT", "EXPIRED_FINDING_REMEDIATED"},
        "inconclusive_codes": {"ORPHAN_EXCEPTION", "UNKNOWN_STATUS"},
        "empty_status": PASS,
        "columns": [
            ("exception_id", "Exception ID"), ("finding_id", "Vulnerability ID"), ("severity", "Severity"),
            ("exception_status", "Status"), ("approved_by", "Approved By"), ("approved_at", "Approved At"),
            ("compensating_control", "Compensating Control"), ("expires_at", "Expires At"),
        ],
    },
]

CHECKS_BY_ID = {c["id"]: c for c in CHECKS}

# Human-readable reason for each result code.
REASONS: dict[str, str] = {
    # Q1
    "COMPLIANT": "Successful scheduled scan within the required frequency.",
    "NEVER_SCANNED": "In-scope asset has no scheduled scan on record.",
    "LATEST_SCAN_FAILED_AND_OVERDUE": "Latest scheduled scan did not complete and no successful scan exists within the required frequency.",
    "NO_SUCCESSFUL_SCAN": "No scheduled scan of this asset has ever completed successfully.",
    "SCAN_OVERDUE": "Last successful scan is older than the required frequency.",
    "LATEST_SCAN_FAILED": "Latest scheduled scan failed (last success still within frequency).",
    "HISTORICAL_SCAN_GAP": "Gap between consecutive successful scans exceeded the required frequency.",
    "INCONCLUSIVE_UNKNOWN_FREQUENCY": "Asset has no recognised scan frequency; cannot evaluate.",
    # Q2
    "REMEDIATED_ON_TIME": "Remediated on or before the SLA deadline.",
    "REMEDIATED_LATE": "Remediated after the SLA deadline (historical SLA breach).",
    "WITHIN_SLA": "Open, deadline not yet passed.",
    "OVERDUE_EXCEPTION_COVERED": "Past deadline but covered by a valid approved exception.",
    "OVERDUE_EXCEPTION_INVALID": "Past deadline; the exception on record is not valid (expired or defective).",
    "OVERDUE": "Past the SLA deadline with no valid exception.",
    "INCONCLUSIVE_NO_SLA": "No SLA defined for this severity in the policy version.",
    "INCONCLUSIVE_MISSING_REMEDIATION_DATE": "Marked remediated but no remediation date recorded.",
    # Q3
    "NOT_REQUIRED_VALID_EXCEPTION": "Escalation not required: covered by a valid approved exception.",
    "ESCALATION_DUE": "No escalation yet, but the escalation window has not closed. Escalation proposed for approval.",
    "MISSING_ESCALATION": "Escalation window has passed and no escalation exists.",
    "ESCALATION_NOT_ACTIVE": "Latest escalation was withdrawn or cancelled.",
    "WRONG_RECIPIENT": "Escalation was sent to someone other than the responsible asset manager.",
    "ESCALATED_LATE": "Escalated to the correct manager, but after the policy window.",
    "ESCALATED_ACKNOWLEDGED": "Escalated on time to the responsible manager and acknowledged.",
    "ESCALATED_NOT_ACKNOWLEDGED": "Escalated, but not acknowledged within the acknowledgement window.",
    "ESCALATED_AWAITING_ACKNOWLEDGEMENT": "Escalated on time to the responsible manager; acknowledgement still within window.",
    "INCONCLUSIVE_NO_RESPONSIBLE_MANAGER": "Asset has no responsible manager recorded; cannot evaluate.",
    # Q4 (exception governance)
    "VALID": "Approved by an authorised approver, compensating control present, unexpired, within duration limit.",
    "REJECTED_NOT_IN_EFFECT": "Exception was rejected and does not cover the finding.",
    "EXPIRED_FINDING_REMEDIATED": "Exception expired after the finding was remediated.",
    "PENDING_APPROVAL": "Exception has not been approved and does not cover the finding.",
    "APPROVED_WITHOUT_APPROVER": "Marked approved but no approver is recorded.",
    "UNAUTHORIZED_APPROVER": "Approver is not on the authorised exception approver list.",
    "MISSING_APPROVAL_TIMESTAMP": "Marked approved but no approval timestamp.",
    "MISSING_COMPENSATING_CONTROL": "Policy requires a compensating control and none is recorded.",
    "MISSING_EXPIRY": "Exception has no expiry date.",
    "EXPIRED": "Exception expired while the finding is still open.",
    "DURATION_EXCEEDS_POLICY": "Exception duration exceeds the policy maximum.",
    "ORPHAN_EXCEPTION": "Exception references a vulnerability that does not exist.",
    "UNKNOWN_STATUS": "Exception status is not recognised.",
}

ISSUE_COLUMNS = {"Q3": "issues", "Q4": "issues"}

PROPOSABLE_ESCALATION_CODES = {"MISSING_ESCALATION", "ESCALATION_DUE", "ESCALATION_NOT_ACTIVE", "WRONG_RECIPIENT"}


# ==============================================================================
# READ-ONLY EXECUTION
# ==============================================================================

_FORBIDDEN_TOKENS = {
    "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "REPLACE", "ATTACH",
    "DETACH", "PRAGMA", "VACUUM", "REINDEX", "TRUNCATE", "GRANT",
}


def validate_read_only_sql(sql: str) -> None:
    """Reject anything other than a single SELECT / WITH statement."""
    text = sql.strip().rstrip(";").strip()
    upper = text.upper()
    if not (upper.startswith("SELECT") or upper.startswith("WITH")):
        raise ValueError("Only SELECT / WITH queries may be executed during evaluation.")
    # Ignore string literals when looking for statement separators and write keywords.
    no_strings = re.sub(r"'[^']*'", "''", upper)
    if ";" in no_strings or "--" in no_strings or "/*" in no_strings:
        raise ValueError("Multiple SQL statements and SQL comments are not allowed.")
    tokens = set(re.findall(r"\b[A-Z_]+\b", no_strings))
    bad = tokens & _FORBIDDEN_TOKENS
    if bad:
        raise ValueError(f"Write or administrative keyword(s) not allowed: {sorted(bad)}")


def open_read_only(db_path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(db_path or CORE_DB_PATH)
    if not path.exists():
        raise FileNotFoundError(f"Database not found: {path}")
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = 1")
    return conn


def _required_tables() -> dict[str, list[str]]:
    return {
        "Q1": ["vuln_assets", "vuln_scan_runs"],
        "Q2": ["vuln_assets", "db_vulnerabilities", "vuln_sla_policy", "vuln_exceptions", "vuln_exception_approvers"],
        "Q3": ["vuln_assets", "db_vulnerabilities", "vuln_sla_policy", "vuln_exceptions", "vuln_exception_approvers", "vuln_escalations"],
        "Q4": ["vuln_exceptions", "db_vulnerabilities", "vuln_exception_approvers"],
    }


def _missing_tables(conn: sqlite3.Connection, names: list[str]) -> list[str]:
    existing = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    return [n for n in names if n not in existing]


# ==============================================================================
# PARAMETERS & POLICY
# ==============================================================================

def build_parameters(
    as_of: datetime.date,
    policy_version: str,
    rules: dict[str, Any] | None = None,
    scope_targets: list[str] | None = None,
) -> dict[str, Any]:
    """Resolve every bound parameter used by the four checks."""
    rules = rules or {}
    params: dict[str, Any] = {
        "as_of": as_of.isoformat(),
        "policy_version": policy_version,
        "scope_targets": json.dumps([str(s) for s in (scope_targets or [])]),
    }
    for key, meta in DEFAULT_PARAMETERS.items():
        val = rules.get(key)
        params[key] = int(val) if val not in (None, "") else int(meta["value"])

    governed = rules.get("governed_severities")
    if not isinstance(governed, list) or not governed:
        governed = ALL_SEVERITIES
    params["governed_severities"] = json.dumps([str(s).upper() for s in governed])

    cc_req = rules.get("cc_required_severities")
    if not isinstance(cc_req, list):
        # Default policy clause 8: every exception requires a compensating control.
        cc_req = ALL_SEVERITIES
    params["cc_required_severities"] = json.dumps([str(s).upper() for s in cc_req])
    return params


def describe_parameters(params: dict[str, Any], rules: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    rules = rules or {}
    out = []
    for key, meta in DEFAULT_PARAMETERS.items():
        from_policy = rules.get(key) not in (None, "")
        out.append({
            "name": key,
            "value": params.get(key),
            "source": "Extracted from the control text" if from_policy else meta["source"],
        })
    return out


def sla_values_from_rules(rules: dict[str, Any] | None) -> dict[str, int]:
    rules = rules or {}
    mapping = {"KEV": "sla_kev", "CRITICAL": "sla_critical", "HIGH": "sla_high", "MEDIUM": "sla_medium", "LOW": "sla_low"}
    values = {}
    for key, rule_key in mapping.items():
        raw = rules.get(rule_key)
        values[key] = int(raw) if raw not in (None, "") else DEFAULT_SLA_DAYS[key]
    return values


def ensure_sla_policy_version(
    conn: sqlite3.Connection,
    sla_values: dict[str, int],
    source: str,
    as_of: datetime.date,
) -> str:
    """Return the policy_version whose SLA days equal `sla_values`, registering a new version if needed.

    Idempotent: the same values always resolve to the same existing version.
    """
    rows = conn.execute("SELECT policy_version, sla_key, sla_days FROM vuln_sla_policy").fetchall()
    versions: dict[str, dict[str, int]] = {}
    for r in rows:
        versions.setdefault(r[0], {})[r[1]] = int(r[2])
    for ver in sorted(versions):
        if all(versions[ver].get(k) == sla_values[k] for k in SLA_KEYS):
            return ver

    digest = hashlib.sha256(json.dumps(sla_values, sort_keys=True).encode()).hexdigest()[:8]
    new_version = f"VULN-SLA-{digest}"
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with conn:
        conn.executemany(
            """INSERT OR IGNORE INTO vuln_sla_policy
               (policy_version, sla_key, sla_days, effective_from, source, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            [(new_version, k, int(sla_values[k]), as_of.isoformat(), source, now_iso) for k in SLA_KEYS],
        )
    return new_version


def read_policy_version(conn: sqlite3.Connection, policy_version: str) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT sla_key, sla_days, effective_from, source FROM vuln_sla_policy WHERE policy_version = ?",
        (policy_version,),
    ).fetchall()
    return {
        "policy_version": policy_version,
        "sla_days": {r[0]: r[1] for r in rows},
        "effective_from": rows[0][2] if rows else None,
        "source": rows[0][3] if rows else None,
        "kev_precedence": True,
    }


# ==============================================================================
# EVALUATION
# ==============================================================================

def _outcome_for(check: dict[str, Any], code: str | None) -> str:
    if code in check["pass_codes"]:
        return PASS
    if code in check["inconclusive_codes"] or code is None:
        return INCONCLUSIVE
    return FAIL


def _short_result(check_id: str, r: dict[str, Any]) -> str:
    """Compact text for the highlighted result column in the Review table."""
    code = r.get("result_code") or ""
    if check_id == "Q1":
        days, max_age = r.get("days_since_successful_scan"), r.get("max_scan_age_days")
        return {
            "COMPLIANT": f"Compliant ({days}d ago)" if days is not None else "Compliant",
            "NEVER_SCANNED": "Never scanned",
            "LATEST_SCAN_FAILED_AND_OVERDUE": (
                f"Scan failed · +{days - max_age}d overdue" if days is not None and max_age is not None
                else "Scan failed · no successful scan"
            ),
            "NO_SUCCESSFUL_SCAN": "No successful scan",
            "SCAN_OVERDUE": f"+{(days or 0) - (max_age or 0)}d overdue",
            "LATEST_SCAN_FAILED": "Latest scan failed",
            "HISTORICAL_SCAN_GAP": f"Gap of {r.get('max_historical_gap_days')}d",
            "INCONCLUSIVE_UNKNOWN_FREQUENCY": "Unknown frequency",
        }.get(code, code)
    if check_id == "Q2":
        over, left = r.get("days_overdue"), r.get("days_to_deadline")
        return {
            "OVERDUE": f"+{over}d overdue",
            "OVERDUE_EXCEPTION_INVALID": f"+{over}d overdue (exception invalid)",
            "OVERDUE_EXCEPTION_COVERED": f"Covered by {r.get('valid_exception_id')}",
            "WITHIN_SLA": "Due today" if left == 0 else f"{left}d remaining",
            "REMEDIATED_ON_TIME": "Remediated on time",
            "REMEDIATED_LATE": f"Remediated {over}d late",
            "INCONCLUSIVE_NO_SLA": "No SLA defined",
            "INCONCLUSIVE_MISSING_REMEDIATION_DATE": "No remediation date",
        }.get(code, code)
    if check_id == "Q3":
        return {
            "NOT_REQUIRED_VALID_EXCEPTION": f"Not required ({r.get('valid_exception_id')})",
            "ESCALATION_DUE": f"Due by {r.get('escalation_due_date')}",
            "MISSING_ESCALATION": "Missing escalation",
            "ESCALATION_NOT_ACTIVE": "Escalation withdrawn",
            "WRONG_RECIPIENT": "Wrong recipient",
            "ESCALATED_LATE": "Escalated late",
            "ESCALATED_ACKNOWLEDGED": "Acknowledged",
            "ESCALATED_NOT_ACKNOWLEDGED": "Not acknowledged",
            "ESCALATED_AWAITING_ACKNOWLEDGEMENT": "Awaiting acknowledgement",
            "INCONCLUSIVE_NO_RESPONSIBLE_MANAGER": "No manager on record",
        }.get(code, code)
    if check_id == "Q4":
        label = {
            "VALID": "None",
            "REJECTED_NOT_IN_EFFECT": "Rejected (not in effect)",
            "EXPIRED_FINDING_REMEDIATED": "Expired after remediation",
            "PENDING_APPROVAL": "Pending approval",
            "APPROVED_WITHOUT_APPROVER": "No approver",
            "UNAUTHORIZED_APPROVER": "Unauthorised approver",
            "MISSING_APPROVAL_TIMESTAMP": "No approval date",
            "MISSING_COMPENSATING_CONTROL": "No compensating control",
            "MISSING_EXPIRY": "No expiry date",
            "EXPIRED": f"Expired {r.get('expires_at')}",
            "DURATION_EXCEEDS_POLICY": f"{r.get('duration_days')}d exceeds limit",
            "ORPHAN_EXCEPTION": "Unknown vulnerability",
            "UNKNOWN_STATUS": "Unknown status",
        }.get(code, code)
        if (code != "MISSING_COMPENSATING_CONTROL" and r.get("compensating_control_required") == 1
                and not (r.get("compensating_control") or "").strip() and code not in ("VALID",)):
            label += " · no compensating control"
        return label
    return code


def _explain(check: dict[str, Any], status: str, rows: list[dict[str, Any]]) -> str:
    n = len(rows)
    pop = check["population"]
    if n == 0:
        if status == INCONCLUSIVE:
            return f"No {pop} were found, so the requirement could not be tested."
        return f"No {pop} in the evaluated population; nothing to test."
    fails = [r for r in rows if r["row_outcome"] == FAIL]
    inc = [r for r in rows if r["row_outcome"] == INCONCLUSIVE]
    idc = check["id_column"]
    parts = [f"{n} {pop} evaluated: {n - len(fails) - len(inc)} passed, {len(fails)} failed, {len(inc)} need investigation."]
    if fails:
        parts.append("Failures: " + "; ".join(f"{r.get(idc)} ({r['result_code']})" for r in fails) + ".")
    if inc:
        parts.append("Needs investigation: " + "; ".join(f"{r.get(idc)} ({r['result_code']})" for r in inc) + ".")
    return " ".join(parts)


def _requirement_text(check: dict[str, Any], params: dict[str, Any]) -> str:
    """Requirement wording with the thresholds this run was actually tested against."""
    text = check["requirement"]
    for key in ("daily_scan_max_age_days", "weekly_scan_max_age_days"):
        text = text.replace("{" + key + "}", str(params.get(key)))
    return text


def run_check(conn: sqlite3.Connection, check_id: str, params: dict[str, Any]) -> dict[str, Any]:
    check = CHECKS_BY_ID[check_id]
    sql = check["sql"]
    executed_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    base = {
        "id": check["id"],
        "requirement_id": check["requirement_id"],
        "key": check["key"],
        "title": check["title"],
        "short_title": check["short_title"],
        "requirement": _requirement_text(check, params),
        "sql": sql,
        "queries": list(CHECK_QUERIES[check_id]),
        "params": params,
        "executed_at": executed_at,
        "id_column": check["id_column"],
        "result_column": check["result_column"],
        "result_label": check["result_label"],
        "population": check["population"],
        "columns": [{"key": k, "label": label} for k, label in check["columns"]],
    }
    try:
        missing = _missing_tables(conn, _required_tables()[check_id])
        if missing:
            raise LookupError(f"Required table(s) missing: {', '.join(missing)}")
        rows = CHECK_EVALUATORS[check_id](conn, params)
    except Exception as exc:  # explicit INCONCLUSIVE on any execution problem
        return {
            **base,
            "status": INCONCLUSIVE,
            "error": f"{type(exc).__name__}: {exc}",
            "explanation": f"The check could not be executed ({type(exc).__name__}: {exc}); result is INCONCLUSIVE.",
            "records_evaluated": 0,
            "passing_count": 0,
            "failing_count": 0,
            "inconclusive_count": 0,
            "rows": [],
        }

    issue_col = ISSUE_COLUMNS.get(check_id)
    for r in rows:
        code = r.get(check["result_column"])
        r["result_code"] = code
        r["row_outcome"] = _outcome_for(check, code)
        reason = REASONS.get(code or "", code or "")
        extra = r.get(issue_col) if issue_col else None
        r["reason"] = f"{reason} ({extra})" if extra and r["row_outcome"] != PASS else reason
        r["result_display"] = _short_result(check_id, r)

    fails = sum(1 for r in rows if r["row_outcome"] == FAIL)
    incs = sum(1 for r in rows if r["row_outcome"] == INCONCLUSIVE)
    if not rows:
        status = check["empty_status"]
    elif fails:
        status = FAIL
    elif incs:
        status = INCONCLUSIVE
    else:
        status = PASS

    return {
        **base,
        "status": status,
        "error": None,
        "explanation": _explain(check, status, rows),
        "records_evaluated": len(rows),
        "passing_count": len(rows) - fails - incs,
        "failing_count": fails,
        "inconclusive_count": incs,
        "rows": rows,
    }


def aggregate_overall(checks: list[dict[str, Any]]) -> dict[str, Any]:
    statuses = [c["status"] for c in checks]
    n_pass = statuses.count(PASS)
    n_fail = statuses.count(FAIL)
    n_inc = statuses.count(INCONCLUSIVE)
    if n_fail:
        overall = FAIL
    elif n_inc:
        overall = INCONCLUSIVE
    else:
        overall = PASS
    failed = [c["short_title"] for c in checks if c["status"] == FAIL]
    inconclusive = [c["short_title"] for c in checks if c["status"] == INCONCLUSIVE]
    if overall == PASS:
        rationale = f"All {len(checks)} mandatory requirements passed."
    elif overall == FAIL:
        rationale = f"{n_fail} of {len(checks)} mandatory requirements failed: {', '.join(failed)}."
        if inconclusive:
            rationale += f" Evidence limitations also prevented a conclusion on: {', '.join(inconclusive)}."
    else:
        rationale = f"No requirement failed, but {n_inc} could not be concluded: {', '.join(inconclusive)}."
    return {
        "overall_result": overall,
        "total_requirements": len(checks),
        "passed": n_pass,
        "failed": n_fail,
        "inconclusive": n_inc,
        "rationale": rationale,
        "evidence_limitations": inconclusive,
    }


def evaluate_control(
    as_of: datetime.date,
    policy_version: str,
    rules: dict[str, Any] | None = None,
    scope_targets: list[str] | None = None,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Run all four checks independently on a read-only connection."""
    params = build_parameters(as_of, policy_version, rules, scope_targets)
    conn = open_read_only(db_path)
    try:
        checks = [run_check(conn, c["id"], params) for c in CHECKS]
        try:
            policy = read_policy_version(conn, policy_version)
        except sqlite3.Error as exc:
            policy = {"policy_version": policy_version, "error": str(exc)}
    finally:
        conn.close()
    return {
        "control_id": "CTL" + "-" + "VULN-001",
        "as_of": as_of.isoformat(),
        "evaluated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "review_executed": True,
        "policy": policy,
        "parameters": describe_parameters(params, rules),
        "checks": checks,
        "summary": aggregate_overall(checks),
        "proposed_actions": build_proposed_actions(checks),
        "exception_issues": build_exception_issues(checks),
    }


# ==============================================================================
# APPROVAL SUPPORT
# ==============================================================================

def build_proposed_actions(checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Escalation actions a human must approve or reject. Nothing is created here."""
    q3 = next((c for c in checks if c["id"] == "Q3"), None)
    if not q3:
        return []
    actions = []
    for r in q3["rows"]:
        if r.get("result_code") not in PROPOSABLE_ESCALATION_CODES:
            continue
        actions.append({
            "action_id": f"ESCALATE-{r['vulnerability_id']}",
            "action_type": "ESCALATE_OVERDUE_VULNERABILITY",
            "vulnerability_id": r["vulnerability_id"],
            "finding_id": r["vulnerability_id"],
            "asset_id": r.get("asset_id"),
            "database_name": r.get("database_name"),
            "cve_id": r.get("cve_id"),
            "severity": r.get("severity"),
            "is_kev": r.get("is_kev"),
            "remediation_deadline": r.get("remediation_deadline"),
            "days_overdue": r.get("days_overdue"),
            "owner": r.get("asset_owner"),
            "escalate_to": r.get("responsible_manager"),
            "owner_manager": r.get("responsible_manager"),
            "escalation_due_date": r.get("escalation_due_date"),
            "current_escalation_id": r.get("escalation_id"),
            "current_escalated_to": r.get("escalated_to"),
            "trigger": r.get("result_code"),
            "reason": r.get("reason"),
        })
    return actions


def build_exception_issues(checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    q5 = next((c for c in checks if c["id"] == "Q4"), None)
    if not q5:
        return []
    return [
        {
            "item_id": f"EXCEPTION-{r['exception_id']}",
            "exception_id": r["exception_id"],
            "finding_id": r.get("finding_id"),
            "severity": r.get("severity"),
            "exception_status": r.get("exception_status"),
            "approved_by": r.get("approved_by"),
            "compensating_control": r.get("compensating_control"),
            "expires_at": r.get("expires_at"),
            "justification": r.get("justification"),
            "requested_by": r.get("requested_by"),
            "result_code": r.get("result_code"),
            "row_outcome": r.get("row_outcome"),
            "reason": r.get("reason"),
        }
        for r in q5["rows"]
        if r.get("row_outcome") != PASS
    ]


def record_review_decisions(
    conn: sqlite3.Connection,
    run_id: str,
    gate_id: str | None,
    reviewer: str,
    proposed_actions: list[dict[str, Any]],
    decisions: dict[str, dict[str, Any]],
    exception_notes: dict[str, str] | None = None,
    overall_comment: str = "",
) -> dict[str, Any]:
    """Persist a reviewer's decisions in one transaction.

    - Every proposed action needs APPROVED or REJECTED; a rejection needs a reason.
    - An approved escalation creates a SUBMITTED vuln_escalations row, unless an active escalation to the
      same responsible manager already exists (no duplicates). Acknowledgement fields are left empty.
    - Exceptions and vulnerability statuses are never changed here.
    - Re-submitting decisions for the same run is rejected; the original decisions stand.
    """
    exception_notes = exception_notes or {}
    if not reviewer or not str(reviewer).strip():
        raise ValueError("Reviewer identity is required.")

    existing = conn.execute(
        "SELECT COUNT(*) FROM vuln_review_decisions WHERE run_id = ?", (run_id,)
    ).fetchone()[0]
    if existing:
        raise FileExistsError(f"Review decisions for run {run_id} are already recorded.")

    errors = []
    for act in proposed_actions:
        d = decisions.get(act["action_id"]) or {}
        decision = str(d.get("decision") or "").upper()
        if decision not in ("APPROVED", "REJECTED"):
            errors.append(f"{act['action_id']}: decision must be APPROVED or REJECTED")
        elif decision == "REJECTED" and not str(d.get("comment") or "").strip():
            errors.append(f"{act['action_id']}: a reason is required to reject")
    if errors:
        raise ValueError("; ".join(errors))

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    recorded: list[dict[str, Any]] = []
    created_escalations: list[dict[str, Any]] = []

    with conn:  # single transaction
        cur = conn.cursor()
        for act in proposed_actions:
            d = decisions[act["action_id"]]
            decision = str(d["decision"]).upper()
            comment = str(d.get("comment") or "").strip()
            resulting_id = None
            if decision == "APPROVED":
                manager = act.get("escalate_to")
                if not manager:
                    raise ValueError(f"{act['action_id']}: no responsible manager to escalate to")
                dup = cur.execute(
                    """SELECT escalation_id FROM vuln_escalations
                       WHERE vulnerability_id = ? AND LOWER(escalated_to) = LOWER(?)
                         AND UPPER(status) NOT IN ('WITHDRAWN', 'CANCELLED', 'REJECTED')""",
                    (act["vulnerability_id"], manager),
                ).fetchone()
                if dup:
                    resulting_id = dup[0]
                else:
                    resulting_id = f"ESC-{run_id}-{act['vulnerability_id']}"
                    reason = (
                        f"SLA overdue by {act.get('days_overdue')} day(s) (deadline {act.get('remediation_deadline')}); "
                        f"escalation approved by {reviewer} in control run {run_id}."
                    )
                    if comment:
                        reason += f" Reviewer note: {comment}"
                    cur.execute(
                        """INSERT INTO vuln_escalations
                           (escalation_id, vulnerability_id, asset_id, escalated_to, escalated_at, reason, status,
                            reviewed_by, reviewed_at, run_id, source, created_by)
                           VALUES (?, ?, ?, ?, ?, ?, 'SUBMITTED', NULL, NULL, ?, 'CONTROL_REVIEW', ?)""",
                        (resulting_id, act["vulnerability_id"], act.get("asset_id"), manager, now_iso,
                         reason, run_id, reviewer),
                    )
                    created_escalations.append({
                        "escalation_id": resulting_id,
                        "vulnerability_id": act["vulnerability_id"],
                        "asset_id": act.get("asset_id"),
                        "escalated_to": manager,
                        "escalated_at": now_iso,
                        "status": "SUBMITTED",
                    })
            row = {
                "decision_id": f"DEC-{run_id}-{act['action_id']}",
                "run_id": run_id,
                "gate_id": gate_id,
                "action_id": act["action_id"],
                "action_type": act["action_type"],
                "target_id": act["vulnerability_id"],
                "decision": decision,
                "comment": comment,
                "reviewer": reviewer,
                "decided_at": now_iso,
                "resulting_record_id": resulting_id,
            }
            cur.execute(
                """INSERT INTO vuln_review_decisions
                   (decision_id, run_id, gate_id, action_id, action_type, target_id, decision, comment,
                    reviewer, decided_at, resulting_record_id)
                   VALUES (:decision_id, :run_id, :gate_id, :action_id, :action_type, :target_id, :decision,
                           :comment, :reviewer, :decided_at, :resulting_record_id)""",
                row,
            )
            recorded.append(row)

        for item_id, note in exception_notes.items():
            if not str(note or "").strip():
                continue
            row = {
                "decision_id": f"DEC-{run_id}-{item_id}",
                "run_id": run_id,
                "gate_id": gate_id,
                "action_id": item_id,
                "action_type": "EXCEPTION_REVIEW_NOTE",
                "target_id": item_id.replace("EXCEPTION-", ""),
                "decision": "NOTED",
                "comment": str(note).strip(),
                "reviewer": reviewer,
                "decided_at": now_iso,
                "resulting_record_id": None,
            }
            cur.execute(
                """INSERT INTO vuln_review_decisions
                   (decision_id, run_id, gate_id, action_id, action_type, target_id, decision, comment,
                    reviewer, decided_at, resulting_record_id)
                   VALUES (:decision_id, :run_id, :gate_id, :action_id, :action_type, :target_id, :decision,
                           :comment, :reviewer, :decided_at, :resulting_record_id)""",
                row,
            )
            recorded.append(row)

        signoff = {
            "decision_id": f"DEC-{run_id}-SIGNOFF",
            "run_id": run_id,
            "gate_id": gate_id,
            "action_id": "SIGNOFF",
            "action_type": "REVIEW_SIGNOFF",
            "target_id": run_id,
            "decision": "REVIEWED",
            "comment": overall_comment.strip(),
            "reviewer": reviewer,
            "decided_at": now_iso,
            "resulting_record_id": None,
        }
        cur.execute(
            """INSERT INTO vuln_review_decisions
               (decision_id, run_id, gate_id, action_id, action_type, target_id, decision, comment,
                reviewer, decided_at, resulting_record_id)
               VALUES (:decision_id, :run_id, :gate_id, :action_id, :action_type, :target_id, :decision,
                       :comment, :reviewer, :decided_at, :resulting_record_id)""",
            signoff,
        )
        recorded.append(signoff)

    return {
        "run_id": run_id,
        "reviewer": reviewer,
        "decided_at": now_iso,
        "decisions": recorded,
        "created_escalations": created_escalations,
        "approved_count": sum(1 for r in recorded if r["decision"] == "APPROVED"),
        "rejected_count": sum(1 for r in recorded if r["decision"] == "REJECTED"),
    }


def list_review_decisions(conn: sqlite3.Connection, run_id: str) -> list[dict[str, Any]]:
    try:
        rows = conn.execute(
            "SELECT * FROM vuln_review_decisions WHERE run_id = ? ORDER BY decided_at, decision_id", (run_id,)
        ).fetchall()
    except sqlite3.Error:
        return []
    return [dict(r) for r in rows]


def build_final_result(review: dict[str, Any], decisions: list[dict[str, Any]], run_id: str) -> dict[str, Any]:
    """Final control test result: derived from the review evidence, with decisions shown alongside.

    Approval decisions never change a check's status (an approved escalation does not cure an SLA breach).
    """
    checks = review.get("checks") or []
    summary = aggregate_overall(checks)
    requirement_rows = [
        {
            "id": c["id"],
            "requirement_id": c["requirement_id"],
            "title": c["title"],
            "short_title": c["short_title"],
            "records_evaluated": c["records_evaluated"],
            "passing": c["passing_count"],
            "failures": c["failing_count"],
            "inconclusive": c["inconclusive_count"],
            "result": c["status"],
            "explanation": c["explanation"],
            "error": c.get("error"),
        }
        for c in checks
    ]
    detailed = []
    for c in checks:
        for r in c.get("rows", []):
            if r["row_outcome"] == PASS:
                continue
            detailed.append({
                "check_id": c["id"],
                "requirement": c["short_title"],
                "record_id": r.get(c["id_column"]),
                "asset_id": r.get("asset_id"),
                "outcome": r["row_outcome"],
                "result_code": r["result_code"],
                "reason": r["reason"],
                "evidence": {k: r.get(k) for k, _ in CHECKS_BY_ID[c["id"]]["columns"]},
            })
    signoff = next((d for d in decisions if d.get("action_type") == "REVIEW_SIGNOFF"), None)
    digest_src = json.dumps(
        {
            "run_id": run_id,
            "as_of": review.get("as_of"),
            "policy": review.get("policy"),
            "checks": [{"id": c["id"], "sql": c["sql"], "params": c["params"], "rows": c["rows"]} for c in checks],
            "decisions": decisions,
        },
        sort_keys=True,
        default=str,
    )
    return {
        **summary,
        "control_id": review.get("control_id"),
        "run_id": run_id,
        "as_of": review.get("as_of"),
        "evaluated_at": review.get("evaluated_at"),
        "policy": review.get("policy"),
        "requirements": requirement_rows,
        "detailed_findings": detailed,
        "decisions": decisions,
        "reviewer": signoff.get("reviewer") if signoff else None,
        "reviewed_at": signoff.get("decided_at") if signoff else None,
        "review_comment": signoff.get("comment") if signoff else None,
        "run_digest": hashlib.sha256(digest_src.encode("utf-8")).hexdigest(),
    }

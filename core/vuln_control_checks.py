"""CTL-VULN-001 four-check evaluation engine.

Evaluates four control requirements against the vulnerability tables in bank_core.db:

    Q1  Regular Vulnerability Scanning        (vuln_assets, vuln_scan_runs)
    Q2  Vulnerability Remediation SLA         (db_vulnerabilities, vuln_sla_policy, vuln_exceptions)
    Q3  Escalation of Overdue Vulnerabilities (db_vulnerabilities, vuln_assets, vuln_escalations)
    Q4  Exception Governance                  (vuln_exceptions, vuln_exception_approvers)

Design rules:
- Evaluation is read-only: every check runs on a `mode=ro` + `query_only` connection.
- All SQL is fixed and parameterised; the exact text passed to sqlite is returned to the UI.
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
    "escalation_business_days": {"value": 1, "source": "Policy clause 9: escalate SLA breaches to the asset owner's manager within 1 business day"},
    "escalation_ack_business_days": {"value": 2, "source": "Default (policy silent): manager acknowledges escalation within 2 business days"},
    "exception_max_days": {"value": 90, "source": "Policy clause 8: exceptions expire within 90 days"},
}

ALL_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


# ==============================================================================
# SQL BUILDING BLOCKS (fixed text; values arrive only as bound parameters)
# ==============================================================================

_SCOPED_ASSETS = """scoped_assets AS (
    SELECT a.*
    FROM vuln_assets a
    WHERE CASE
        WHEN json_array_length(:scope_targets) = 0 THEN a.in_scope = 1
        ELSE (
            LOWER(a.database_name) IN (SELECT LOWER(value) FROM json_each(:scope_targets))
            OR LOWER(a.asset_id) IN (SELECT LOWER(value) FROM json_each(:scope_targets))
        )
    END
)"""

_SLA = """sla AS (
    SELECT
        MAX(CASE WHEN sla_key = 'KEV' THEN sla_days END) AS kev_days,
        MAX(CASE WHEN sla_key = 'CRITICAL' THEN sla_days END) AS critical_days,
        MAX(CASE WHEN sla_key = 'HIGH' THEN sla_days END) AS high_days,
        MAX(CASE WHEN sla_key = 'MEDIUM' THEN sla_days END) AS medium_days,
        MAX(CASE WHEN sla_key = 'LOW' THEN sla_days END) AS low_days
    FROM vuln_sla_policy
    WHERE policy_version = :policy_version
)"""

_FINDINGS = """findings AS (
    SELECT
        v.vulnerability_id,
        a.asset_id,
        a.database_name,
        a.tier AS asset_tier,
        a.owner AS asset_owner,
        a.owner_manager AS responsible_manager,
        v.cve_id,
        UPPER(v.severity) AS severity,
        COALESCE(v.is_kev, 0) AS is_kev,
        UPPER(v.status) AS status,
        substr(v.discovered_at, 1, 10) AS discovered_at,
        substr(v.patched_at, 1, 10) AS remediated_at,
        substr(v.last_seen, 1, 10) AS last_seen,
        CASE WHEN COALESCE(v.is_kev, 0) = 1 THEN 'KEV' ELSE UPPER(v.severity) END AS sla_basis,
        CASE
            WHEN COALESCE(v.is_kev, 0) = 1 THEN s.kev_days
            WHEN UPPER(v.severity) = 'CRITICAL' THEN s.critical_days
            WHEN UPPER(v.severity) = 'HIGH' THEN s.high_days
            WHEN UPPER(v.severity) = 'MEDIUM' THEN s.medium_days
            WHEN UPPER(v.severity) = 'LOW' THEN s.low_days
        END AS sla_days
    FROM db_vulnerabilities v
    JOIN scoped_assets a
        ON a.asset_id = v.asset_id
        OR (v.asset_id IS NULL AND a.database_name = v.database_name)
    CROSS JOIN sla s
    WHERE (
        UPPER(v.severity) IN (SELECT UPPER(value) FROM json_each(:governed_severities))
        OR COALESCE(v.is_kev, 0) = 1
    )
),
findings_dl AS (
    SELECT
        f.*,
        CASE WHEN f.sla_days IS NULL OR f.discovered_at IS NULL THEN NULL
             ELSE date(f.discovered_at, '+' || f.sla_days || ' days') END AS remediation_deadline
    FROM findings f
)"""

_EXCEPTIONS = """exc_flags AS (
    SELECT
        e.exception_id,
        e.finding_id,
        UPPER(e.status) AS exception_status,
        e.requested_by,
        substr(e.requested_at, 1, 10) AS requested_at,
        e.approved_by,
        e.approved_at,
        e.compensating_control,
        substr(e.expires_at, 1, 10) AS expires_at,
        e.justification,
        v.vulnerability_id AS linked_vulnerability_id,
        v.asset_id,
        UPPER(v.severity) AS severity,
        COALESCE(v.is_kev, 0) AS is_kev,
        UPPER(v.status) AS finding_status,
        CASE WHEN ap.approver_id IS NOT NULL THEN 1 ELSE 0 END AS approver_authorized,
        ap.role AS approver_role,
        CASE WHEN UPPER(v.severity) IN (SELECT UPPER(value) FROM json_each(:cc_required_severities))
                  OR COALESCE(v.is_kev, 0) = 1 THEN 1 ELSE 0 END AS compensating_control_required,
        CAST(julianday(substr(e.expires_at, 1, 10)) - julianday(substr(e.requested_at, 1, 10)) AS INTEGER) AS duration_days,
        CAST(julianday(substr(e.expires_at, 1, 10)) - julianday(:as_of) AS INTEGER) AS days_to_expiry,
        CASE WHEN e.approved_by IS NULL OR TRIM(e.approved_by) = '' THEN 1 ELSE 0 END AS missing_approver,
        CASE WHEN e.approved_at IS NULL OR TRIM(e.approved_at) = '' THEN 1 ELSE 0 END AS missing_approved_at,
        CASE WHEN e.compensating_control IS NULL OR TRIM(e.compensating_control) = '' THEN 1 ELSE 0 END AS missing_compensating_control
    FROM vuln_exceptions e
    LEFT JOIN db_vulnerabilities v ON v.vulnerability_id = e.finding_id
    LEFT JOIN vuln_exception_approvers ap
        ON LOWER(ap.approver_id) = LOWER(e.approved_by) AND ap.active = 1
),
exc_eval AS (
    SELECT
        x.*,
        CASE
            WHEN x.linked_vulnerability_id IS NULL THEN 'ORPHAN_EXCEPTION'
            WHEN x.exception_status = 'PENDING_APPROVAL' THEN 'PENDING_APPROVAL'
            WHEN x.exception_status = 'REJECTED' THEN 'REJECTED'
            WHEN x.exception_status NOT IN ('APPROVED', 'EXPIRED') THEN 'UNKNOWN_STATUS'
            WHEN x.missing_approver = 1 THEN 'APPROVED_WITHOUT_APPROVER'
            WHEN x.approver_authorized = 0 THEN 'UNAUTHORIZED_APPROVER'
            WHEN x.missing_approved_at = 1 THEN 'MISSING_APPROVAL_TIMESTAMP'
            WHEN x.compensating_control_required = 1 AND x.missing_compensating_control = 1 THEN 'MISSING_COMPENSATING_CONTROL'
            WHEN x.expires_at IS NULL OR x.expires_at = '' THEN 'MISSING_EXPIRY'
            WHEN x.exception_status = 'EXPIRED' OR x.expires_at < :as_of THEN 'EXPIRED'
            WHEN x.duration_days > :exception_max_days THEN 'DURATION_EXCEEDS_POLICY'
            ELSE 'VALID'
        END AS validity
    FROM exc_flags x
),
valid_exc AS (
    SELECT finding_id, MIN(exception_id) AS exception_id
    FROM exc_eval
    WHERE validity = 'VALID'
    GROUP BY finding_id
),
any_exc AS (
    SELECT finding_id, group_concat(exception_id || ' (' || validity || ')', ', ') AS exception_summary
    FROM exc_eval
    GROUP BY finding_id
)"""

_BUSINESS_CALENDAR = """cal(d) AS (
    SELECT date(:as_of, '-730 days')
    UNION ALL
    SELECT date(d, '+1 day') FROM cal WHERE d < date(:as_of, '+60 days')
),
bdays AS (
    SELECT d FROM cal WHERE strftime('%w', d) NOT IN ('0', '6')
)"""


SQL_Q1_REGULAR_SCANNING = f"""WITH RECURSIVE
{_SCOPED_ASSETS},
sched AS (
    SELECT *
    FROM vuln_scan_runs
    WHERE UPPER(COALESCE(scan_type, 'SCHEDULED')) = 'SCHEDULED'
),
ok AS (
    SELECT
        asset_id,
        start_time,
        LAG(start_time) OVER (PARTITION BY asset_id ORDER BY start_time) AS prev_start
    FROM sched
    WHERE UPPER(status) = 'COMPLETED'
),
ok_agg AS (
    SELECT
        asset_id,
        COUNT(*) AS successful_scans,
        MAX(start_time) AS last_success,
        MAX(CAST(julianday(substr(start_time, 1, 10)) - julianday(substr(prev_start, 1, 10)) AS INTEGER)) AS max_gap_days
    FROM ok
    GROUP BY asset_id
),
all_agg AS (
    SELECT
        asset_id,
        COUNT(*) AS total_scans,
        SUM(CASE WHEN UPPER(status) <> 'COMPLETED' THEN 1 ELSE 0 END) AS unsuccessful_scans
    FROM sched
    GROUP BY asset_id
),
latest AS (
    SELECT s.asset_id, s.scan_id, s.status, s.start_time
    FROM sched s
    WHERE s.scan_id = (
        SELECT s2.scan_id FROM sched s2
        WHERE s2.asset_id = s.asset_id
        ORDER BY s2.start_time DESC, s2.scan_id DESC
        LIMIT 1
    )
),
assets AS (
    SELECT
        a.asset_id,
        a.database_name,
        a.tier,
        UPPER(a.scan_frequency) AS scan_frequency,
        CASE UPPER(a.scan_frequency)
            WHEN 'DAILY' THEN :daily_scan_max_age_days
            WHEN 'WEEKLY' THEN :weekly_scan_max_age_days
            WHEN 'MONTHLY' THEN :monthly_scan_max_age_days
        END AS max_scan_age_days,
        COALESCE(aa.total_scans, 0) AS total_scheduled_scans,
        COALESCE(oa.successful_scans, 0) AS successful_scans,
        COALESCE(aa.unsuccessful_scans, 0) AS unsuccessful_scans,
        l.scan_id AS latest_scan_id,
        UPPER(l.status) AS latest_scan_status,
        l.start_time AS latest_scan_at,
        oa.last_success AS last_successful_scan_at,
        CAST(julianday(:as_of) - julianday(substr(oa.last_success, 1, 10)) AS INTEGER) AS days_since_successful_scan,
        oa.max_gap_days AS max_historical_gap_days
    FROM scoped_assets a
    LEFT JOIN all_agg aa ON aa.asset_id = a.asset_id
    LEFT JOIN ok_agg oa ON oa.asset_id = a.asset_id
    LEFT JOIN latest l ON l.asset_id = a.asset_id
)
SELECT
    asset_id,
    database_name,
    tier,
    scan_frequency,
    max_scan_age_days,
    total_scheduled_scans,
    successful_scans,
    unsuccessful_scans,
    latest_scan_id,
    latest_scan_status,
    latest_scan_at,
    last_successful_scan_at,
    days_since_successful_scan,
    CASE WHEN last_successful_scan_at IS NULL OR max_scan_age_days IS NULL THEN NULL
         ELSE date(substr(last_successful_scan_at, 1, 10), '+' || max_scan_age_days || ' days') END AS next_scan_due,
    max_historical_gap_days,
    CASE
        WHEN max_scan_age_days IS NULL THEN 'INCONCLUSIVE_UNKNOWN_FREQUENCY'
        WHEN total_scheduled_scans = 0 THEN 'NEVER_SCANNED'
        WHEN latest_scan_status <> 'COMPLETED'
             AND (last_successful_scan_at IS NULL OR days_since_successful_scan > max_scan_age_days)
             THEN 'LATEST_SCAN_FAILED_AND_OVERDUE'
        WHEN last_successful_scan_at IS NULL THEN 'NO_SUCCESSFUL_SCAN'
        WHEN days_since_successful_scan > max_scan_age_days THEN 'SCAN_OVERDUE'
        WHEN latest_scan_status <> 'COMPLETED' THEN 'LATEST_SCAN_FAILED'
        WHEN max_historical_gap_days > max_scan_age_days THEN 'HISTORICAL_SCAN_GAP'
        ELSE 'COMPLIANT'
    END AS scan_result
FROM assets
ORDER BY asset_id"""


SQL_Q2_REMEDIATION_SLA = f"""WITH
{_SCOPED_ASSETS},
{_SLA},
{_FINDINGS},
{_EXCEPTIONS}
SELECT
    f.vulnerability_id,
    f.asset_id,
    f.database_name,
    f.cve_id,
    f.severity,
    f.is_kev,
    f.status,
    f.sla_basis,
    f.sla_days,
    f.discovered_at,
    f.remediation_deadline,
    f.remediated_at,
    CAST(julianday(CASE WHEN f.status IN ('PATCHED', 'CLOSED') AND f.remediated_at IS NOT NULL
                        THEN f.remediated_at ELSE :as_of END) - julianday(f.discovered_at) AS INTEGER) AS age_days,
    CASE WHEN f.remediation_deadline IS NULL THEN NULL
         ELSE CAST(julianday(f.remediation_deadline) - julianday(:as_of) AS INTEGER) END AS days_to_deadline,
    CASE
        WHEN f.remediation_deadline IS NULL THEN NULL
        WHEN f.status IN ('PATCHED', 'CLOSED') AND f.remediated_at > f.remediation_deadline
            THEN CAST(julianday(f.remediated_at) - julianday(f.remediation_deadline) AS INTEGER)
        WHEN f.status NOT IN ('PATCHED', 'CLOSED') AND :as_of > f.remediation_deadline
            THEN CAST(julianday(:as_of) - julianday(f.remediation_deadline) AS INTEGER)
        ELSE 0
    END AS days_overdue,
    ve.exception_id AS valid_exception_id,
    ae.exception_summary AS exceptions_on_record,
    CASE
        WHEN f.remediation_deadline IS NULL THEN 'INCONCLUSIVE_NO_SLA'
        WHEN f.status IN ('PATCHED', 'CLOSED') AND f.remediated_at IS NULL THEN 'INCONCLUSIVE_MISSING_REMEDIATION_DATE'
        WHEN f.status IN ('PATCHED', 'CLOSED') AND f.remediated_at <= f.remediation_deadline THEN 'REMEDIATED_ON_TIME'
        WHEN f.status IN ('PATCHED', 'CLOSED') THEN 'REMEDIATED_LATE'
        WHEN :as_of <= f.remediation_deadline THEN 'WITHIN_SLA'
        WHEN ve.exception_id IS NOT NULL THEN 'OVERDUE_EXCEPTION_COVERED'
        WHEN ae.finding_id IS NOT NULL THEN 'OVERDUE_EXCEPTION_INVALID'
        ELSE 'OVERDUE'
    END AS sla_result
FROM findings_dl f
LEFT JOIN valid_exc ve ON ve.finding_id = f.vulnerability_id
LEFT JOIN any_exc ae ON ae.finding_id = f.vulnerability_id
ORDER BY f.vulnerability_id"""


SQL_Q3_ESCALATION = f"""WITH RECURSIVE
{_SCOPED_ASSETS},
{_SLA},
{_FINDINGS},
{_EXCEPTIONS},
{_BUSINESS_CALENDAR},
overdue AS (
    SELECT f.*
    FROM findings_dl f
    WHERE f.status NOT IN ('PATCHED', 'CLOSED')
      AND f.remediation_deadline IS NOT NULL
      AND :as_of > f.remediation_deadline
),
esc_latest AS (
    SELECT e.*
    FROM vuln_escalations e
    WHERE e.escalation_id = (
        SELECT e2.escalation_id FROM vuln_escalations e2
        WHERE e2.vulnerability_id = e.vulnerability_id
        ORDER BY e2.escalated_at DESC, e2.escalation_id DESC
        LIMIT 1
    )
),
calc AS (
    SELECT
        o.*,
        CAST(julianday(:as_of) - julianday(o.remediation_deadline) AS INTEGER) AS days_overdue,
        ve.exception_id AS valid_exception_id,
        (SELECT b.d FROM bdays b WHERE b.d > date(o.remediation_deadline, '+1 day')
         ORDER BY b.d LIMIT 1 OFFSET (:escalation_business_days - 1)) AS escalation_due_date,
        e.escalation_id,
        e.escalated_to,
        e.escalated_at,
        UPPER(e.status) AS escalation_status,
        e.reviewed_by AS acknowledged_by,
        e.reviewed_at AS acknowledged_at,
        (SELECT b.d FROM bdays b WHERE b.d > substr(e.escalated_at, 1, 10)
         ORDER BY b.d LIMIT 1 OFFSET (:escalation_ack_business_days - 1)) AS acknowledgement_due_date
    FROM overdue o
    LEFT JOIN valid_exc ve ON ve.finding_id = o.vulnerability_id
    LEFT JOIN esc_latest e ON e.vulnerability_id = o.vulnerability_id
)
SELECT
    vulnerability_id,
    asset_id,
    database_name,
    cve_id,
    severity,
    is_kev,
    status,
    remediation_deadline,
    days_overdue,
    valid_exception_id,
    asset_owner,
    responsible_manager,
    escalation_due_date,
    escalation_id,
    escalated_to,
    escalated_at,
    escalation_status,
    acknowledged_by,
    acknowledged_at,
    acknowledgement_due_date,
    CASE
        WHEN valid_exception_id IS NOT NULL THEN 'NOT_REQUIRED_VALID_EXCEPTION'
        WHEN responsible_manager IS NULL OR TRIM(responsible_manager) = '' THEN 'INCONCLUSIVE_NO_RESPONSIBLE_MANAGER'
        WHEN escalation_id IS NULL AND :as_of > escalation_due_date THEN 'MISSING_ESCALATION'
        WHEN escalation_id IS NULL THEN 'ESCALATION_DUE'
        WHEN escalation_status IN ('WITHDRAWN', 'CANCELLED', 'REJECTED') THEN 'ESCALATION_NOT_ACTIVE'
        WHEN LOWER(TRIM(escalated_to)) <> LOWER(TRIM(responsible_manager)) THEN 'WRONG_RECIPIENT'
        WHEN substr(escalated_at, 1, 10) > escalation_due_date THEN 'ESCALATED_LATE'
        WHEN acknowledged_by IS NOT NULL AND TRIM(acknowledged_by) <> '' AND acknowledged_at IS NOT NULL THEN 'ESCALATED_ACKNOWLEDGED'
        WHEN :as_of > acknowledgement_due_date THEN 'ESCALATED_NOT_ACKNOWLEDGED'
        ELSE 'ESCALATED_AWAITING_ACKNOWLEDGEMENT'
    END AS escalation_result,
    TRIM(
        CASE WHEN valid_exception_id IS NULL AND escalation_id IS NULL
             THEN 'no escalation on record (due ' || COALESCE(escalation_due_date, '?') || '); ' ELSE '' END ||
        CASE WHEN escalation_id IS NOT NULL AND escalation_status IN ('WITHDRAWN', 'CANCELLED', 'REJECTED')
             THEN 'latest escalation is ' || escalation_status || '; ' ELSE '' END ||
        CASE WHEN escalation_id IS NOT NULL AND LOWER(TRIM(escalated_to)) <> LOWER(TRIM(COALESCE(responsible_manager, '')))
             THEN 'sent to ' || escalated_to || ' instead of ' || COALESCE(responsible_manager, '?') || '; ' ELSE '' END ||
        CASE WHEN escalation_id IS NOT NULL AND substr(escalated_at, 1, 10) > escalation_due_date
             THEN 'escalated ' || substr(escalated_at, 1, 10) || ', after due date ' || escalation_due_date || '; ' ELSE '' END ||
        CASE WHEN escalation_id IS NOT NULL AND (acknowledged_by IS NULL OR TRIM(acknowledged_by) = '')
             THEN 'not acknowledged (due ' || COALESCE(acknowledgement_due_date, '?') || '); ' ELSE '' END,
        '; '
    ) AS issues
FROM calc
ORDER BY vulnerability_id"""


SQL_Q4_EXCEPTION_GOVERNANCE = f"""WITH
{_EXCEPTIONS}
SELECT
    exception_id,
    finding_id,
    asset_id,
    severity,
    is_kev,
    finding_status,
    exception_status,
    requested_by,
    requested_at,
    approved_by,
    approver_role,
    approver_authorized,
    approved_at,
    compensating_control_required,
    compensating_control,
    expires_at,
    duration_days,
    days_to_expiry,
    justification,
    validity,
    CASE
        WHEN validity = 'EXPIRED' AND finding_status IN ('PATCHED', 'CLOSED') THEN 'EXPIRED_FINDING_REMEDIATED'
        WHEN validity = 'REJECTED' THEN 'REJECTED_NOT_IN_EFFECT'
        ELSE validity
    END AS exception_result,
    TRIM(
        CASE WHEN exception_status = 'PENDING_APPROVAL' THEN 'awaiting approval decision; ' ELSE '' END ||
        CASE WHEN exception_status IN ('APPROVED', 'EXPIRED') AND missing_approver = 1
             THEN 'no approver recorded; ' ELSE '' END ||
        CASE WHEN exception_status IN ('APPROVED', 'EXPIRED') AND missing_approver = 0 AND approver_authorized = 0
             THEN 'approver ' || approved_by || ' is not on the authorised approver list; ' ELSE '' END ||
        CASE WHEN exception_status IN ('APPROVED', 'EXPIRED') AND missing_approved_at = 1
             THEN 'no approval timestamp; ' ELSE '' END ||
        CASE WHEN compensating_control_required = 1 AND missing_compensating_control = 1
             THEN 'compensating control required but missing; ' ELSE '' END ||
        CASE WHEN expires_at IS NULL OR expires_at = '' THEN 'no expiry date; '
             WHEN expires_at < :as_of THEN 'expired on ' || expires_at || '; ' ELSE '' END ||
        CASE WHEN duration_days > :exception_max_days
             THEN 'duration ' || duration_days || 'd exceeds ' || :exception_max_days || 'd limit; ' ELSE '' END,
        '; '
    ) AS issues
FROM exc_eval
ORDER BY exception_id"""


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
            "frequency (DAILY ≤ 1 day, WEEKLY ≤ 7 days). Failed or incomplete scans do not count, and gaps "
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
            "source": "Extracted from policy document" if from_policy else meta["source"],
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
        "requirement": check["requirement"],
        "sql": sql,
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
        validate_read_only_sql(sql)
        cur = conn.execute(sql, params)
        rows = [dict(r) for r in cur.fetchall()]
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

"""Independent evaluation (test) of the Data Archival control.

Execution moves records. Evaluation only reads: it connects to
``source_transactions`` (bank_core.db) and ``archive_transactions``
(bank_archive.db), applies the rules and exceptions extracted from the policy,
and checks that every record sits where the policy says it should.

It deliberately does not reuse the execution SQL, so a defect in the
execution path cannot hide itself from the test.
"""

from __future__ import annotations

import datetime
import hashlib
from typing import Any

from core.integrity import build_merkle_root
from sim.audit_store import load_archive_manifests
from sim.database import (
    ARCHIVAL_ROW_HASH_SPEC,
    compute_archival_row_hash,
    get_archive_connection,
    get_core_connection,
    init_real_databases,
)

SOURCE_TABLE = "source_transactions"
ARCHIVE_TABLE = "archive_transactions"
ID_FIELD = "transaction_id"
DEFAULT_DATE_FIELD = "transaction_date"

# Columns copied verbatim from source to archive; a difference means the archive copy was altered.
FIDELITY_FIELDS = (
    "account_id",
    "customer_name",
    "transaction_date",
    "amount",
    "transaction_type",
    "legal_hold",
    "support_ticket_id",
    "investigation_status",
    "document_ref",
)

_TRUE_WORDS = {"true", "yes", "1", "y", "active", "on"}
_FALSE_WORDS = {"false", "no", "0", "n", "off", "inactive"}

# Failure categories, in severity order.
FAIL_MISSING = "ARCHIVED_RECORD_MISSING"
FAIL_UNMANIFESTED = "ARCHIVE_RECORD_NOT_IN_MANIFEST"
FAIL_EXEMPT_ARCHIVED = "EXEMPT_RECORD_ARCHIVED"
FAIL_PREMATURE = "PREMATURE_ARCHIVAL"
FAIL_INTEGRITY = "ARCHIVE_INTEGRITY_MISMATCH"
FAIL_FIDELITY = "ARCHIVE_DATA_MISMATCH"
FAIL_OVERDUE = "OVERDUE_NOT_ARCHIVED"
WARN_PENDING_CLEANUP = "ARCHIVED_PENDING_SOURCE_CLEANUP"

CATEGORY_META: dict[str, dict[str, str]] = {
    FAIL_MISSING: {
        "severity": "critical",
        "title": "Archived record missing from archive",
        "explanation": "The integrity manifest shows this record was archived, but it is no longer in the archive table.",
    },
    FAIL_UNMANIFESTED: {
        "severity": "critical",
        "title": "Archive record not in integrity manifest",
        "explanation": "Record is in the archive under a run whose manifest does not list it: it was added outside the recorded archival copy.",
    },
    FAIL_EXEMPT_ARCHIVED: {
        "severity": "critical",
        "title": "Exempt record placed in archive",
        "explanation": "Record matches a policy exception (e.g. legal hold) but was moved to the archive.",
    },
    FAIL_INTEGRITY: {
        "severity": "critical",
        "title": "Archive integrity hash mismatch",
        "explanation": "A SHA-256 over the full archived row does not match the hash recorded when the record was archived.",
    },
    FAIL_FIDELITY: {
        "severity": "critical",
        "title": "Archive copy differs from source",
        "explanation": "The record exists in both tables but one or more field values differ.",
    },
    FAIL_PREMATURE: {
        "severity": "high",
        "title": "Record archived before retention threshold",
        "explanation": "Record is younger than the retention period but was moved to the archive.",
    },
    FAIL_OVERDUE: {
        "severity": "high",
        "title": "Eligible record not archived",
        "explanation": "Record is past the retention period, matches no exception, and is still only in the source table.",
    },
    WARN_PENDING_CLEANUP: {
        "severity": "low",
        "title": "Archived, source copy not yet removed",
        "explanation": "Record is correctly archived but still present in source; awaiting approved cleanup.",
    },
}


def _legacy_short_hash(row: dict[str, Any]) -> str:
    """3-field, 64-bit display hash written by the archival step before full-row manifests existed.

    Only used for archive rows whose run has no manifest.
    """
    h = hashlib.sha256(f"{row[ID_FIELD]}:{row['amount']}:{row[DEFAULT_DATE_FIELD]}".encode()).hexdigest()
    return f"SHA256-{h[:16]}"


def _to_days(value: Any, unit: str | None) -> int | None:
    try:
        n = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    u = (unit or "years").lower()
    if u.startswith("day"):
        return int(n)
    if u.startswith("month"):
        return int(n * 30)
    # Same 365-day year the execution step uses, so both agree on the boundary.
    return int(n * 365)


def _value_matches(actual: Any, operator: str, expected: Any) -> bool:
    op = (operator or "EQUALS").upper()
    exp_str = str(expected).strip().lower()

    if op in ("IN", "IN_LIST"):
        options = [o.strip().lower() for o in str(expected).split(",") if o.strip()]
        return any(_value_matches(actual, "EQUALS", o) for o in options)

    if exp_str in _TRUE_WORDS | _FALSE_WORDS and (isinstance(actual, (int, bool)) or str(actual) in ("0", "1")):
        exp_bool = exp_str in _TRUE_WORDS
        act_bool = bool(int(actual)) if str(actual) in ("0", "1") else bool(actual)
        eq = act_bool == exp_bool
    else:
        eq = str(actual if actual is not None else "").strip().lower() == exp_str

    if op in ("NOT_EQUALS", "NE", "!="):
        return not eq
    return eq


def _resolve_retention(rules: list[dict[str, Any]], columns: set[str], notes: list[str]) -> dict[str, Any]:
    """Pick the age-based ARCHIVE rule; fall back to 5 years on transaction_date."""
    for r in rules:
        cond = r.get("condition") or {}
        action = str(r.get("action", "")).upper()
        if str(cond.get("operator", "")).upper() == "OLDER_THAN" and action in ("ARCHIVE", ""):
            days = _to_days(cond.get("value"), cond.get("unit"))
            if days is None:
                continue
            field = str(cond.get("field") or DEFAULT_DATE_FIELD)
            if field not in columns:
                notes.append(
                    f"{r.get('rule_id', 'Rule')}: field '{field}' is not a column of {SOURCE_TABLE}; "
                    f"evaluated against '{DEFAULT_DATE_FIELD}' instead."
                )
                field = DEFAULT_DATE_FIELD
            return {
                "rule_id": r.get("rule_id", "RULE-001"),
                "description": r.get("description", ""),
                "field": field,
                "days": days,
                "label": f"{cond.get('value')} {cond.get('unit') or 'years'}",
                "from_policy": True,
            }
    notes.append("No age-based ARCHIVE rule was extracted; defaulted to 5 years on transaction_date.")
    return {
        "rule_id": "DEFAULT",
        "description": "Default retention threshold (no explicit rule extracted)",
        "field": DEFAULT_DATE_FIELD,
        "days": 5 * 365,
        "label": "5 years",
        "from_policy": False,
    }


def _resolve_exceptions(
    exceptions: list[dict[str, Any]], columns: set[str], notes: list[str]
) -> list[dict[str, Any]]:
    usable = []
    for ex in exceptions:
        field = str(ex.get("field") or "").strip()
        if not field:
            continue
        if field not in columns:
            notes.append(
                f"{ex.get('exception_id', 'Exception')}: field '{field}' does not exist in {SOURCE_TABLE}; "
                "this exception could not be tested."
            )
            continue
        usable.append({
            "exception_id": ex.get("exception_id", f"EXC-{len(usable) + 1:03d}"),
            "field": field,
            "operator": str(ex.get("operator") or "EQUALS").upper(),
            "value": ex.get("value"),
            "reason": ex.get("reason") or ex.get("title") or "",
        })
    return usable


def _matched_exceptions(row: dict[str, Any], exceptions: list[dict[str, Any]]) -> list[str]:
    return [
        ex["exception_id"]
        for ex in exceptions
        if ex["field"] in row and _value_matches(row[ex["field"]], ex["operator"], ex["value"])
    ]


def _fetch(conn_factory: Any, table: str) -> tuple[list[dict[str, Any]], set[str]]:
    conn = conn_factory()
    try:
        cur = conn.cursor()
        cur.execute(f"PRAGMA table_info({table})")
        cols = {r[1] for r in cur.fetchall()}
        cur.execute(f"SELECT * FROM {table}")
        return [dict(r) for r in cur.fetchall()], cols
    finally:
        conn.close()


def evaluate_archival_placement(
    rules: list[dict[str, Any]] | None,
    exceptions: list[dict[str, Any]] | None,
    as_of: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Check every source and archive record against the extracted policy rules.

    Returns a verdict (PASS/FAIL), an explanation, per-check results and the
    failing records.
    """
    init_real_databases()
    now = as_of or datetime.datetime.now(datetime.timezone.utc)
    notes: list[str] = []

    source_rows, source_cols = _fetch(get_core_connection, SOURCE_TABLE)
    archive_rows, _ = _fetch(get_archive_connection, ARCHIVE_TABLE)

    retention = _resolve_retention(rules or [], source_cols, notes)
    excs = _resolve_exceptions(exceptions or [], source_cols, notes)
    cutoff = (now - datetime.timedelta(days=retention["days"])).strftime("%Y-%m-%d")
    date_field = retention["field"]

    src_by_id = {str(r[ID_FIELD]): r for r in source_rows}
    arc_by_id = {str(r[ID_FIELD]): r for r in archive_rows}

    manifests = load_archive_manifests()
    # A record re-archived by a later run is listed in more than one manifest; it is
    # only missing if it is absent from the archive altogether.
    manifested_ids = {tid for m in manifests.values() for tid in m["leaves"]}
    missing_ids = manifested_ids - set(arc_by_id)
    legacy_runs: set[str] = set()
    archive_hashes = {rid: compute_archival_row_hash(r) for rid, r in arc_by_id.items()}

    records: list[dict[str, Any]] = []
    counts = {
        "source_total": len(source_rows),
        "archive_total": len(archive_rows),
        "correctly_retained": 0,
        "correctly_archived": 0,
    }
    exception_hits: dict[str, int] = {ex["exception_id"]: 0 for ex in excs}

    for rid in sorted(missing_ids - set(src_by_id)):
        # Archived, then lost from the archive, and no longer in source either: data loss.
        runs = sorted(r for r, m in manifests.items() if rid in m["leaves"])
        records.append({
            "transaction_id": rid,
            "location": "none",
            "date": "",
            "amount": None,
            "customer_name": None,
            "past_retention": None,
            "matched_exceptions": [],
            "expected_location": "archive",
            "issues": [FAIL_MISSING],
            "failed": True,
            "archive_run_id": runs[-1] if runs else None,
        })

    for rid in sorted(set(src_by_id) | set(arc_by_id)):
        src = src_by_id.get(rid)
        arc = arc_by_id.get(rid)
        basis = src or arc  # archive copies carry the same policy fields
        rec_date = str(basis.get(date_field) or basis.get(DEFAULT_DATE_FIELD) or "")[:10]
        past_retention = bool(rec_date) and rec_date < cutoff
        hit = _matched_exceptions(basis, excs)
        for h in hit:
            exception_hits[h] += 1
        should_archive = past_retention and not hit

        location = "both" if (src and arc) else ("archive" if arc else "source")
        issues: list[str] = []

        if arc:
            if hit:
                issues.append(FAIL_EXEMPT_ARCHIVED)
            elif not past_retention:
                issues.append(FAIL_PREMATURE)
            arc_run = str(arc.get("control_run_id") or "")
            manifest = manifests.get(arc_run)
            if manifest is not None:
                recorded = manifest["leaves"].get(rid)
                if recorded is None:
                    issues.append(FAIL_UNMANIFESTED)
                elif recorded != archive_hashes[rid]:
                    issues.append(FAIL_INTEGRITY)
            else:
                legacy_runs.add(arc_run or "(no run id)")
                if arc.get("verification_hash") != _legacy_short_hash(arc):
                    issues.append(FAIL_INTEGRITY)
            if src:
                diffs = [
                    f for f in FIDELITY_FIELDS
                    if f in src and f in arc and str(src[f]) != str(arc[f])
                ]
                if diffs:
                    issues.append(FAIL_FIDELITY)
                elif should_archive:
                    issues.append(WARN_PENDING_CLEANUP)
        elif should_archive:
            issues.append(FAIL_OVERDUE)
        if rid in missing_ids:
            issues.append(FAIL_MISSING)

        failing = [i for i in issues if i != WARN_PENDING_CLEANUP]
        if not issues:
            if location == "source":
                counts["correctly_retained"] += 1
            else:
                counts["correctly_archived"] += 1
        elif not failing and location == "both":
            counts["correctly_archived"] += 1

        if issues:
            records.append({
                "transaction_id": rid,
                "location": location,
                "date": rec_date,
                "amount": basis.get("amount"),
                "customer_name": basis.get("customer_name"),
                "past_retention": past_retention,
                "matched_exceptions": hit,
                "expected_location": "archive" if should_archive else "source",
                "issues": issues,
                "failed": bool(failing),
                "archive_run_id": arc.get("control_run_id") if arc else None,
            })

    # Recompute each run's Merkle root from what is in the archive now and compare it
    # with the root recorded at archival time.
    merkle_runs: list[dict[str, Any]] = []
    for run_id, m in sorted(manifests.items()):
        leaves_now = [(tid, archive_hashes[tid]) for tid in m["leaves"] if tid in archive_hashes]
        recomputed = build_merkle_root(leaves_now)
        manifest_consistent = (
            m["merkle_root"] is not None and build_merkle_root(list(m["leaves"].items())) == m["merkle_root"]
        )
        merkle_runs.append({
            "run_id": run_id,
            "recorded_root": m["merkle_root"],
            "recomputed_root": recomputed,
            "leaf_count": len(m["leaves"]),
            "present_in_archive": len(leaves_now),
            "manifest_consistent": manifest_consistent,
            "match": manifest_consistent and recomputed == m["merkle_root"],
            "hash_spec": m["hash_spec"],
        })
        if not manifest_consistent:
            notes.append(
                f"Integrity manifest for {run_id} does not hash to its recorded Merkle root: "
                "the manifest itself has been altered."
            )
    if legacy_runs:
        notes.append(
            f"{len(legacy_runs)} archive run(s) predate full-row manifests ({', '.join(sorted(legacy_runs))}); "
            "their records were checked with the legacy 3-field, 64-bit hash only."
        )

    by_category: dict[str, int] = {}
    for rec in records:
        for i in rec["issues"]:
            by_category[i] = by_category.get(i, 0) + 1

    def _cnt(cat: str) -> int:
        return by_category.get(cat, 0)

    checks = [
        {
            "check_id": "CHK-RETENTION",
            "rule_ref": retention["rule_id"],
            "title": f"Records older than {retention['label']} are archived",
            "detail": f"{date_field} < {cutoff}, excluding policy exceptions",
            "failures": _cnt(FAIL_OVERDUE),
        },
        {
            "check_id": "CHK-PREMATURE",
            "rule_ref": retention["rule_id"],
            "title": f"No record younger than {retention['label']} is archived",
            "detail": f"archived records must have {date_field} < {cutoff}",
            "failures": _cnt(FAIL_PREMATURE),
        },
    ]
    for ex in excs:
        exempt_archived = sum(
            1 for r in records
            if FAIL_EXEMPT_ARCHIVED in r["issues"] and ex["exception_id"] in r["matched_exceptions"]
        )
        checks.append({
            "check_id": f"CHK-{ex['exception_id']}",
            "rule_ref": ex["exception_id"],
            "title": f"Records where {ex['field']} {ex['operator'].lower()} {ex['value']} stay in source",
            "detail": f"{exception_hits[ex['exception_id']]} record(s) match this exception",
            "failures": exempt_archived,
        })
    checks.append({
        "check_id": "CHK-INTEGRITY",
        "rule_ref": "VERIFICATION",
        "title": "Archived rows match their recorded full-row SHA-256",
        "detail": f"{len(archive_rows)} archived record(s) re-hashed ({ARCHIVAL_ROW_HASH_SPEC})",
        "failures": _cnt(FAIL_INTEGRITY),
    })
    checks.append({
        "check_id": "CHK-COMPLETENESS",
        "rule_ref": "VERIFICATION",
        "title": "Archive holds exactly the records in the integrity manifest",
        "detail": f"{len(manifested_ids)} manifested record(s); none may be missing or unlisted",
        "failures": _cnt(FAIL_MISSING) + _cnt(FAIL_UNMANIFESTED),
    })
    bad_roots = [m for m in merkle_runs if not m["match"]]
    checks.append({
        "check_id": "CHK-MERKLE",
        "rule_ref": "VERIFICATION",
        "title": "Merkle root recomputed from archive matches recorded root",
        "detail": f"{len(merkle_runs) - len(bad_roots)} of {len(merkle_runs)} archive run(s) match",
        "failures": len(bad_roots),
    })
    checks.append({
        "check_id": "CHK-FIDELITY",
        "rule_ref": "VERIFICATION",
        "title": "Archive copies match their source records",
        "detail": "field-by-field comparison where a record exists in both tables",
        "failures": _cnt(FAIL_FIDELITY),
    })
    for c in checks:
        c["status"] = "PASS" if c["failures"] == 0 else "FAIL"

    failed_records = [r for r in records if r["failed"]]
    # A tampered manifest fails the control even if every row looks consistent.
    verdict = "PASS" if not failed_records and not bad_roots else "FAIL"

    explanation = _build_explanation(
        verdict, retention, cutoff, excs, counts, by_category, notes, len(failed_records), len(bad_roots)
    )

    return {
        "verdict": verdict,
        "explanation": explanation,
        "evaluated_at": now.isoformat(),
        "cutoff_date": cutoff,
        "retention": retention,
        "exceptions_applied": excs,
        "counts": {
            **counts,
            "records_evaluated": len(set(src_by_id) | set(arc_by_id)),
            "failed_records": len(failed_records),
            "warnings": _cnt(WARN_PENDING_CLEANUP),
        },
        "by_category": [
            {"category": cat, **CATEGORY_META[cat], "count": n}
            for cat, n in sorted(by_category.items(), key=lambda kv: list(CATEGORY_META).index(kv[0]))
        ],
        "checks": checks,
        "merkle_runs": merkle_runs,
        "hash_spec": ARCHIVAL_ROW_HASH_SPEC,
        "records": records,
        "notes": notes,
        "tables": {"source": f"bank_core.db [{SOURCE_TABLE}]", "archive": f"bank_archive.db [{ARCHIVE_TABLE}]"},
    }


def _build_explanation(
    verdict: str,
    retention: dict[str, Any],
    cutoff: str,
    excs: list[dict[str, Any]],
    counts: dict[str, int],
    by_category: dict[str, int],
    notes: list[str],
    failed: int,
    bad_roots: int = 0,
) -> str:
    ex_text = (
        ", ".join(f"{e['field']} = {e['value']}" for e in excs) if excs else "no testable exceptions"
    )
    base = (
        f"Tested {counts['source_total']} source and {counts['archive_total']} archive record(s) against "
        f"the policy: archive records older than {retention['label']} (before {cutoff}), "
        f"except {ex_text}. "
    )
    if verdict == "PASS":
        msg = (
            base + f"All records are correctly placed: {counts['correctly_archived']} correctly archived, "
            f"{counts['correctly_retained']} correctly retained in source. Control PASSED."
        )
        pending = by_category.get(WARN_PENDING_CLEANUP, 0)
        if pending:
            msg += f" Note: {pending} archived record(s) still have a copy in source awaiting approved cleanup."
    else:
        parts = [
            f"{n} {CATEGORY_META[cat]['title'].lower()}"
            for cat, n in by_category.items()
            if cat != WARN_PENDING_CLEANUP
        ]
        if bad_roots:
            parts.append(f"{bad_roots} archive run(s) whose Merkle root no longer matches the recorded root")
        msg = base + f"{failed} record(s) are misplaced or inconsistent: " + "; ".join(parts) + ". Control FAILED."
    if notes:
        msg += " Limitations: " + " ".join(notes)
    return msg

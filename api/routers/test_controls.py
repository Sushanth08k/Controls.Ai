"""
Test Controls (evaluate-only) API.

Three separate steps, none of which executes control actions:
  1. Control definition  -> POST /test_control/extract   (policy text -> rules + test procedures)
  2. Actions             -> NOT executed here; we only look for their outcome in existing data
  3. Control evaluation  -> POST /test_control/evaluate  (rules x existing data -> PASS / FAIL / INCONCLUSIVE)

Policy upload reuses the existing /interactive/upload_policy_file endpoint.
This router does not create runs, gates, findings, tickets or audit-ledger entries.
"""

import datetime
import hashlib
from typing import Any

from fastapi import APIRouter, HTTPException, Header
from pydantic import BaseModel, ConfigDict

from core.control_tester import (
    ARCHIVAL_DATASETS,
    VULNERABILITY_DATASETS,
    build_archival_snapshot,
    build_report,
    detect_control_kind,
    evaluate_archival_control,
    evaluate_vulnerability_control,
    extract_control_definition,
    get_report,
    list_reports,
    save_report,
)
from core.definitions import default_registry
from sim.audit_store import get_policy_document

router = APIRouter(prefix="/test_control", tags=["test_control"])


class ExtractRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    control_id: str
    policy_id: str | None = None
    document_text: str | None = None
    filename: str | None = None


class EvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    control_id: str
    control_definition: dict[str, Any]
    policy: dict[str, Any] | None = None
    dataset: str = "snapshot"
    as_of: str | None = None
    tested_by: str | None = None


def _default_policy(kind: str) -> tuple[str, str]:
    if kind == "vulnerability":
        from api.routers.vulnerability import DEFAULT_VULNERABILITY_POLICY
        return DEFAULT_VULNERABILITY_POLICY, "vulnerability_management_policy_v1.0.txt"
    from api.routers.interactive import DEFAULT_ARCHIVAL_POLICY
    return DEFAULT_ARCHIVAL_POLICY, "core_banking_retention_policy_v2.4.txt"


def _control_summary(control_id: str) -> tuple[Any, dict[str, Any]]:
    defn = default_registry.get_definition(control_id)
    if not defn:
        raise HTTPException(status_code=404, detail=f"Control '{control_id}' not found")
    return defn, {
        "control_id": defn.control_id,
        "title": defn.title,
        "archetype": defn.archetype,
        "version": defn.version,
        "risk_rating": defn.risk_rating,
        "kind": detect_control_kind(defn.control_id, defn.archetype),
    }


@router.get("/datasets/{control_id}")
def get_datasets(control_id: str) -> dict[str, Any]:
    defn, summary = _control_summary(control_id)
    options = ARCHIVAL_DATASETS if summary["kind"] == "archival" else VULNERABILITY_DATASETS
    return {"control_id": control_id, "default": "snapshot", "datasets": [{"id": k, **v} for k, v in options.items()]}


@router.post("/extract")
def extract_rules(req: ExtractRequest) -> dict[str, Any]:
    """Step 1: build the control definition (rules + test procedures) from the policy document. No side effects."""
    defn, control = _control_summary(req.control_id)

    text = req.document_text or ""
    filename = req.filename
    policy_id = req.policy_id
    source = "provided_text"
    if policy_id:
        doc = get_policy_document(policy_id)
        if not doc:
            raise HTTPException(status_code=404, detail=f"Policy '{policy_id}' not found")
        text = doc.get("extracted_text") or ""
        filename = doc.get("filename")
        source = "uploaded_document"
    if not text.strip():
        text, filename = _default_policy(control["kind"])
        source = "default_policy"
        policy_id = None

    definition = extract_control_definition(defn.control_id, defn.archetype, text)
    return {
        "control": control,
        "policy": {
            "policy_id": policy_id,
            "filename": filename,
            "policy_name": definition.get("policy_name"),
            "source": source,
            "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "text_excerpt": text[:1500],
        },
        "control_definition": definition,
    }


@router.post("/evaluate")
def evaluate(req: EvaluateRequest, x_user_email: str | None = Header(default=None)) -> dict[str, Any]:
    """Step 3: evaluate the extracted rules against existing data. Read-only; returns PASS/FAIL/INCONCLUSIVE report."""
    _, control = _control_summary(req.control_id)
    definition = req.control_definition or {}
    kind = definition.get("kind") or control["kind"]
    if kind != control["kind"]:
        raise HTTPException(status_code=400, detail=f"Control definition kind '{kind}' does not match control '{req.control_id}'")

    ref_date = None
    if req.as_of:
        try:
            ref_date = datetime.date.fromisoformat(req.as_of[:10])
        except ValueError:
            raise HTTPException(status_code=400, detail="as_of must be YYYY-MM-DD")

    try:
        options = ARCHIVAL_DATASETS if kind == "archival" else VULNERABILITY_DATASETS
        if req.dataset not in options:
            raise HTTPException(status_code=400, detail=f"Unknown dataset '{req.dataset}'")
        if kind == "archival":
            result = evaluate_archival_control(definition, dataset=req.dataset, reference_date=ref_date)
        else:
            if not definition.get("has_sla_rules", True) or not definition.get("structured_rules"):
                raise HTTPException(status_code=400, detail="No vulnerability SLA rules were extracted from the policy; nothing to evaluate.")
            result = evaluate_vulnerability_control(definition, dataset=req.dataset, reference_date=ref_date)
    except FileNotFoundError as e:
        raise HTTPException(status_code=503, detail=str(e))

    report = build_report(control, req.policy or {}, definition, result, tested_by=req.tested_by or x_user_email)
    save_report(report)
    return report


@router.get("/reports")
def reports(limit: int = 50) -> list[dict[str, Any]]:
    return list_reports(limit=limit)


@router.get("/reports/{report_id}")
def report_detail(report_id: str) -> dict[str, Any]:
    rep = get_report(report_id)
    if not rep:
        raise HTTPException(status_code=404, detail="Report not found")
    return rep


@router.post("/snapshot/rebuild")
def rebuild_snapshot() -> dict[str, Any]:
    """Recreate the isolated post-execution evaluation snapshot (does not touch live databases)."""
    return build_archival_snapshot()

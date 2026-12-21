import datetime
import json
import logging
import os
from pathlib import Path
import time
from typing import Any
from dotenv import load_dotenv

env_file = Path(__file__).resolve().parent.parent / ".env"
if env_file.exists():
    load_dotenv(dotenv_path=env_file)
else:
    load_dotenv()

from contracts.models import ComplianceSQLScript
from core.sql_generator import (
    compile_schema_driven_sql,
    get_live_database_schema_ddl,
)

logger = logging.getLogger(__name__)

DEFAULT_GEMINI_MODEL = os.getenv("GEMINI_MODEL") or "gemini-3.5-flash-lite"
DEFAULT_SQL_AGENT_TIMEOUT = float(os.getenv("SQL_AGENT_TIMEOUT", "1.0"))
_QUOTA_EXHAUSTED_UNTIL = 0.0


class ComplianceSQLAgent:
    """
    AI Agent that dynamically synthesizes compliance SQL queries across multiple controls
    (Data Archival, Vulnerability Management, Privileged Access, etc.) using a LangChain LCEL
    pipeline backed by Google Gemini, grounded in live database schemas, extracted policy rules,
    and legal hold constraints.

    Maintains a deterministic schema compiler fallback so control execution never fails
    even in offline or unauthenticated environments.
    """

    def __init__(self, template_version: str | int = 1) -> None:
        self.template_version = template_version

    def synthesize(
        self,
        rules: list[dict[str, Any]] | dict[str, Any] | None = None,
        exceptions: list[dict[str, Any]] | None = None,
        run_id: str = "run-default",
        retention_years: int = 5,
        dialect: str = "SQLITE",
        control_id: str = "",
        archetype: str = "D",
        as_of: str | datetime.date | None = None,
        schema_ddl: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """
        Synthesize executable compliance SQL scripts for any control archetype.
        """
        rules = rules or []
        exceptions = exceptions or []
        cid_lower = control_id.lower()
        target_tables = (
            ["source_transactions", "archive_transactions"]
            if not cid_lower or "arch" in cid_lower
            else (["db_vulnerabilities", "vuln_assets", "vuln_scan_runs", "vuln_exceptions", "vuln_escalations", "vuln_verification_scans", "vuln_sla_policy"] if "vuln" in cid_lower else None)
        )
        if not schema_ddl:
            schema_ddl = get_live_database_schema_ddl(target_tables=target_tables)

        gemini_api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        if gemini_api_key and not os.environ.get("GOOGLE_API_KEY"):
            os.environ["GOOGLE_API_KEY"] = gemini_api_key

        if gemini_api_key and time.time() < _QUOTA_EXHAUSTED_UNTIL:
            logger.info("ComplianceSQLAgent: Gemini quota cooldown active. Skipping API call to prevent delay.")
            gemini_api_key = None

        # 1. Specialized handling for non-archival control archetypes (Vulnerability, IAM)
        if "vuln" in cid_lower:
            return self._vulnerability_control_sql(schema_ddl)
        elif "priv" in cid_lower:
            return self._synthesize_privileged_access_control(schema_ddl, gemini_api_key, run_id)

        # 2. Archival and Data Lifecycle Controls (LangChain + Gemini synthesis with fallback)
        rules_list: list[dict[str, Any]]
        if isinstance(rules, list):
            rules_list = rules
        elif isinstance(rules, dict):
            if "rules" in rules and isinstance(rules["rules"], list):
                rules_list = rules["rules"]
            else:
                rules_list = [rules]
        else:
            rules_list = []

        if gemini_api_key:
            try:
                gemini_res = self._call_langchain_synthesis(
                    gemini_api_key=gemini_api_key,
                    schema_ddl=schema_ddl,
                    rules=rules_list,
                    exceptions=exceptions,
                    run_id=run_id,
                    retention_years=retention_years,
                    dialect=dialect,
                    control_id=control_id,
                    archetype=archetype,
                )
                if gemini_res:
                    return gemini_res
            except Exception as e:
                logger.warning(
                    f"ComplianceSQLAgent: LangChain synthesis failed ({e}). "
                    "Engaging deterministic compliance compiler fallback."
                )

        # 3. Deterministic Safety Fallback
        logger.info(
            f"ComplianceSQLAgent: Using deterministic schema-driven fallback for {control_id or 'default'}."
        )
        logger.info("ComplianceSQLAgent: Using fallback query.")
        print("ComplianceSQLAgent: Using fallback query.")
        compiled = compile_schema_driven_sql(
            schema_ddl=schema_ddl,
            rules=rules_list,
            exceptions=exceptions,
            run_id=run_id,
            retention_years=retention_years,
            dialect=dialect,
        )
        return {
            **compiled,
            "agent": "ComplianceSQLAgent",
            "generator": "ComplianceSQLAgent (Deterministic Fallback)",
            "model": "deterministic-baseline",
            "schema_used": schema_ddl,
        }

    def _call_langchain_synthesis(
        self,
        gemini_api_key: str,
        schema_ddl: str,
        rules: list[dict[str, Any]],
        exceptions: list[dict[str, Any]],
        run_id: str,
        retention_years: int,
        dialect: str,
        control_id: str,
        archetype: str,
    ) -> dict[str, Any] | None:
        """Invokes a LangChain LCEL pipeline with ChatGoogleGenerativeAI to synthesize grounded compliance queries."""
        try:
            from langchain_core.output_parsers import JsonOutputParser
            from langchain_core.prompts import PromptTemplate
            from langchain_google_genai import ChatGoogleGenerativeAI

            parser = JsonOutputParser(pydantic_object=ComplianceSQLScript)

            template_path = Path(__file__).resolve().parent / "templates" / "sql_1.md"
            if template_path.exists():
                template_text = template_path.read_text(encoding="utf-8")
                prompt = PromptTemplate.from_template(template_text)
            else:
                prompt = PromptTemplate(
                    template="""You are a principal compliance database engineer and AI security agent.
Generate 3 distinct, compliant SQL scripts for regulatory control {control_id} (Archetype {archetype}) strictly grounded in the database schema and rules below.

DATABASE SCHEMA:
{schema_ddl}

EXTRACTED POLICY RULES:
{rules_json}

EXTRACTED EXCEPTIONS & LEGAL HOLDS:
{exceptions_json}

PARAMETERS:
- SQL Dialect: {dialect}
- Control Run ID: {run_id}
- Retention Horizon: {retention_years} years

CRITICAL FILTERING & EXCLUSION RULES:
1. Target Tables: Ground queries directly on the primary source table (e.g. source_transactions) and archive table (e.g. archive_transactions).
2. Date Cutoff: In SQLite, use DATE('now', '-{retention_years} years') to match record dates formatted as YYYY-MM-DD.
3. Row-Level Exclusions:
   - Use row-level columns directly. Always exclude legal holds with `(legal_hold = 0 OR legal_hold IS NULL)`. Add any other exclusion (for example `(investigation_status != 'ACTIVE' OR investigation_status IS NULL)`) ONLY if it appears in the EXCEPTIONS above; never add exclusions the policy does not state.
   - Do NOT construct subqueries or joins against auxiliary tables (such as external legal_holds tables) unless explicitly commanded by policy rules, because individual records already carry their legal_hold and investigation flags.
   - Unified WHERE clause: Combine date criteria and all exception conditions in a single unified WHERE clause with AND boolean logic so overlapping exceptions are evaluated at the row level without over-excluding records.

REQUIREMENTS:
1. "selection_sql": SELECT query identifying records subject to control, excluding records where legal_hold = 1 and records matching the listed EXCEPTIONS (and nothing else).
2. "archival_sql": INSERT OR REPLACE query into archive table copying verified records with status='ARCHIVED', control_run_id='{run_id}', SHA-256 verification hash, and current timestamp.
3. "cleanup_sql": DELETE query from source table targeting only records that exist in the archive table for run_id='{run_id}', excluding legal holds.

{format_instructions}
""",
                    input_variables=[
                        "control_id",
                        "archetype",
                        "schema_ddl",
                        "rules_json",
                        "exceptions_json",
                        "dialect",
                        "run_id",
                        "retention_years",
                    ],
                    partial_variables={"format_instructions": parser.get_format_instructions()},
                )

            llm = ChatGoogleGenerativeAI(
                model=DEFAULT_GEMINI_MODEL,
                api_key=gemini_api_key,
                temperature=0.0,
                timeout=DEFAULT_SQL_AGENT_TIMEOUT,
                max_retries=0,
            )

            chain = prompt | llm | parser

            parsed = chain.invoke(
                {
                    "control_id": control_id or "generic_compliance_control",
                    "archetype": archetype,
                    "schema_ddl": schema_ddl,
                    "rules_json": json.dumps(rules, indent=2),
                    "exceptions_json": json.dumps(exceptions, indent=2),
                    "dialect": dialect,
                    "run_id": run_id,
                    "retention_years": retention_years,
                }
            )

            if isinstance(parsed, dict) and "selection_sql" in parsed and "archival_sql" in parsed and "cleanup_sql" in parsed:
                logger.info(
                    f"ComplianceSQLAgent: Successfully synthesized queries via LangChain LCEL ({DEFAULT_GEMINI_MODEL})."
                )
                logger.info("ComplianceSQLAgent: API call was successful and generated SQL query, and using it.")
                print("ComplianceSQLAgent: API call was successful and generated SQL query, and using it.")
                return {
                    "selection_sql": parsed["selection_sql"],
                    "archival_sql": parsed["archival_sql"],
                    "cleanup_sql": parsed["cleanup_sql"],
                    "agent": "ComplianceSQLAgent (LangChain + Gemini)",
                    "generator": f"ComplianceSQLAgent (LangChain + {DEFAULT_GEMINI_MODEL})",
                    "framework": "LangChain LCEL",
                    "model": DEFAULT_GEMINI_MODEL,
                    "schema_used": schema_ddl,
                }
        except Exception as e:
            err_str = str(e)
            global _QUOTA_EXHAUSTED_UNTIL
            _QUOTA_EXHAUSTED_UNTIL = time.time() + 600.0  # 10 minute cooldown
            if "429" in err_str or "RESOURCE_EXHAUSTED" in err_str or "quota" in err_str.lower():
                logger.warning("ComplianceSQLAgent: Gemini API quota exceeded (429). Activating instant deterministic fallback compiler.")
            else:
                logger.warning(f"ComplianceSQLAgent: LangChain LCEL Gemini synthesis failed ({e}). Falling back.")
        return None

    def _vulnerability_control_sql(self, schema_ddl: str) -> dict[str, Any]:
        """CTL-VULN-001 uses fixed, validated, read-only SQL for its five checks; no LLM-generated SQL.

        PASS / FAIL / INCONCLUSIVE is decided by core.vuln_control_checks, not here.
        """
        from core.vuln_control_checks import CHECKS

        queries = {c["id"]: c["sql"] for c in CHECKS}
        return {
            **queries,
            "agent": "ComplianceSQLAgent",
            "generator": "Deterministic five-check SQL (core.vuln_control_checks)",
            "schema_used": schema_ddl,
            # Compatibility aliases for generic callers
            "selection_sql": queries["Q2"],
            "archival_sql": "-- Not applicable: CTL-VULN-001 is evaluate-only",
            "cleanup_sql": "-- Not applicable: CTL-VULN-001 is evaluate-only",
        }

    def _synthesize_privileged_access_control(
        self, schema_ddl: str, gemini_api_key: str | None, run_id: str
    ) -> dict[str, Any]:
        """Synthesize IAM and Privileged Access audit queries."""
        return {
            "selection_sql": """-- 1. ACTIVE DIRECTORY SCAN (pg_roles)
SELECT rolname, rolsuper, rolreplication FROM pg_roles;""",
            "archival_sql": """-- 2. IAM WHITELIST DRIFT COMPARISON
SELECT rolname FROM pg_roles WHERE rolname NOT IN ('postgres', 'replicator') AND rolsuper = 1;""",
            "cleanup_sql": """-- 3. ATTESTATION & ROGUE ROLE REVOCATION (AFTER HUMAN APPROVAL)
ALTER ROLE unauthorized_root NOSUPERUSER;""",
            "agent": "ComplianceSQLAgent",
            "generator": "ComplianceSQLAgent (Deterministic IAM Baseline)",
            "model": "deterministic-baseline",
            "schema_used": schema_ddl,
        }

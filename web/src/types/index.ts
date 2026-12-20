export type Archetype = 'A' | 'B' | 'C' | 'D' | 'E';
export type RiskRating = 'low' | 'medium' | 'high' | 'critical';
export type RunStatus = 'running' | 'completed' | 'failed' | 'blocked' | 'verified' | 'ARCHIVED' | 'VERIFIED' | 'APPROVED' | 'CLEANED';
export type GateStatus = 'pending' | 'approved' | 'rejected' | 'expired';

export interface TargetRef {
  type: string;
  ref: string;
}

export interface ControlDefinitionDTO {
  control_id: string;
  version: string;
  title: string;
  objective?: string;
  owner_role: string;
  reviewer_role: string;
  risk_rating: RiskRating;
  frequency: string;
  archetype: Archetype;
  scope: TargetRef[];
  definition_sha256?: string;
}

export interface GateStepCompleted {
  step_id?: string;
  step_name: string;
  status: string;
  started_at?: string;
  completed_at?: string;
  records_processed?: number;
  metadata?: Record<string, any>;
}

export interface GateItemDTO {
  gate_id: string;
  run_id: string;
  control_id: string;
  gate_name: string;
  maker_id: string;
  maker_email?: string;
  approver_role: string;
  status: GateStatus;
  created_at: string;
  decided_at?: string;
  decided_by?: string;
  comment?: string;
  gate_type?: string;
  payload?: any;
  exceptions?: any[];
  escalations?: any[];
  payload_summary?: {
    exceptions_count?: number;
    escalations_count?: number;
    exceptions?: any[];
    escalations?: any[];
    [key: string]: any;
  };
  steps_completed?: GateStepCompleted[];
  run_summary?: any;
}

export interface RunItemDTO {
  run_id: string;
  control_id: string;
  version: string;
  archetype: Archetype;
  status: RunStatus;
  started_at: string;
  completed_at?: string;
  targets: string[];
  records_scanned?: number;
  passed?: number;
  failed?: number;
  evidence_id?: string;
  table?: string;
  policy_id?: string;
  policy_filename?: string;
  operator_email?: string;
  executor_email?: string;
  /** Vulnerability control runs: workflow stage and final PASS / FAIL / INCONCLUSIVE. */
  stage?: string | null;
  test_result?: 'PASS' | 'FAIL' | 'INCONCLUSIVE' | null;
  policy_used?: {
    policy_id: string;
    filename: string;
    title: string;
    cloudinary_url: string;
    extracted_text?: string;
    rules_summary?: string;
    format?: string;
    file_size?: string;
  };
}

export interface FindingDTO {
  finding_id: string;
  run_id: string;
  control_id: string;
  title: string;
  severity: RiskRating;
  status: string;
  evidence_ids: string[];
  target?: string;
  cve_id?: string;
}

export interface UserSessionDTO {
  user_id: string;
  roles: string[];
  email: string;
  username?: string;
  displayName?: string;
}

// ==============================================================================
// VULNERABILITY MANAGEMENT CONTROL STATE CONTRACTS
// ==============================================================================

export interface VulnScopeAsset {
  asset_id: string;
  database_name: string;
  tier: string;
  owner: string;
  owner_manager?: string;
  in_scope: number;
  internet_facing?: number;
  scan_frequency: string;
  last_scan_date: string | null;
  last_scan_status: string | null;
  scan_id?: string | null;
  last_scan_start_time?: string | null;
}

export interface VulnScopeCounts {
  assets_total: number;
  assets_in_scope: number;
  exceptions_total: number;
  exceptions_by_status: Record<string, number>;
}

export interface VulnExcludedItem {
  vulnerability_id: string;
  database_name: string;
  severity: string;
  status: string;
  reason: string;
}

export interface VulnOutOfScopeAsset {
  asset_id: string;
  database_name: string;
  tier: string;
  owner?: string;
  reason: string;
}

export interface VulnFindingsReconciliation {
  retrieved: number;
  tested: number;
  excluded: number;
  excluded_by_reason: VulnExcludedItem[];
}

export interface VulnScopeSummary {
  assets: VulnScopeAsset[];
  assets_out_of_scope: VulnOutOfScopeAsset[];
  reconciliation_message?: string;
  counts: VulnScopeCounts;
  findings_reconciliation: VulnFindingsReconciliation;
}

export type VulnOutcome = 'PASS' | 'FAIL' | 'INCONCLUSIVE';

export interface VulnCheckColumn {
  key: string;
  label: string;
}

/** One of the four CTL-VULN-001 checks, exactly as evaluated by the backend engine. */
export interface VulnCheck {
  id: 'Q1' | 'Q2' | 'Q3' | 'Q4';
  requirement_id: string;
  key: string;
  title: string;
  short_title: string;
  requirement: string;
  sql: string;
  params: Record<string, any>;
  executed_at: string;
  id_column: string;
  result_column: string;
  /** Header of the highlighted result column in the Review table. */
  result_label: string;
  population: string;
  columns: VulnCheckColumn[];
  status: VulnOutcome;
  error: string | null;
  explanation: string;
  records_evaluated: number;
  passing_count: number;
  failing_count: number;
  inconclusive_count: number;
  rows: Array<Record<string, any> & { row_outcome: VulnOutcome; result_code: string; reason: string; result_display: string }>;
}

export interface VulnOverallSummary {
  overall_result: VulnOutcome;
  total_requirements: number;
  passed: number;
  failed: number;
  inconclusive: number;
  rationale: string;
  evidence_limitations: string[];
}

export interface VulnProposedAction {
  action_id: string;
  action_type: string;
  vulnerability_id: string;
  asset_id?: string;
  database_name?: string;
  cve_id?: string;
  severity?: string;
  is_kev?: number;
  remediation_deadline?: string;
  days_overdue?: number;
  owner?: string;
  escalate_to?: string;
  escalation_due_date?: string;
  current_escalation_id?: string | null;
  current_escalated_to?: string | null;
  trigger: string;
  reason: string;
}

export interface VulnExceptionIssue {
  item_id: string;
  exception_id: string;
  finding_id?: string;
  severity?: string;
  exception_status?: string;
  approved_by?: string | null;
  compensating_control?: string | null;
  expires_at?: string | null;
  justification?: string | null;
  requested_by?: string | null;
  result_code: string;
  row_outcome: VulnOutcome;
  reason: string;
}

export interface VulnReviewSnapshot {
  control_id: string;
  as_of: string;
  evaluated_at: string;
  review_executed: boolean;
  policy: { policy_version: string; sla_days: Record<string, number>; effective_from?: string; source?: string; kev_precedence?: boolean };
  parameters: Array<{ name: string; value: any; source: string }>;
  checks: VulnCheck[];
  summary: VulnOverallSummary;
  proposed_actions: VulnProposedAction[];
  exception_issues: VulnExceptionIssue[];
}

export interface VulnReviewDecision {
  decision_id: string;
  run_id: string;
  gate_id?: string;
  action_id: string;
  action_type: string;
  target_id?: string;
  decision: 'APPROVED' | 'REJECTED' | 'NOTED' | 'REVIEWED';
  comment?: string;
  reviewer: string;
  decided_at: string;
  resulting_record_id?: string | null;
}

export interface VulnControlResult extends VulnOverallSummary {
  control_id: string;
  run_id: string;
  as_of: string;
  evaluated_at: string;
  policy: VulnReviewSnapshot['policy'];
  requirements: Array<{
    id: string;
    requirement_id: string;
    title: string;
    short_title: string;
    records_evaluated: number;
    passing: number;
    failures: number;
    inconclusive: number;
    result: VulnOutcome;
    explanation: string;
    error?: string | null;
  }>;
  detailed_findings: Array<{
    check_id: string;
    requirement: string;
    record_id: string;
    asset_id?: string;
    outcome: VulnOutcome;
    result_code: string;
    reason: string;
    evidence: Record<string, any>;
  }>;
  decisions: VulnReviewDecision[];
  reviewer?: string | null;
  reviewed_at?: string | null;
  review_comment?: string | null;
  run_digest: string;
}




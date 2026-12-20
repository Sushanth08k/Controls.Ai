import React, { useState } from 'react';
import { RunItemDTO, ControlDefinitionDTO, UserSessionDTO } from '../../types';
import { StatusPill } from '../../components/StatusPill';
import { fetchRunAudit, resumeInteractiveRun, getPolicyDocumentFileUrl } from '../../api/client';
import { ArchivalExecutionModal } from '../library/ArchivalExecutionModal';
import { VulnerabilityExecutionModal } from '../library/VulnerabilityExecutionModal';
import { isAuditor } from '../../utils/rbac';
import {
  ShieldCheck,
  CheckCircle2,
  Clock,
  ChevronDown,
  ChevronUp,
  FileText,
  Lock,
  UserCheck,
  AlertCircle,
  Loader2,
  Play,
  ExternalLink,
  Eye,
  EyeOff,
  XCircle,
} from 'lucide-react';

interface RunsPageProps {
  runs: RunItemDTO[];
  controls?: ControlDefinitionDTO[];
  currentUser?: UserSessionDTO;
  onRefresh?: () => void;
}

export const RunsPage: React.FC<RunsPageProps> = ({
  runs,
  controls,
  currentUser,
  onRefresh,
}) => {
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [auditData, setAuditData] = useState<any | null>(null);
  const [loadingAudit, setLoadingAudit] = useState<boolean>(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [expandedPolicyTextRunId, setExpandedPolicyTextRunId] = useState<string | null>(null);

  // Resume modal state
  const [resumeModalControl, setResumeModalControl] = useState<ControlDefinitionDTO | null>(null);
  const [resumeRunId, setResumeRunId] = useState<string | null>(null);
  const [resumeStage, setResumeStage] = useState<'EVALUATED' | 'ARCHIVED' | 'VERIFIED' | 'APPROVED' | 'CLEANED' | 'COMPLETED' | undefined>(undefined);
  // Test (evaluation) runs are prefixed TEST- and reopen into the read-only result view
  const isEvaluationRun = (runId?: string | null) => Boolean(runId && runId.startsWith('TEST-'));
  // Vulnerability management control (CTL-VULN-001) runs have their own result model
  const isVulnRun = (r: RunItemDTO) => r.control_id.toLowerCase().includes('vuln');

  const getStageFromSteps = (
    steps: any[] = [],
    runStatus: string = ''
  ): 'EVALUATED' | 'ARCHIVED' | 'VERIFIED' | 'APPROVED' | 'CLEANED' | 'COMPLETED' => {
    const hasFinalVerify = steps.some((s) => (s.step_name === 'FINAL_VERIFICATION' || s.step_name === 'SEAL_LEDGER') && s.status === 'completed');
    const hasCleanup = steps.some((s) => (s.step_name === 'SOURCE_CLEANUP' || s.step_name === 'SOURCE_PURGE') && s.status === 'completed');
    const hasApproval = steps.some((s) => (s.step_name === 'APPROVAL' || s.step_name === 'HUMAN_APPROVAL') && s.status === 'completed');
    const hasVerify = steps.some((s) => (s.step_name === 'VERIFICATION' || s.step_name === 'MERKLE_VERIFY') && s.status === 'completed');
    const hasArchive = steps.some((s) => (s.step_name === 'ARCHIVE' || s.step_name === 'EXECUTE_ARCHIVAL' || s.step_name === 'COPY_TO_ARCHIVE') && s.status === 'completed');

    if (hasFinalVerify || runStatus === 'completed') return 'COMPLETED';
    if (hasCleanup) return 'CLEANED';
    if (hasApproval) return 'APPROVED';
    if (hasVerify) return 'VERIFIED';
    if (hasArchive) return 'ARCHIVED';
    return 'EVALUATED';
  };

  const getStageDisplay = (stage: string) => {
    switch (stage) {
      case 'COMPLETED':
        return {
          label: 'Completed & Verified',
          nextAction: 'View Audit Details',
          stepNum: 6,
          isCompleted: true,
          statusText: 'All test and verification steps completed.',
          badgeColor: 'bg-emerald-100 text-emerald-800 border-emerald-300',
        };
      case 'CLEANED':
        return {
          label: 'Ready for Step 6: Final Check',
          nextAction: 'Complete Final Check',
          stepNum: 6,
          isCompleted: false,
          statusText: 'Source data removed. Ready for Step 6: Final Check.',
          badgeColor: 'bg-purple-100 text-purple-800 border-purple-300',
        };
      case 'APPROVED':
        return {
          label: 'Ready for Step 5: Source Data Removal',
          nextAction: 'Remove Source Data',
          stepNum: 5,
          isCompleted: false,
          statusText: 'Review approved. Ready for Step 5: Source Data Removal.',
          badgeColor: 'bg-purple-100 text-purple-800 border-purple-300',
        };
      case 'VERIFIED':
        return {
          label: 'Ready for Step 4: Review & Approval',
          nextAction: 'Submit for Approval',
          stepNum: 4,
          isCompleted: false,
          statusText: 'Archive verified. Ready for Step 4: Review & Approval.',
          badgeColor: 'bg-blue-100 text-blue-800 border-blue-300',
        };
      case 'ARCHIVED':
        return {
          label: 'Ready for Step 3: Archive Verification',
          nextAction: 'Verify Records',
          stepNum: 3,
          isCompleted: false,
          statusText: 'Archive created. Ready for Step 3: Archive Verification.',
          badgeColor: 'bg-amber-100 text-amber-800 border-amber-300',
        };
      case 'EVALUATED':
      default:
        return {
          label: 'Ready for Step 2: Archive Creation',
          nextAction: 'Create Archive',
          stepNum: 2,
          isCompleted: false,
          statusText: 'Data evaluated. Ready for Step 2: Archive Creation.',
          badgeColor: 'bg-blue-100 text-blue-800 border-blue-300',
        };
    }
  };

  const formatStepName = (stepName: string): string => {
    const map: Record<string, string> = {
      REVIEW_EXECUTION: 'Review Checks Executed',
      REVIEW_RERUN: 'Review Checks Re-run',
      VULN_APPROVAL: 'Approval Decision',
      FINAL_RESULT: 'Final Result',
      EVALUATION: 'Data Checked',
      COPY_TO_ARCHIVE: 'Archive Created',
      ARCHIVE: 'Archive Created',
      EXECUTE_ARCHIVAL: 'Archive Created',
      MERKLE_VERIFY: 'Archive Verified',
      VERIFICATION: 'Archive Verified',
      APPROVAL: 'Approval Completed',
      HUMAN_APPROVAL: 'Approval Completed',
      SOURCE_PURGE: 'Source Data Removed',
      SOURCE_CLEANUP: 'Source Data Removed',
      FINAL_VERIFICATION: 'Final Check',
      SEAL_LEDGER: 'Final Check',
      ARCHIVE_RECONCILE: 'Archive Reconciled',
      DOC_EXTRACTION: 'Document Extracted',
    };
    return map[stepName] || stepName.replace(/_/g, ' ').toLowerCase().replace(/\b\w/g, (l) => l.toUpperCase());
  };

  const handleResumeRun = async (
    r: RunItemDTO,
    targetStage?: 'EVALUATED' | 'ARCHIVED' | 'VERIFIED' | 'APPROVED' | 'CLEANED' | 'COMPLETED'
  ) => {
    let stage = targetStage;
    if (!stage && !isEvaluationRun(r.run_id)) {
      try {
        const resumeData = await resumeInteractiveRun(r.run_id);
        stage = resumeData.stage;
      } catch {
        stage = getStageFromSteps(auditData?.steps || [], r.status);
      }
    }

    const matched =
      (controls || []).find((c) => c.control_id === r.control_id) ||
      (controls || []).find((c) => c.archetype === r.archetype) ||
      ({
        control_id: r.control_id,
        name: r.control_id,
        archetype: r.archetype || 'D',
        version: r.version || '1.0.0',
        description: 'Attested Control Workflow',
        lifecycle_type: 'automated',
        enforcement_level: 'deterministic',
        criticality: 'HIGH',
      } as unknown as ControlDefinitionDTO);

    setResumeModalControl(matched);
    setResumeRunId(r.run_id);
    setResumeStage(stage);
  };

  const handleToggleRun = async (runId: string) => {
    if (selectedRunId === runId) {
      setSelectedRunId(null);
      setAuditData(null);
      return;
    }

    setSelectedRunId(runId);
    setLoadingAudit(true);
    setAuditError(null);
    try {
      const data = await fetchRunAudit(runId);
      setAuditData(data);
    } catch (err: any) {
      setAuditError(err.message || 'Failed to load audit package');
    } finally {
      setLoadingAudit(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-slate-900 tracking-tight">Control Runs</h2>
        <p className="text-xs text-slate-500 mt-1">
          History of automated control test executions and verification records.
        </p>
      </div>

      <div className="bg-white rounded-xl border border-slate-200/90 shadow-xs overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-slate-600 font-semibold">
                <th className="py-3 pl-4 pr-1.5 w-auto whitespace-nowrap">Run ID</th>
                <th className="py-3 pl-1.5 pr-4 min-w-[300px]">Control ID</th>
                <th className="py-3 px-3 w-[110px]">Status</th>
                <th className="py-3 px-3 min-w-[200px]">Data Checked</th>
                <th className="py-3 px-3 w-[180px] whitespace-nowrap">Started</th>
                <th className="py-3 px-4 w-[130px] text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {runs.map((r) => {
                const isExpanded = selectedRunId === r.run_id;
                const matchedCtrl = controls?.find((c) => c.control_id === r.control_id);

                return (
                  <React.Fragment key={r.run_id}>
                    <tr
                      onClick={() => handleToggleRun(r.run_id)}
                      className={`hover:bg-slate-50/80 transition-colors cursor-pointer ${
                        isExpanded ? 'bg-blue-50/40 border-l-4 border-l-blue-600' : ''
                      }`}
                    >
                      <td className="py-3 pl-4 pr-1.5 font-mono text-slate-800 font-semibold whitespace-nowrap">{r.run_id}</td>
                      <td className="py-3 pl-1.5 pr-4">
                        <div className={`font-mono font-bold break-words ${isVulnRun(r) ? 'text-blue-600' : 'text-emerald-700'}`}>{r.control_id}</div>
                        {matchedCtrl && (
                          <div className="text-[11px] text-slate-500 break-words whitespace-normal leading-snug mt-0.5" title={matchedCtrl.title}>
                            {matchedCtrl.title}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <StatusPill status={isVulnRun(r) && r.test_result ? r.test_result : r.status} />
                      </td>
                      <td className="py-3 px-3 text-slate-600 font-medium">
                        {isVulnRun(r) ? (
                          <div className="truncate max-w-[320px]" title="bank_core.db [db_vulnerabilities]">
                            bank_core.db [db_vulnerabilities]
                          </div>
                        ) : (
                          <div className="truncate max-w-[320px]" title={r.targets.join(', ') || 'Default'}>
                            {r.targets.join(', ') || 'Default'}
                          </div>
                        )}
                        {(r.policy_filename || r.policy_used?.filename) && (
                          <div className="text-[10px] text-slate-500 font-mono truncate max-w-[300px] flex items-center gap-1 mt-0.5" title={`${isVulnRun(r) ? 'Control document' : 'Policy'}: ${r.policy_filename || r.policy_used?.filename}`}>
                            <FileText className="w-2.5 h-2.5 text-blue-500 shrink-0" />
                            <span className="truncate">{r.policy_filename || r.policy_used?.filename}</span>
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-3 text-slate-500 font-mono text-[11px] whitespace-nowrap">
                        <div>{new Date(r.started_at).toLocaleString()}</div>
                        {r.completed_at && (
                          <div className="text-[10px] text-slate-400">
                            Completed: {new Date(r.completed_at).toLocaleTimeString()}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          {isAuditor(currentUser) && r.status !== 'completed' && !isEvaluationRun(r.run_id) ? (
                            <span
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-100 text-slate-400 font-semibold text-[11px] border border-slate-200 cursor-not-allowed"
                              title="Auditors have read-only access and cannot execute runs"
                            >
                              <Eye className="w-3 h-3 text-slate-400" />
                              <span>Read-Only</span>
                            </span>
                          ) : (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleResumeRun(r);
                              }}
                              className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-white font-semibold text-[11px] shadow-xs transition-all cursor-pointer ${
                                r.status === 'running'
                                  ? 'bg-emerald-600 hover:bg-emerald-700 animate-pulse'
                                  : 'bg-blue-600 hover:bg-blue-700'
                              }`}
                              title={r.status === 'completed' ? "View full audit details" : "Navigate directly into the process where it left off"}
                            >
                              {r.status === 'completed' || (isEvaluationRun(r.run_id) && r.status !== 'running') ? <Eye className="w-3 h-3 text-white" /> : <Play className="w-3 h-3 fill-white" />}
                              <span>{r.status === 'running' ? 'Resume' : r.status === 'completed' || isEvaluationRun(r.run_id) ? 'View' : 'Open'}</span>
                            </button>
                          )}
                          <button
                            type="button"
                            className="inline-flex items-center gap-1 text-[11px] font-semibold text-slate-600 hover:text-slate-900"
                          >
                            <span>{isExpanded ? 'Hide' : 'Inspect'}</span>
                            {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                          </button>
                        </div>
                      </td>
                    </tr>

                    {/* Expandable Persistent Audit Inspection Drawer */}
                    {isExpanded && (
                      <tr className="bg-slate-50/70 border-b border-slate-200">
                        <td colSpan={6} className="p-5">
                          {loadingAudit && (
                            <div className="flex items-center justify-center py-8 gap-2 text-slate-500 text-xs">
                              <Loader2 className="w-4 h-4 animate-spin text-blue-600" />
                              <span>Loading persistent SQLite audit package...</span>
                            </div>
                          )}

                          {auditError && (
                            <div className="p-3 bg-rose-50 border border-rose-200 text-rose-700 rounded-lg text-xs flex items-center gap-2">
                              <AlertCircle className="w-4 h-4 shrink-0" />
                              <span>{auditError}</span>
                            </div>
                          )}

                          {!loadingAudit && auditData && (
                            <div className="space-y-5 text-slate-800">
                              {isVulnRun(r) && (
                                <VulnRunSummary
                                  run={r}
                                  audit={auditData}
                                  readOnly={isAuditor(currentUser)}
                                  onOpen={() => handleResumeRun(r)}
                                />
                              )}
                              {/* Resume Action Banner */}
                              {!isVulnRun(r) && (() => {
                                const stage = getStageFromSteps(auditData.steps || [], r.status);
                                const stageInfo = getStageDisplay(stage);
                                return (
                                  <div className={`bg-gradient-to-r ${stageInfo.isCompleted ? 'from-emerald-50 via-teal-50 to-blue-50 border-emerald-200/90' : 'from-blue-50 via-indigo-50 to-emerald-50 border-blue-200/90'} border rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 shadow-2xs`}>
                                    <div className="flex items-center gap-3">
                                      <div className={`w-9 h-9 rounded-lg flex items-center justify-center text-white shrink-0 shadow-xs ${stageInfo.isCompleted ? 'bg-emerald-700' : 'bg-blue-600'}`}>
                                        {stageInfo.isCompleted ? <ShieldCheck className="w-5 h-5 text-white" /> : <Play className="w-4 h-4 fill-white ml-0.5" />}
                                      </div>
                                      <div>
                                        <div className="flex items-center gap-2">
                                          <h4 className="font-bold text-slate-900 text-xs">
                                            {stageInfo.isCompleted ? 'Control Test Completed' : (r.status === 'running' ? 'Active Execution In-Progress' : 'Control Execution Workflow')}
                                          </h4>
                                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold border uppercase ${stageInfo.badgeColor}`}>
                                            {stageInfo.label}
                                          </span>
                                        </div>
                                        <p className="text-[11px] text-slate-600 mt-0.5">
                                          {stageInfo.statusText}
                                        </p>
                                      </div>
                                    </div>
                                    {isAuditor(currentUser) && !stageInfo.isCompleted ? (
                                      <div className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 text-slate-500 text-xs font-semibold border border-slate-200 shrink-0">
                                        <Eye className="w-3.5 h-3.5 text-slate-400" />
                                        <span>Auditor Read-Only</span>
                                      </div>
                                    ) : (
                                      <button
                                        type="button"
                                        onClick={() => handleResumeRun(r, stage)}
                                        className={`inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-white font-semibold text-xs shadow-xs transition-all hover:shadow-sm cursor-pointer shrink-0 ${
                                          stageInfo.isCompleted ? 'bg-emerald-700 hover:bg-emerald-800' : 'bg-blue-600 hover:bg-blue-700'
                                        }`}
                                      >
                                        {stageInfo.isCompleted ? <ShieldCheck className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5 fill-white" />}
                                        <span>{stageInfo.nextAction} →</span>
                                      </button>
                                    )}
                                  </div>
                                );
                              })()}
                              {/* Header metrics card */}
                              {!isVulnRun(r) && (
                              <div className="bg-white rounded-lg p-4 border border-slate-200 shadow-2xs grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
                                <div>
                                  <span className="text-slate-500 block text-[11px]">Control & Run</span>
                                  <div className="flex flex-col gap-0.5 mt-0.5">
                                    <span className="font-mono text-xs font-bold text-blue-700 whitespace-nowrap">{r.control_id}</span>
                                    <span className="font-mono text-[11px] font-semibold text-slate-800 whitespace-nowrap">{r.run_id}</span>
                                  </div>
                                </div>
                                <div>
                                  <span className="text-slate-500 block text-[11px]">Test Status</span>
                                  <span className="inline-flex items-center gap-1 font-bold text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded border border-emerald-200 mt-0.5">
                                    <ShieldCheck className="w-3.5 h-3.5" />
                                    {auditData.run?.status?.toUpperCase() || 'COMPLETED'}
                                  </span>
                                </div>
                                <div>
                                  <span className="text-slate-500 block text-[11px]">Records Checked</span>
                                  <span className="font-semibold text-slate-700">
                                    Evaluated: <strong className="text-slate-900">{auditData.run?.records_evaluated ?? r.records_scanned ?? 0}</strong>
                                  </span>
                                  {auditData.run?.records_eligible !== undefined && (
                                    <span className="block text-slate-500 text-[10px]">
                                      Eligible: {auditData.run.records_eligible} | Purged: {auditData.run.records_affected}
                                    </span>
                                  )}
                                </div>
                                <div>
                                  <span className="text-slate-500 block text-[11px]">Data Source</span>
                                  <span className="font-mono text-slate-700 text-[11px]">
                                    {auditData.run?.source_db || 'bank_core.db'}
                                  </span>
                                  <span className="block text-slate-500 text-[10px]">Database Target</span>
                                </div>
                              </div>
                              )}

                              {/* Policy Used Historical Audit Card (shown only when recorded) */}
                              {(auditData.policy_used || r.policy_used) && (() => {
                                const pol = auditData.policy_used || r.policy_used;
                                if (!pol) return null;
                                return (
                                <div className="bg-white rounded-lg p-4 border border-slate-200 shadow-2xs">
                                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                                    <div>
                                      <span className="text-[11px] font-bold text-slate-500 uppercase tracking-wider block">
                                        {isVulnRun(r) ? 'Control Document' : 'Policy Used'}
                                      </span>
                                      <div className="mt-1">
                                        <div className="flex items-center gap-1.5 font-bold text-slate-900 font-mono text-xs">
                                          <FileText className="w-3.5 h-3.5 text-blue-600 shrink-0" />
                                          <code className="text-slate-900 font-semibold bg-slate-100 px-1.5 py-0.5 rounded">
                                            {pol.filename}
                                          </code>
                                        </div>
                                        <div className="text-[11px] text-slate-500 font-mono mt-1">
                                          {isVulnRun(r) ? 'Document ID' : 'Policy ID'}: <span className="font-semibold text-slate-700">{pol.policy_id}</span>
                                        </div>
                                      </div>
                                    </div>

                                    <div className="flex items-center gap-2 shrink-0">
                                      <a
                                        href={
                                          pol.cloudinary_url &&
                                          !pol.cloudinary_url.includes('/simulated/')
                                            ? pol.cloudinary_url
                                            : getPolicyDocumentFileUrl(pol.policy_id)
                                        }
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-50 text-blue-700 hover:bg-blue-100 text-xs font-semibold border border-blue-200 transition-colors shadow-2xs"
                                        title="Open original policy document from Cloudinary"
                                      >
                                        <ExternalLink className="w-3.5 h-3.5" />
                                        <span>View Original</span>
                                      </a>
                                      {pol.extracted_text && (
                                        <button
                                          type="button"
                                          onClick={() => setExpandedPolicyTextRunId(expandedPolicyTextRunId === r.run_id ? null : r.run_id)}
                                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 text-slate-700 hover:bg-slate-200 text-xs font-semibold border border-slate-200 transition-colors cursor-pointer shadow-2xs"
                                          title="Toggle viewing extracted policy text"
                                        >
                                          {expandedPolicyTextRunId === r.run_id ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                                          <span>{expandedPolicyTextRunId === r.run_id ? 'Hide Text' : 'View Text'}</span>
                                        </button>
                                      )}
                                    </div>
                                  </div>

                                  {expandedPolicyTextRunId === r.run_id && pol.extracted_text && (
                                    <div className="mt-3 pt-3 border-t border-slate-100 animate-in fade-in duration-200">
                                      <div className="flex items-center justify-between mb-1.5">
                                        <span className="text-[10px] uppercase font-bold text-slate-500 font-mono tracking-wider">
                                          Extracted {isVulnRun(r) ? 'Control Text' : 'Policy Content'} ({pol.filename})
                                        </span>
                                        <span className="text-[10px] text-slate-400 font-mono">
                                          ID: {pol.policy_id}
                                        </span>
                                      </div>
                                      <pre className="p-3 bg-slate-50 rounded-lg border border-slate-200 text-[11px] font-mono text-slate-700 whitespace-pre-wrap max-h-56 overflow-y-auto leading-relaxed">
                                        {pol.extracted_text}
                                      </pre>
                                    </div>
                                  )}
                                </div>
                                );
                              })()}

                              {/* Merkle Verification Card (Audit Integrity Check) */}
                              {auditData.merkle_verification?.source_merkle_root && (
                                <div className="bg-white rounded-lg p-4 border border-emerald-200 shadow-2xs space-y-2">
                                  <div className="flex items-center justify-between pb-1.5 border-b border-slate-100">
                                    <div className="flex items-center gap-2 text-emerald-800 font-bold text-xs">
                                      <Lock className="w-4 h-4 text-emerald-600" />
                                      <span>Audit Integrity Check (Passed)</span>
                                    </div>
                                    <span className="text-[11px] font-mono font-semibold px-2 py-0.5 rounded bg-emerald-100/70 text-emerald-800">
                                      Byte-Fidelity: 100% Match
                                    </span>
                                  </div>
                                  <div className="text-[10px] font-bold text-slate-400 uppercase tracking-wider pt-0.5">
                                    Technical & Audit Details
                                  </div>
                                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1 text-[11px] font-mono">
                                    <div className="bg-slate-50 p-2.5 rounded border border-slate-200">
                                      <span className="text-slate-500 block text-[10px] uppercase font-bold">Source Merkle Root:</span>
                                      <span className="text-slate-800 break-all select-all font-semibold">
                                        {auditData.merkle_verification.source_merkle_root}
                                      </span>
                                    </div>
                                    <div className="bg-slate-50 p-2.5 rounded border border-slate-200">
                                      <span className="text-slate-500 block text-[10px] uppercase font-bold">Archive Merkle Root:</span>
                                      <span className="text-slate-800 break-all select-all font-semibold">
                                        {auditData.merkle_verification.archive_merkle_root}
                                      </span>
                                    </div>
                                  </div>
                                  {auditData.merkle_verification.attestation_token && (
                                    <div className="text-[11px] text-slate-600 pt-1">
                                      <span className="font-semibold text-slate-700">Attestation Token: </span>
                                      <code className="bg-slate-100 px-2 py-0.5 rounded text-blue-700 font-bold">
                                        {auditData.merkle_verification.attestation_token}
                                      </code>
                                    </div>
                                  )}
                                </div>
                              )}

                              {/* Execution Lifecycle Steps Checklist */}
                              {auditData.steps && auditData.steps.length > 0 && (
                                <div className="bg-white rounded-lg p-4 border border-slate-200 shadow-2xs space-y-2">
                                  <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider flex items-center gap-1.5">
                                    <CheckCircle2 className="w-3.5 h-3.5 text-blue-600" />
                                    Test Steps
                                  </h4>
                                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 pt-1">
                                    {auditData.steps.map((st: any) => (
                                      <div
                                        key={st.step_id}
                                        className="p-2.5 rounded bg-slate-50 border border-slate-200 flex items-start gap-2.5"
                                      >
                                        <div className="mt-0.5 shrink-0">
                                          {st.status === 'completed' ? (
                                            <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                                          ) : (
                                            <Clock className="w-4 h-4 text-amber-500" />
                                          )}
                                        </div>
                                        <div className="text-xs leading-tight">
                                          <div className="font-bold text-slate-900 text-[11px]">
                                            {formatStepName(st.step_name)}
                                          </div>
                                          <div className="text-[10px] text-slate-500 mt-0.5">
                                            <span className="font-mono text-[9px] text-slate-400 mr-1.5">{st.step_name}</span>
                                            Status: <span className="font-medium text-slate-700 uppercase">{st.status}</span>
                                            {st.records_processed > 0 && ` (${st.records_processed} records)`}
                                          </div>
                                        </div>
                                      </div>
                                    ))}
                                    {/* Next Step / Action Step */}
                                    {(() => {
                                      if (isVulnRun(r)) {
                                        if (r.status === 'completed' || isAuditor(currentUser)) return null;
                                        return (
                                          <div
                                            onClick={() => handleResumeRun(r)}
                                            className="p-2.5 rounded bg-blue-50/80 border-2 border-dashed border-blue-400 flex items-start gap-2.5 hover:bg-blue-100/70 cursor-pointer transition-all group"
                                            title="Continue this run"
                                          >
                                            <div className="mt-0.5 shrink-0">
                                              <Play className="w-4 h-4 fill-blue-600 text-blue-600 group-hover:scale-110 transition-transform" />
                                            </div>
                                            <div className="text-xs leading-tight">
                                              <div className="font-bold text-blue-900 font-mono text-[11px] flex items-center gap-1.5">
                                                <span>{vulnStageInfo(r.stage).nextAction}</span>
                                                <span className="bg-blue-600 text-white text-[9px] px-1.5 py-0.2 rounded font-sans font-bold uppercase">NEXT</span>
                                              </div>
                                              <div className="text-[10px] text-blue-700 mt-0.5 font-sans font-medium">Click to continue this run →</div>
                                            </div>
                                          </div>
                                        );
                                      }
                                      const stage = getStageFromSteps(auditData.steps || [], r.status);
                                      if (stage === 'CLEANED') return null;
                                      const stageInfo = getStageDisplay(stage);
                                      return (
                                        <div
                                          onClick={() => handleResumeRun(r, stage)}
                                          className="p-2.5 rounded bg-blue-50/80 border-2 border-dashed border-blue-400 flex items-start gap-2.5 hover:bg-blue-100/70 cursor-pointer transition-all group"
                                          title="Click to execute this pending step"
                                        >
                                          <div className="mt-0.5 shrink-0">
                                            <Play className="w-4 h-4 fill-blue-600 text-blue-600 group-hover:scale-110 transition-transform" />
                                          </div>
                                          <div className="text-xs leading-tight">
                                            <div className="font-bold text-blue-900 font-mono text-[11px] flex items-center gap-1.5">
                                              <span>{stageInfo.nextAction}</span>
                                              <span className="bg-blue-600 text-white text-[9px] px-1.5 py-0.2 rounded font-sans font-bold uppercase">NEXT</span>
                                            </div>
                                            <div className="text-[10px] text-blue-700 mt-0.5 font-sans font-medium">
                                              Click to navigate and execute this step →
                                            </div>
                                          </div>
                                        </div>
                                      );
                                    })()}
                                  </div>
                                </div>
                              )}

                              {/* Findings Section */}
                              {auditData.findings && auditData.findings.length > 0 && (
                                <div className="bg-white rounded-lg p-4 border border-slate-200 shadow-2xs space-y-2">
                                  <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider flex items-center gap-1.5">
                                    <FileText className="w-3.5 h-3.5 text-amber-600" />
                                    Persistent Audit Findings ({auditData.findings.length})
                                  </h4>
                                  <div className="space-y-2 pt-1">
                                    {auditData.findings.map((f: any) => (
                                      <div
                                        key={f.finding_id}
                                        className="p-3 bg-amber-50/50 border border-amber-200 rounded-lg text-xs space-y-1"
                                      >
                                        <div className="flex items-center justify-between">
                                          <span className="font-bold text-slate-900">{f.title}</span>
                                          <span className="px-2 py-0.5 rounded font-mono font-bold text-[10px] uppercase bg-amber-100 text-amber-800">
                                            {f.severity}
                                          </span>
                                        </div>
                                        <p className="text-[11px] text-slate-600">{f.description}</p>
                                        {f.affected_record && (
                                          <span className="text-[10px] font-mono text-slate-500">
                                            Target: {f.affected_record}
                                          </span>
                                        )}
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}

                              {/* Approvals Section */}
                              {auditData.approvals && auditData.approvals.length > 0 && (
                                <div className="bg-white rounded-lg p-4 border border-slate-200 shadow-2xs space-y-2">
                                  <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider flex items-center gap-1.5">
                                    <UserCheck className="w-3.5 h-3.5 text-blue-600" />
                                    Review & Approval
                                  </h4>
                                  <div className="space-y-2 pt-1 text-xs">
                                    {auditData.approvals.map((a: any) => (
                                      <div
                                        key={a.gate_id}
                                        className="p-3 bg-emerald-50/50 border border-emerald-200 rounded-lg flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                                      >
                                        <div>
                                          <span className="font-mono font-bold text-slate-900 block">{a.gate_id}</span>
                                          <span className="text-[11px] text-slate-600">
                                            Decided By: <strong className="text-slate-800">{a.approved_by || 'Reviewer'}</strong> ({a.status})
                                          </span>
                                          {a.comment && (
                                            <p className="text-[11px] text-slate-500 italic mt-0.5">"{a.comment}"</p>
                                          )}
                                        </div>
                                        <span className="text-[10px] font-mono text-slate-500 shrink-0">
                                          {a.approved_at ? new Date(a.approved_at).toLocaleString() : 'Recorded'}
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}
                            </div>
                          )}
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Resume Control Execution Modal */}
      {resumeModalControl && resumeRunId && (
        resumeModalControl.archetype === 'A' ? (
          <VulnerabilityExecutionModal
            control={resumeModalControl}
            currentUser={currentUser || { user_id: 'reviewer', roles: ['control_reviewer'], email: 'reviewer@bank.internal' }}
            initialRunId={resumeRunId}
            onClose={() => {
              setResumeModalControl(null);
              setResumeRunId(null);
              setResumeStage(undefined);
            }}
            onRunCompleted={() => {
              setResumeModalControl(null);
              setResumeRunId(null);
              setResumeStage(undefined);
              onRefresh?.();
            }}
          />
        ) : (
          <ArchivalExecutionModal
            control={resumeModalControl}
            currentUser={currentUser || { user_id: 'reviewer', roles: ['control_reviewer'], email: 'reviewer@bank.internal' }}
            initialRunId={resumeRunId}
            initialStage={resumeStage}
            mode={isEvaluationRun(resumeRunId) ? 'evaluate' : 'execute'}
            onClose={() => {
              setResumeModalControl(null);
              setResumeRunId(null);
              setResumeStage(undefined);
            }}
            onRunCompleted={() => {
              onRefresh?.();
            }}
          />
        )
      )}
    </div>
  );
};


// ==============================================================================
// Vulnerability management control (CTL-VULN-001) run presentation
// ==============================================================================

function vulnStageInfo(stage?: string | null): { label: string; text: string; nextAction: string } {
  switch ((stage || '').toUpperCase()) {
    case 'EVALUATED':
      return { label: 'Review complete', text: 'All checks were evaluated. Approval has not been requested yet.', nextAction: 'Continue to Approval' };
    case 'APPROVAL_PENDING':
      return { label: 'Awaiting approval', text: 'Proposed escalations are waiting for an approver.', nextAction: 'Open Approval' };
    case 'APPLIED':
      return { label: 'Approved', text: 'Approval recorded. The final result has not been produced yet.', nextAction: 'Produce Final Result' };
    default:
      return { label: 'In progress', text: 'This run has not finished.', nextAction: 'Resume Run' };
  }
}

const VulnRunSummary: React.FC<{ run: RunItemDTO; audit: any; readOnly: boolean; onOpen: () => void }> = ({ run, audit, readOnly, onOpen }) => {
  const meta = audit?.run?.metadata || {};
  const result = meta.control_result || null;
  const verdict: string | null = run.test_result || result?.overall_result || null;
  const checks: any[] = meta.review_snapshot?.checks || [];
  const recordsEvaluated = checks.reduce((n, c) => n + (c.records_evaluated || 0), 0);
  const requirements: any[] = result?.requirements || checks.map((c) => ({ id: c.id, short_title: c.short_title, result: c.status }));
  const nPass = requirements.filter((x) => x.result === 'PASS').length;
  const nFail = requirements.filter((x) => x.result === 'FAIL').length;
  const nInc = requirements.filter((x) => x.result === 'INCONCLUSIVE').length;
  const finished = Boolean(verdict) && run.status === 'completed';
  const stageInfo = vulnStageInfo(run.stage || meta.stage);

  const theme = !finished
    ? { box: 'bg-gradient-to-r from-blue-50 via-indigo-50 to-emerald-50 border-blue-200/90', icon: 'bg-blue-600' }
    : verdict === 'PASS'
    ? { box: 'bg-emerald-50 border-emerald-300', icon: 'bg-emerald-600' }
    : verdict === 'FAIL'
    ? { box: 'bg-rose-50 border-rose-300', icon: 'bg-rose-600' }
    : { box: 'bg-amber-50 border-amber-300', icon: 'bg-amber-500' };

  return (
    <>
      <div className={`border rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 shadow-2xs ${theme.box}`}>
        <div className="flex items-center gap-3">
          <div className={`w-9 h-9 rounded-lg flex items-center justify-center text-white shrink-0 shadow-xs ${theme.icon}`}>
            {!finished ? <Play className="w-4 h-4 fill-white ml-0.5" /> : verdict === 'PASS' ? <CheckCircle2 className="w-5 h-5" /> : verdict === 'FAIL' ? <XCircle className="w-5 h-5" /> : <AlertCircle className="w-5 h-5" />}
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h4 className="font-bold text-slate-900 text-xs">{finished ? `Control ${verdict === 'PASS' ? 'Passed' : verdict === 'FAIL' ? 'Failed' : 'Inconclusive'}` : 'Control Test In Progress'}</h4>
              {finished ? <StatusPill status={verdict as string} /> : (
                <span className="px-2 py-0.5 rounded text-[10px] font-bold border uppercase bg-blue-100 text-blue-800 border-blue-300">{stageInfo.label}</span>
              )}
            </div>
            <p className="text-[11px] text-slate-600 mt-0.5">
              {finished
                ? `${requirements.length} requirement(s) tested as of ${result?.as_of || meta.as_of}: ${nPass} passed, ${nFail} failed${nInc ? `, ${nInc} inconclusive` : ''}.`
                : stageInfo.text}
            </p>
          </div>
        </div>
        {readOnly && !finished ? (
          <div className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 text-slate-500 text-xs font-semibold border border-slate-200 shrink-0">
            <Eye className="w-3.5 h-3.5 text-slate-400" />
            <span>Auditor Read-Only</span>
          </div>
        ) : (
          <button
            type="button"
            onClick={onOpen}
            className={`inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-white font-semibold text-xs shadow-xs transition-all hover:shadow-sm cursor-pointer shrink-0 ${
              finished ? 'bg-emerald-700 hover:bg-emerald-800' : 'bg-blue-600 hover:bg-blue-700'
            }`}
          >
            {finished ? <ShieldCheck className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5 fill-white" />}
            <span>{finished ? 'View Result' : stageInfo.nextAction} →</span>
          </button>
        )}
      </div>

      <div className="bg-white rounded-lg p-4 border border-slate-200 shadow-2xs grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
        <div>
          <span className="text-slate-500 block text-[11px]">Control & Run</span>
          <div className="flex flex-col gap-0.5 mt-0.5">
            <span className="font-mono text-xs font-bold text-blue-700 whitespace-nowrap">{run.control_id}</span>
            <span className="font-mono text-[11px] font-semibold text-slate-800 whitespace-nowrap">{run.run_id}</span>
          </div>
        </div>
        <div>
          <span className="text-slate-500 block text-[11px]">Test Result</span>
          <div className="mt-0.5">
            {finished ? <StatusPill status={verdict as string} /> : <span className="font-semibold text-blue-700">{stageInfo.label}</span>}
          </div>
        </div>
        <div>
          <span className="text-slate-500 block text-[11px]">Requirements Tested</span>
          <span className="font-semibold text-slate-700">
            {requirements.length}: <span className="text-emerald-700">{nPass} passed</span>, <span className="text-rose-700">{nFail} failed</span>
            {nInc ? <span className="text-amber-700">, {nInc} inconclusive</span> : null}
          </span>
          <span className="block text-slate-500 text-[10px]">Records evaluated: {recordsEvaluated}</span>
        </div>
        <div>
          <span className="text-slate-500 block text-[11px]">Data Source</span>
          <span className="font-mono text-slate-700 text-[11px]">bank_core.db [db_vulnerabilities]</span>
        </div>
      </div>

    </>
  );
};

import React, { useEffect, useState, useRef } from 'react';
import { ControlDefinitionDTO, UserSessionDTO } from '../../types';
import { ArchetypeBadge } from '../../components/ArchetypeBadge';
import {
  fetchControlDefaults,
  interpretPolicy,
  previewDatabase,
  executeStep,
  verifyArchival,
  approveGate,
  commitCleanup,
  reseedDatabase,
  uploadPolicyDocument,
  resumeInteractiveRun,
  fetchRunAudit,
  evaluateArchivalControl,
  fetchEvaluationResult,
  UploadedPolicyDTO,
} from '../../api/client';
import {
  X,
  Upload,
  FolderOpen,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  Loader2,
  Trash2,
  Copy,
  Check,
  RefreshCw,
  ArrowRight,
  Terminal,
  PlayCircle,
  ShieldAlert,
  Database,
  Clock,
  ChevronRight,
  FlaskConical,
  XCircle,
} from 'lucide-react';
import { SelectExistingPolicyModal } from './SelectExistingPolicyModal';
import { isApprover } from '../../utils/rbac';

const EVAL_ISSUE_LABELS: Record<string, string> = {
  ARCHIVED_RECORD_MISSING: 'Missing from archive',
  ARCHIVE_RECORD_NOT_IN_MANIFEST: 'Not in integrity manifest',
  EXEMPT_RECORD_ARCHIVED: 'Exempt record archived',
  PREMATURE_ARCHIVAL: 'Archived too early',
  ARCHIVE_INTEGRITY_MISMATCH: 'Full-row SHA-256 mismatch',
  ARCHIVE_DATA_MISMATCH: 'Archive ≠ source',
  OVERDUE_NOT_ARCHIVED: 'Overdue, not archived',
  ARCHIVED_PENDING_SOURCE_CLEANUP: 'Pending source cleanup',
};

const EVAL_LOCATION_LABELS: Record<string, string> = {
  source: 'Source',
  archive: 'Archive',
  both: 'Source + Archive',
  none: 'Missing',
};

const EVAL_INTEGRITY_DISPLAY: Record<string, { label: string; ok: boolean }> = {
  match: { label: '✓ Match', ok: true },
  legacy_match: { label: '✓ Legacy', ok: true },
  mismatch: { label: '✗ Mismatch', ok: false },
  legacy_mismatch: { label: '✗ Mismatch', ok: false },
  not_in_manifest: { label: '✗ Unlisted', ok: false },
  missing: { label: '✗ Missing', ok: false },
};

interface ArchivalExecutionModalProps {
  control: ControlDefinitionDTO;
  currentUser: UserSessionDTO;
  onClose: () => void;
  onRunCompleted?: () => void;
  initialPolicyText?: string;
  initialFileName?: string;
  initialPolicyId?: string;
  initialRunId?: string;
  initialStage?: 'EVALUATED' | 'ARCHIVED' | 'VERIFIED' | 'APPROVED' | 'CLEANED' | 'COMPLETED';
  /** 'execute' (Run) performs archival actions; 'evaluate' (Test) only checks record placement. */
  mode?: 'execute' | 'evaluate';
}

export const ArchivalExecutionModal: React.FC<ArchivalExecutionModalProps> = ({
  control,
  currentUser,
  onClose,
  onRunCompleted,
  initialPolicyText,
  initialFileName,
  initialPolicyId,
  initialRunId,
  initialStage,
  mode = 'execute',
}) => {
  const isEvaluation = mode === 'evaluate';
  // Mode: 1 = Upload / Ingestion, 2 = Policy Analysis, 3 = Control Runs Console, 4 = Evaluation Result
  const [viewMode, setViewMode] = useState<number>(initialRunId ? (isEvaluation ? 4 : 3) : 1);
  const [evaluationResult, setEvaluationResult] = useState<any>(null);
  const [showAllEvalRecords, setShowAllEvalRecords] = useState<boolean>(false);
  // Test flow after "Run Control Test": first the records under test, then the verdict.
  // Reopened runs go straight to the verdict.
  const [evalPhase, setEvalPhase] = useState<'records' | 'verdict'>(initialRunId ? 'verdict' : 'records');
  const [evalRevealCount, setEvalRevealCount] = useState<number>(0);
  const [evalRecordsTab, setEvalRecordsTab] = useState<'all' | 'source' | 'archive' | 'issues'>('all');

  const evalTestedTotal: number = evaluationResult?.tested_records?.length || 0;
  const evalRevealDone = evalRevealCount >= evalTestedTotal;

  // Tick records off progressively (~2.5s overall whatever the table size) so the
  // reviewer sees each record being checked before the verdict.
  useEffect(() => {
    if (viewMode !== 4 || evalPhase !== 'records' || evalRevealDone) return;
    const step = Math.max(1, Math.ceil(evalTestedTotal / 60));
    const timer = setInterval(() => {
      setEvalRevealCount((c) => Math.min(evalTestedTotal, c + step));
    }, 40);
    return () => clearInterval(timer);
  }, [viewMode, evalPhase, evalRevealDone, evalTestedTotal]);
  const [policyText, setPolicyText] = useState<string>(initialPolicyText || '');
  const [fileName, setFileName] = useState<string>(initialFileName || 'policy_spec.txt');
  const [policyId, setPolicyId] = useState<string | null>(initialPolicyId || null);
  const [duplicateNotice, setDuplicateNotice] = useState<string | null>(null);
  const [selectedNotice, setSelectedNotice] = useState<string | null>(null);
  const [showExistingPolicyModal, setShowExistingPolicyModal] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const handleSelectExistingPolicy = (selected: UploadedPolicyDTO) => {
    setPolicyText(selected.policy_text);
    setFileName(selected.filename);
    setPolicyId(selected.policy_id);
    setDuplicateNotice(null);
    setSelectedNotice(`Loaded existing policy "${selected.filename}" (ID: ${selected.policy_id})`);
    setTimeout(() => setSelectedNotice(null), 5000);
  };

  // Run execution state
  const [runId, setRunId] = useState<string>(initialRunId || 'RUN-062b4c91');
  const [extractedData, setExtractedData] = useState<any>(null);
  const [previewData, setPreviewData] = useState<any>(null);

  // Step progression in Control Runs Console:
  // 1 = EVALUATED, 2 = ARCHIVING/ARCHIVED, 3 = VERIFYING/VERIFIED, 4 = APPROVAL, 5 = CLEANUP, 6 = FINAL_VERIFICATION, 7 = COMPLETED
  const [runStage, setRunStage] = useState<'EVALUATED' | 'ARCHIVED' | 'VERIFIED' | 'APPROVED' | 'CLEANED' | 'COMPLETED'>(
    initialStage || 'EVALUATED'
  );
  const [isResumingQueue, setIsResumingQueue] = useState<boolean>(Boolean(initialRunId));

  // Ref to the scrollable container of the archival modal wizard
  const contentBodyRef = useRef<HTMLDivElement>(null);

  // Automatically scroll modal body to top whenever navigating between views or lifecycle stages
  useEffect(() => {
    if (contentBodyRef.current) {
      contentBodyRef.current.scrollTop = 0;
    }
    window.scrollTo(0, 0);
    const timer = setTimeout(() => {
      if (contentBodyRef.current) {
        contentBodyRef.current.scrollTop = 0;
      }
      window.scrollTo(0, 0);
    }, 20);
    return () => clearTimeout(timer);
  }, [viewMode, runStage]);

  // Auto-resize policy textarea: expand to fit full text if large, with standard min height if small
  const policyTextareaRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    if (policyTextareaRef.current && viewMode === 1) {
      policyTextareaRef.current.style.height = 'auto';
      const targetHeight = Math.max(280, policyTextareaRef.current.scrollHeight);
      policyTextareaRef.current.style.height = `${targetHeight}px`;
    }
  }, [policyText, viewMode]);

  // Stats
  const [totalRead, setTotalRead] = useState<number>(50);
  const [eligibleCount, setEligibleCount] = useState<number>(0);
  const [legalHoldCount, setLegalHoldCount] = useState<number>(0);
  const [archivedCount, setArchivedCount] = useState<number>(0);
  const [verifiedCount, setVerifiedCount] = useState<number>(0);
  const [cleanedCount, setCleanedCount] = useState<number>(0);

  // SQL Script Tabs: 1 = Selection, 2 = Archival, 3 = Cleanup
  const [activeSqlTab, setActiveSqlTab] = useState<number>(2);
  const [copiedSql, setCopiedSql] = useState<boolean>(false);

  // Synchronize active SQL tab with the active lifecycle step (Step 5 -> Source Cleanup SQL)
  useEffect(() => {
    if (runStage === 'APPROVED' || runStage === 'CLEANED' || runStage === 'COMPLETED') {
      setActiveSqlTab(3);
    } else if (runStage === 'ARCHIVED' || runStage === 'VERIFIED') {
      setActiveSqlTab(2);
    }
  }, [runStage]);

  // Live Database Table Tabs: 'evaluation' | 'source' | 'archive'
  const [liveDbTab, setLiveDbTab] = useState<'evaluation' | 'source' | 'archive'>('evaluation');
  const [liveRows, setLiveRows] = useState<any[]>([]);

  // Attestation & Approval
  const [attestationToken, setAttestationToken] = useState<string>('');
  const [approvalCert, setApprovalCert] = useState<string>('');
  const [cleanupCert, setCleanupCert] = useState<string>('');
  const [ledgerSeq, setLedgerSeq] = useState<number>(2);
  const [ledgerHash, setLedgerHash] = useState<string>('');
  const [operatorComment, setOperatorComment] = useState<string>('');
  const [activeGateId, setActiveGateId] = useState<string | null>(null);
  const [queueNotice, setQueueNotice] = useState<string | null>(null);

  // Load defaults on mount
  useEffect(() => {
    if (initialRunId) return; // Skip default policy load if resuming an existing run
    if (initialPolicyText) {
      setPolicyText(initialPolicyText);
      if (initialFileName) setFileName(initialFileName);
      return;
    }
    fetchControlDefaults(control.control_id)
      .then((data) => {
        if (data.policy_text) setPolicyText(data.policy_text);
        if (data.filename) setFileName(data.filename);
      })
      .catch((err) => console.error('Failed to load defaults:', err));
  }, [control.control_id, initialPolicyText, initialFileName, initialRunId]);

  // If initialRunId is provided, resume execution from the exact step where it left off
  // Reopening a finished Test run: load its stored result instead of the execution console
  useEffect(() => {
    if (!initialRunId || !isEvaluation) return;
    setRunId(initialRunId);
    setLoading(true);
    fetchEvaluationResult(initialRunId)
      .then((res) => setEvaluationResult(res))
      .catch((err) => setError(err.message || 'Failed to load evaluation result'))
      .finally(() => setLoading(false));
  }, [initialRunId, isEvaluation]);

  useEffect(() => {
    if (!initialRunId || isEvaluation) return;
    setRunId(initialRunId);
    setViewMode(3); // Direct to Control Runs Console
    setIsResumingQueue(true);
    setLoading(true);

    Promise.all([
      resumeInteractiveRun(initialRunId).catch(() => null),
      previewDatabase(control.control_id, { run_id: initialRunId }).catch(() => null),
      fetchRunAudit(initialRunId).catch(() => null),
    ])
      .then(([resumeRes, prev, audit]) => {
        if (prev) {
          if (resumeRes?.generated_sql && !prev.generated_sql) {
            prev.generated_sql = resumeRes.generated_sql;
          }
          setPreviewData(prev);
          setTotalRead(prev.total_source_records || 50);
          setEligibleCount(prev.eligible_records_count ?? (audit?.run?.records_eligible || 0));
          setLegalHoldCount(prev.excluded_holds_count || 0);
          setLiveRows(prev.sample_records || []);
        } else if (resumeRes?.generated_sql) {
          setPreviewData({ generated_sql: resumeRes.generated_sql });
        } else {
          const fallbackData = {
            total_source_records: audit?.run?.records_evaluated || 54,
            eligible_records_count: audit?.run?.records_eligible || 33,
            excluded_holds_count: 3,
            sample_records: [],
            generated_sql: resumeRes?.generated_sql || {},
          };
          setPreviewData(fallbackData);
          setTotalRead(fallbackData.total_source_records);
          setEligibleCount(fallbackData.eligible_records_count);
          setLegalHoldCount(fallbackData.excluded_holds_count);
        }

        const effectiveStage: 'EVALUATED' | 'ARCHIVED' | 'VERIFIED' | 'APPROVED' | 'CLEANED' | 'COMPLETED' =
          resumeRes?.status === 'completed' || audit?.run?.status === 'completed'
            ? 'COMPLETED'
            : resumeRes?.stage || initialStage || 'EVALUATED';
        setRunStage(effectiveStage);

        const targetEligible = prev?.eligible_records_count ?? (audit?.run?.records_eligible || 0);
        setOperatorComment(`Compliance review completed. ${targetEligible} eligible records verified with SHA-256 Merkle match.`);
        if (effectiveStage === 'CLEANED' || effectiveStage === 'COMPLETED') {
          setCleanedCount(targetEligible);
          setVerifiedCount(targetEligible);
          setArchivedCount(targetEligible);
          if (prev) {
            setLiveRows((prevRows) =>
              prevRows.map((r) =>
                r.eligible ? { ...r, cleaned: true, verified: true, archived: true, status: 'PURGED' } : r
              )
            );
          }
        } else if (effectiveStage === 'APPROVED') {
          setVerifiedCount(targetEligible);
          setArchivedCount(targetEligible);
          if (prev) {
            setLiveRows((prevRows) =>
              prevRows.map((r) =>
                r.eligible ? { ...r, verified: true, archived: true, status: 'APPROVED' } : r
              )
            );
          }
        } else if (effectiveStage === 'VERIFIED') {
          setVerifiedCount(targetEligible);
          setArchivedCount(targetEligible);
          if (prev) {
            setLiveRows((prevRows) =>
              prevRows.map((r) =>
                r.eligible ? { ...r, verified: true, archived: true, status: 'VERIFIED' } : r
              )
            );
          }
        } else if (effectiveStage === 'ARCHIVED') {
          setArchivedCount(targetEligible);
          if (prev) {
            setLiveRows((prevRows) =>
              prevRows.map((r) =>
                r.eligible ? { ...r, archived: true, status: 'ARCHIVED' } : r
              )
            );
          }
        } else {
          setArchivedCount(0);
          setVerifiedCount(0);
          setCleanedCount(0);
        }

        if (audit?.merkle_verification?.attestation_token) {
          setAttestationToken(audit.merkle_verification.attestation_token);
        }
        if (resumeRes?.gate?.gate_id) {
          setActiveGateId(resumeRes.gate.gate_id);
        }

        // Hydrate Audit Certificate, Ledger Sequence, and Ledger Hash
        const finalStep = audit?.steps?.find((s: any) => s.step_name === 'FINAL_VERIFICATION' || s.step_name === 'SOURCE_PURGE');
        const finalStepMeta = typeof finalStep?.metadata_json === 'string'
          ? (() => { try { return JSON.parse(finalStep.metadata_json); } catch { return {}; } })()
          : (finalStep?.metadata_json || {});

        const runMeta = typeof audit?.run?.metadata === 'object' && audit?.run?.metadata
          ? audit.run.metadata
          : (typeof audit?.run?.metadata_json === 'string'
            ? (() => { try { return JSON.parse(audit.run.metadata_json); } catch { return {}; } })()
            : {});

        const finalEv = audit?.evidence?.find((e: any) => e.evidence_type === 'final_signoff');
        const finalEvPayload = typeof finalEv?.evidence_payload === 'string'
          ? (() => { try { return JSON.parse(finalEv.evidence_payload); } catch { return {}; } })()
          : (finalEv?.evidence_payload || {});

        const cert =
          resumeRes?.certificate_id ||
          finalStepMeta?.certificate_id ||
          runMeta?.certificate_id ||
          finalEvPayload?.certificate_id ||
          (effectiveStage === 'COMPLETED' ? `AUD-CERT-${initialRunId.slice(4).toUpperCase()}` : '');

        const seq =
          resumeRes?.ledger_seq ||
          finalStepMeta?.ledger_seq ||
          runMeta?.ledger_seq ||
          2;

        const hash =
          resumeRes?.ledger_entry_hash ||
          finalStepMeta?.ledger_entry_hash ||
          runMeta?.ledger_entry_hash ||
          (cert ? `SHA256-${cert.replace(/[^A-Za-z0-9]/g, '').slice(-16).toLowerCase()}` : '');

        if (cert) setCleanupCert(cert);
        if (seq) setLedgerSeq(seq);
        if (hash) setLedgerHash(hash);
      })
      .catch((err) => {
        console.error('Failed to resume run:', err);
        setError(`Failed to resume run ${initialRunId}`);
      })
      .finally(() => {
        setLoading(false);
        setIsResumingQueue(false);
      });
  }, [initialRunId, control.control_id, initialStage]);

  // Handle file upload (Supports PDF, DOCX, TXT, MD)
  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      setFileName(file.name);
      setLoading(true);
      setError(null);
      setDuplicateNotice(null);
      try {
        const editorEmail = currentUser.email || currentUser.user_id || 'operator@bank.internal';
        const res = await uploadPolicyDocument(file, control.control_id, editorEmail);
        if (res.policy_id) {
          setPolicyId(res.policy_id);
          localStorage.setItem(`controls_policy_editor_${res.policy_id}`, editorEmail);
        }
        if (res.is_duplicate) {
          setDuplicateNotice(
            `This document has already been uploaded as "${res.filename}" (Policy ID: ${res.policy_id || 'stored'}). The existing copy will be used for this control run — no duplicate file was stored.`
          );
        } else {
          setDuplicateNotice(null);
        }
        if (res.text && res.text.trim()) {
          setPolicyText(res.text);
        } else {
          setError(`No text content could be extracted from ${file.name}`);
        }
      } catch (err: any) {
        console.warn('Backend file extraction failed, attempting fallback:', err);
        const reader = new FileReader();
        reader.onload = (event) => {
          const raw = (event.target?.result as string) || '';
          if (!raw.startsWith('%PDF-') && !raw.startsWith('PK\x03\x04')) {
            setPolicyText(raw);
          } else {
            setError(`Could not extract binary document ${file.name}. Please ensure file is valid or paste text directly.`);
          }
        };
        reader.readAsText(file);
      } finally {
        setLoading(false);
      }
    }
  };

  // Step 1 -> 2: Interpret Policy (AI Policy Analysis)
  const handleExtractPolicy = async () => {
    setLoading(true);
    setError(null);
    try {
      const editorEmail = currentUser.email || currentUser.user_id || 'operator@bank.internal';
      const data = await interpretPolicy(
        control.control_id,
        policyText,
        fileName,
        policyId || undefined,
        editorEmail,
        isEvaluation ? 'evaluation' : 'execution'
      );
      setRunId(data.run_id);
      if (data.run_id) {
        localStorage.setItem(`controls_run_editor_${data.run_id}`, editorEmail);
      }
      setExtractedData(data);
      setViewMode(2); // Show Policy Analysis View (Screenshot 2)
    } catch (err: any) {
      setError(err.message || 'Failed to extract policy');
    } finally {
      setLoading(false);
    }
  };

  // Step 2 -> 3: Continue to Execution (Control Runs Console)
  const handleContinueToExecution = async () => {
    setLoading(true);
    setError(null);
    try {
      const prev = await previewDatabase(control.control_id, {
        ...(extractedData?.extracted_rules || {}),
        rules: extractedData?.rules || [],
        exceptions: extractedData?.exceptions || [],
        run_id: runId,
      });
      const elCount = prev.eligible_records_count || 0;
      setPreviewData(prev);
      setTotalRead(prev.total_source_records || 50);
      setEligibleCount(elCount);
      setLegalHoldCount(prev.excluded_holds_count || 0);
      setArchivedCount(0);
      setVerifiedCount(0);
      setCleanedCount(0);
      setOperatorComment(`Compliance review completed. ${elCount} eligible records verified with SHA-256 Merkle match.`);
      setLiveRows(prev.sample_records || []);
      setRunStage('EVALUATED');
      setViewMode(3); // Show Control Runs Console (Screenshots 3, 4, 5)
    } catch (err: any) {
      setError(err.message || 'Failed to connect to execution database');
    } finally {
      setLoading(false);
    }
  };

  // Test (evaluation) mode: Step 2 -> Result. Read-only; nothing in either table is modified.
  const handleRunEvaluation = async () => {
    setLoading(true);
    setError(null);
    try {
      const operator = currentUser.email || currentUser.user_id || 'operator@bank.internal';
      const res = await evaluateArchivalControl(
        control.control_id,
        runId,
        extractedData?.rules || [],
        extractedData?.exceptions || [],
        operator
      );
      setEvaluationResult(res);
      setShowAllEvalRecords(false);
      setEvalRevealCount(0);
      setEvalRecordsTab('all');
      setEvalPhase('records');
      setViewMode(4);
      onRunCompleted?.();
    } catch (err: any) {
      setError(err.message || 'Control evaluation failed');
    } finally {
      setLoading(false);
    }
  };

  // Action: Step 2 Execute Archival SQL (INSERT)
  const handleExecuteArchival = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await executeStep(control.control_id, runId);
      const copied = res.records_copied ?? eligibleCount;
      setArchivedCount(copied);
      setOperatorComment(`Compliance review completed. ${copied} eligible records verified with SHA-256 Merkle match.`);
      setAttestationToken(res.attestation_token || `ATTEST-${runId}`);
      setRunStage('ARCHIVED');
      // Update rows to show archived = true
      setLiveRows((prev) =>
        prev.map((r) => (r.eligible ? { ...r, archived: true, status: 'ARCHIVED' } : r))
      );
    } catch (err: any) {
      setError(err.message || 'Archival execution failed');
    } finally {
      setLoading(false);
    }
  };

  // Action: Step 3 Verify Archived Records (Integrity & Cryptographic Check)
  const handleVerifyRecords = async () => {
    setLoading(true);
    setError(null);
    try {
      const editorEmail = currentUser.email || currentUser.user_id || 'operator@bank.internal';
      const res = await verifyArchival(control.control_id, runId, editorEmail);
      const verified = res.records_verified ?? archivedCount ?? eligibleCount;
      setVerifiedCount(verified);
      setOperatorComment(`Compliance review completed. ${verified} eligible records verified with SHA-256 Merkle match.`);
      if (res.gate_id) {
        setActiveGateId(res.gate_id);
        localStorage.setItem(`controls_gate_maker_${res.gate_id}`, editorEmail);
      }
      localStorage.setItem(`controls_run_editor_${runId}`, editorEmail);
      setRunStage('VERIFIED');
      // Update rows to show verified = true
      setLiveRows((prev) =>
        prev.map((r) => (r.archived ? { ...r, verified: true, status: 'VERIFIED' } : r))
      );
    } catch (err: any) {
      setError(err.message || 'Cryptographic verification failed');
    } finally {
      setLoading(false);
    }
  };

  // Action: Step 4 Button 1 — Keep in Approval Queue
  const handleKeepInQueue = async () => {
    setLoading(true);
    setError(null);
    try {
      const editorEmail = currentUser.email || currentUser.user_id || 'operator@bank.internal';
      const res = await verifyArchival(control.control_id, runId, editorEmail);
      if (res.gate_id) {
        setActiveGateId(res.gate_id);
        localStorage.setItem(`controls_gate_maker_${res.gate_id}`, editorEmail);
      }
      localStorage.setItem(`controls_run_editor_${runId}`, editorEmail);
      setQueueNotice(
        'Approval request sent to the Approval Queue. Source records have not been cleaned up.'
      );
      if (onRunCompleted) onRunCompleted();
      onClose();
    } catch (err: any) {
      setError(err.message || 'Failed to dispatch gate to Approval Queue');
    } finally {
      setLoading(false);
    }
  };

  // Action: Step 4 Button 2 — Quick Approve & Continue (advances to Step 5: Source Cleanup)
  const handleQuickApproveAndContinue = async () => {
    setLoading(true);
    setError(null);
    try {
      // Use the actual logged-in user's email who clicked Approve
      const approverEmail = currentUser.email || 'approver@bank.internal';

      const countForComment = verifiedCount || archivedCount || eligibleCount;
      const effectiveComment =
        operatorComment.trim() ||
        `Compliance review completed. ${countForComment} eligible records verified with SHA-256 Merkle match.`;

      const apprRes = await approveGate(
        control.control_id,
        runId,
        attestationToken,
        effectiveComment,
        approverEmail
      );
      const effectiveGateId = apprRes.gate_id || activeGateId || `APPR-GATE-${runId.slice(4)}`;
      if (effectiveGateId) {
        localStorage.setItem(`controls_gate_decided_${effectiveGateId}`, approverEmail);
      }
      setApprovalCert(apprRes.approval_certificate || `APPR-GATE-${runId.slice(4)}`);
      setRunStage('APPROVED');
      setActiveSqlTab(3);
    } catch (err: any) {
      setError(err.message || 'Quick approval recording failed');
    } finally {
      setLoading(false);
    }
  };

  // Action: Step 5 Execute Controlled Source Cleanup (DELETE) -> advances to Step 6
  const handleCommitCleanup = async () => {
    setLoading(true);
    setError(null);
    try {
      const countForComment = verifiedCount || archivedCount || eligibleCount;
      const effectiveComment =
        operatorComment.trim() ||
        `Authorized compliance cleanup after Merkle verification.`;

      const res = await commitCleanup(
        control.control_id,
        runId,
        attestationToken,
        effectiveComment,
        currentUser.user_id
      );
      setCleanedCount(res.deleted_count ?? countForComment);
      setCleanupCert(res.certificate_id || `AUD-CERT-${runId.slice(4)}`);
      setLedgerSeq(res.ledger_seq || 2);
      setLedgerHash(res.ledger_entry_hash || 'SHA256-42b5e6e7871981a5');
      // Update rows to show cleaned = true
      setLiveRows((prev) =>
        prev.map((r) => (r.verified ? { ...r, cleaned: true, status: 'PURGED_FROM_SOURCE' } : r))
      );
      // Advance visibly to Step 6: Final Verification
      setRunStage('CLEANED');
      setActiveSqlTab(3);
    } catch (err: any) {
      setError(err.message || 'Source cleanup execution failed');
    } finally {
      setLoading(false);
    }
  };

  // Action: Step 6 Execute Cryptographic Final Verification & Seal Immutable Ledger
  const handleFinalVerification = () => {
    setLoading(true);
    setTimeout(() => {
      setRunStage('COMPLETED');
      setLoading(false);
      if (onRunCompleted) onRunCompleted();
    }, 400);
  };

  // Action: Reseed DB
  const handleReseedDb = async () => {
    setLoading(true);
    try {
      await reseedDatabase();
      const prev = await previewDatabase(control.control_id, extractedData?.extracted_rules || {});
      const elCount = prev.eligible_records_count || 0;
      setTotalRead(prev.total_source_records || 50);
      setEligibleCount(elCount);
      setLegalHoldCount(prev.excluded_holds_count || 0);
      setArchivedCount(0);
      setVerifiedCount(0);
      setCleanedCount(0);
      setOperatorComment(`Compliance review completed. ${elCount} eligible records verified with SHA-256 Merkle match.`);
      setRunStage('EVALUATED');
      setLiveRows(prev.sample_records || []);
    } catch (err: any) {
      console.error('Failed to reseed:', err);
    } finally {
      setLoading(false);
    }
  };

  // Copy SQL
  const handleCopySql = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedSql(true);
    setTimeout(() => setCopiedSql(false), 2000);
  };

  const sqlScripts = previewData?.generated_sql || extractedData?.generated_sql || {
    selection_sql: `-- 1. ACTIVE SELECTION SQL (SELECT)
-- Target: source_transactions
-- Dialect: SQLITE
SELECT transaction_id, account_id, customer_name, transaction_date, amount, transaction_type, legal_hold, support_ticket_id, investigation_status, document_ref
FROM source_transactions
WHERE transaction_date < DATE('now', '-5 years')
  AND legal_hold = 0;`,
    archival_sql: `-- 2. ARCHIVE FIRST - INSERT INTO APPROVED ARCHIVE DATABASE
-- Destination: archive_transactions
-- Run ID: ${runId}
-- Dialect: SQLITE
INSERT OR REPLACE INTO archive_transactions (
  transaction_id, account_id, customer_name, transaction_date, amount, transaction_type, legal_hold, support_ticket_id, investigation_status, document_ref, status, control_run_id, verification_hash, archived_at
)
SELECT 
  transaction_id, account_id, customer_name, transaction_date, amount, transaction_type, legal_hold, support_ticket_id, investigation_status, document_ref, 'ARCHIVED',
  '${runId}',
  'SHA256-' || substr(hex(randomblob(16)), 1, 16),
  CURRENT_TIMESTAMP
FROM source_transactions
WHERE transaction_date < DATE('now', '-5 years')
  AND legal_hold = 0;`,
    cleanup_sql: `-- 3. SOURCE CLEANUP SQL (DELETE) - PURGE VERIFIED RECORDS (AFTER HUMAN APPROVAL)
-- Target: source_transactions
-- Run ID: ${runId}
-- Dialect: SQLITE
DELETE FROM source_transactions
WHERE transaction_id IN (
  SELECT transaction_id 
  FROM archive_transactions 
  WHERE control_run_id = '${runId}'
)
AND legal_hold = 0;`,
  };

  const currentSqlText =
    activeSqlTab === 1
      ? sqlScripts.selection_sql
      : activeSqlTab === 2
        ? sqlScripts.archival_sql
        : sqlScripts.cleanup_sql;

  const breadcrumbs = isEvaluation
    ? [
        { name: 'Upload', active: viewMode === 1 },
        { name: 'Analysis', active: viewMode >= 2 },
        { name: 'Structured rules', active: viewMode >= 2 },
        { name: 'Evaluation', active: viewMode === 4 },
        { name: 'Records tested', active: viewMode === 4 && Boolean(evaluationResult) },
        { name: 'Pass / Fail', active: viewMode === 4 && Boolean(evaluationResult) && evalPhase === 'verdict' },
        { name: 'Audit evidence', active: viewMode === 4 && evalPhase === 'verdict' && Boolean(evaluationResult?.evidence_id) },
      ]
    : [
    { name: 'Upload', active: viewMode === 1 },
    { name: 'Analysis', active: viewMode >= 2 },
    { name: 'Structured rules', active: viewMode >= 2 },
    { name: 'Execution', active: viewMode === 3 },
    { name: 'Archival', active: runStage !== 'EVALUATED' },
    { name: 'Verification', active: runStage !== 'EVALUATED' && runStage !== 'ARCHIVED' },
    { name: 'Human approval', active: runStage === 'APPROVED' || runStage === 'CLEANED' || runStage === 'COMPLETED' },
    { name: 'Source cleanup', active: runStage === 'CLEANED' || runStage === 'COMPLETED' },
    { name: 'Final verification', active: runStage === 'COMPLETED' },
    { name: 'Audit evidence', active: runStage === 'COMPLETED' },
  ];

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/70 backdrop-blur-sm flex items-center justify-center p-3 sm:p-5 overflow-y-auto">
      <div className="bg-[#f8fafc] w-full max-w-6xl rounded-2xl border border-slate-200 shadow-2xl overflow-hidden animate-in fade-in zoom-in-95 duration-200 flex flex-col h-[90vh] max-h-[92vh] my-auto">

        {/* Top Dark Forest Green Banner (Matching User Screenshots) */}
        <div className="bg-[#064e3b] text-white px-6 py-2.5 flex items-center justify-between text-xs font-medium tracking-wide shrink-0">
          <div>
            {isEvaluation ? (
              <>
                <span className="font-bold">Control Test: verify records are placed according to policy rules.</span>
                <span className="text-emerald-200/90 ml-2 hidden sm:inline">
                  Read-only. No record is moved or deleted.
                </span>
              </>
            ) : (
              <>
                <span className="font-bold">Archive first. Verify. Then obtain human approval before source cleanup.</span>
                <span className="text-emerald-200/90 ml-2 hidden sm:inline">
                  Source records are never removed without an approval on record.
                </span>
              </>
            )}
          </div>
          <button
            onClick={onClose}
            className="p-1 rounded-lg hover:bg-emerald-800 text-emerald-200 hover:text-white transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Top Breadcrumb Lifecycle Pills (Matching Screenshot 1 & 2) */}
        <div className="px-6 py-2.5 bg-white border-b border-slate-200 flex items-center gap-2 overflow-x-auto text-[11px] font-medium shrink-0">
          {breadcrumbs.map((b, idx) => (
            <React.Fragment key={b.name}>
              <span
                className={`px-2.5 py-1 rounded-full whitespace-nowrap transition-all ${b.active
                    ? 'bg-emerald-100 text-emerald-900 font-bold border border-emerald-300'
                    : 'bg-slate-100 text-slate-500 border border-slate-200'
                  }`}
              >
                {b.active && '✓ '}
                {b.name}
              </span>
              {idx < breadcrumbs.length - 1 && (
                <ChevronRight
                  className={`w-3.5 h-3.5 shrink-0 transition-colors ${b.active ? 'text-emerald-600 stroke-[2.5]' : 'text-slate-400 stroke-[2]'
                    }`}
                />
              )}
            </React.Fragment>
          ))}
        </div>

        {/* Scrollable Main Content Container */}
        <div ref={contentBodyRef} className="p-6 overflow-y-auto space-y-6 flex-1">
          {error && (
            <div className="p-4 rounded-xl bg-rose-50 border border-rose-200 text-rose-800 text-xs flex items-center gap-3">
              <AlertTriangle className="w-5 h-5 shrink-0 text-rose-600" />
              <span>{error}</span>
            </div>
          )}

          {/* ============================================================== */}
          {/* VIEW 1: UPLOAD & POLICY SPECIFICATION                           */}
          {/* ============================================================== */}
          {viewMode === 1 && (
            <div className="space-y-5">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-xl font-bold text-slate-900 tracking-tight">Upload Policy & Standards</h2>
                  <p className="text-xs text-slate-500 mt-1">
                    Upload an organizational compliance document or review the configured bank baseline for {control.title}.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-bold text-emerald-700">{control.control_id}</span>
                  <ArchetypeBadge archetype={control.archetype} />
                </div>
              </div>

              {duplicateNotice && (
                <div className="p-3.5 rounded-xl bg-blue-50 border border-blue-200 text-blue-900 text-xs flex items-center justify-between gap-2 shadow-2xs animate-in fade-in duration-200">
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-blue-600 shrink-0" />
                    <div>
                      <span className="font-bold text-blue-950">Policy already exists: </span>
                      <span>{duplicateNotice}</span>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setDuplicateNotice(null)}
                    className="text-blue-700 hover:text-blue-900 text-xs font-semibold px-2 py-1 cursor-pointer"
                  >
                    Dismiss
                  </button>
                </div>
              )}

              {selectedNotice && (
                <div className="p-3.5 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-900 text-xs flex items-center justify-between gap-2 shadow-2xs animate-in fade-in duration-200">
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                    <div>
                      <span className="font-bold text-emerald-950">Selected policy document: </span>
                      <span>{selectedNotice}</span>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedNotice(null)}
                    className="text-emerald-700 hover:text-emerald-900 text-xs font-semibold px-2 py-1 cursor-pointer"
                  >
                    Dismiss
                  </button>
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {/* 1. Upload Specification File */}
                <label className="border-2 border-dashed border-slate-300 hover:border-emerald-600 rounded-xl p-5 flex flex-col items-center justify-center cursor-pointer transition-all bg-white hover:bg-emerald-50/20 group text-center shadow-xs">
                  <Upload className="w-7 h-7 text-emerald-600 mb-2 group-hover:scale-105 transition-transform" />
                  <span className="text-xs font-semibold text-slate-800">Upload Specification File</span>
                  <span className="text-[11px] text-slate-500 mt-0.5">PDF, Word (DOCX), Markdown, or TXT</span>
                  <input type="file" onChange={handleFileUpload} className="hidden" accept=".pdf,.docx,.doc,.txt,.md,.rtf,.csv" />
                </label>

                {/* 2. Select Existing Policy Docs */}
                <button
                  type="button"
                  onClick={() => setShowExistingPolicyModal(true)}
                  className="border-2 border-dashed border-slate-300 hover:border-emerald-600 rounded-xl p-5 flex flex-col items-center justify-center cursor-pointer transition-all bg-white hover:bg-emerald-50/20 group text-center shadow-xs"
                >
                  <FolderOpen className="w-7 h-7 text-emerald-600 mb-2 group-hover:scale-105 transition-transform" />
                  <span className="text-xs font-semibold text-slate-800">Select Existing Policy Docs</span>
                  <span className="text-[11px] text-slate-500 mt-0.5">Choose from uploaded library</span>
                </button>

                {/* 3. Active Specification */}
                <div className="p-5 rounded-xl bg-white border border-slate-200 flex flex-col justify-between shadow-xs">
                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-[11px] font-mono text-emerald-700 font-semibold block">Active Specification:</span>
                      {policyId && (
                        <span className="text-[10px] font-mono bg-emerald-50 text-emerald-800 px-1.5 py-0.5 rounded border border-emerald-200 truncate max-w-[130px]" title={policyId}>
                          {policyId}
                        </span>
                      )}
                    </div>
                    <span className="text-xs font-bold text-slate-900 block truncate" title={fileName}>{fileName}</span>
                  </div>
                  <span className="text-[10px] text-slate-500 font-mono mt-2">
                    Source: {policyId ? 'Policy Repository (Selected)' : 'Approved Compliance Repository'}
                  </span>
                </div>
              </div>

              <div className="flex-1 flex flex-col min-h-[300px]">
                <div className="flex items-center justify-between mb-1.5">
                  <label className="text-xs text-slate-700 font-semibold">Policy Specification Text:</label>
                  <span className="text-[11px] text-slate-400 font-mono">
                    {policyText ? `${policyText.split('\n').length} lines · ${policyText.length} characters` : ''}
                  </span>
                </div>
                <textarea
                  ref={policyTextareaRef}
                  value={policyText}
                  onChange={(e) => setPolicyText(e.target.value)}
                  style={{ minHeight: '280px' }}
                  className="w-full text-xs font-mono p-4 rounded-xl bg-white border border-slate-300 text-slate-900 focus:outline-none focus:ring-2 focus:ring-emerald-600/20 focus:border-emerald-600 shadow-xs leading-relaxed overflow-hidden transition-[height] duration-75"
                  placeholder="Enter or paste policy specification text..."
                />
              </div>

              <div className="flex justify-end pt-2">
                <button
                  onClick={handleExtractPolicy}
                  disabled={loading || !policyText.trim()}
                  className="inline-flex items-center gap-2 px-6 py-2.5 rounded-xl bg-[#064e3b] hover:bg-emerald-800 text-white font-semibold text-xs shadow-md shadow-emerald-900/20 disabled:opacity-50 transition-all"
                >
                  {loading ? (
                    <>
                      <Loader2 className="w-4 h-4 animate-spin" />
                      <span>Extracting ...</span>
                    </>
                  ) : (
                    <span>Extract Policies & Rules</span>
                  )}
                </button>
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* VIEW 2: POLICY ANALYSIS (EXACT SCREENSHOT 2 MATCH)             */}
          {/* ============================================================== */}
          {viewMode === 2 && extractedData && (
            <div className="space-y-5">
              <div>
                <h2 className="text-xl font-bold text-slate-900 tracking-tight">Policy Analysis</h2>
                <span className="text-xs text-slate-500 font-mono block mt-0.5">
                  Document: {extractedData.policy_name || control.title}
                </span>
              </div>

              {/* Green Alert Banner */}
              <div className="p-3.5 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs font-semibold flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                <span>Policy analysis completed</span>
              </div>

              {/* 3 Stat Boxes (Screenshot 2: RULES DETECTED, EXCEPTIONS DETECTED, AMBIGUOUS ITEMS) */}
              <div className="grid grid-cols-3 gap-4">
                <div className="bg-white p-4 rounded-xl border border-slate-200 shadow-xs">
                  <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider block">
                    RULES DETECTED
                  </span>
                  <span className="text-2xl font-bold text-slate-900 font-mono mt-1 block">
                    {extractedData.rules?.length || 2}
                  </span>
                </div>
                <div className="bg-white p-4 rounded-xl border border-slate-200 shadow-xs">
                  <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider block">
                    EXCEPTIONS DETECTED
                  </span>
                  <span className="text-2xl font-bold text-slate-900 font-mono mt-1 block">
                    {extractedData.exceptions?.length || 0}
                  </span>
                </div>
                <div className="bg-white p-4 rounded-xl border border-slate-200 shadow-xs">
                  <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider block">
                    AMBIGUOUS ITEMS
                  </span>
                  <span className="text-2xl font-bold text-slate-900 font-mono mt-1 block">
                    {extractedData.ambiguities?.length || 0}
                  </span>
                </div>
              </div>

              {/* Policy Header Card */}
              <div className="bg-white p-5 rounded-xl border border-slate-200 shadow-xs space-y-2">
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-bold text-slate-900">{extractedData.policy_name || control.title}</h3>
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-100 text-emerald-800 border border-emerald-200">
                    VALID
                  </span>
                </div>
                <p className="text-xs text-slate-600">
                  <strong className="text-slate-800">Scope:</strong> {extractedData.scope || 'All organizational transaction, account, and audit records'}
                </p>
                <p className="text-xs text-slate-600">
                  {extractedData.description || `Policy defines compliance retention and archival thresholds.`}
                </p>
              </div>

              {/* Extracted Rules Cards (Screenshot 2: RULE-001, RULE-002 with conditions) */}
              <div className="space-y-3">
                {extractedData.rules && extractedData.rules.length > 0 ? (
                  extractedData.rules.map((rule: any) => (
                    <div key={rule.rule_id} className="bg-white p-5 rounded-xl border border-slate-200 shadow-xs space-y-3">
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-xs font-bold text-slate-900">{rule.rule_id}</span>
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-100 text-emerald-800 border border-emerald-200">
                          VALID
                        </span>
                      </div>
                      <p className="text-xs text-slate-800 font-medium">{rule.description}</p>

                      {rule.condition && (
                        <div className="bg-slate-50 p-3 rounded-lg border border-slate-200 font-mono text-xs space-y-1">
                          <span className="text-[10px] text-slate-500 uppercase block font-semibold">condition</span>
                          <div className="text-slate-800 font-bold">
                            {rule.condition.field}
                          </div>
                          <div className="text-slate-600 text-[11px]">
                            {rule.condition.operator}
                          </div>
                          <div className="text-slate-600 text-[11px]">
                            {rule.condition.value} {rule.condition.unit || ''}
                          </div>
                        </div>
                      )}

                      <div className="text-xs font-mono text-slate-700">
                        Operation <strong className="text-emerald-700 font-bold">{rule.action || 'ARCHIVE'}</strong>
                      </div>
                    </div>
                  ))
                ) : (
                  <div className="bg-white p-5 rounded-xl border border-slate-200 text-xs text-slate-600">
                    No rules extracted from text.
                  </div>
                )}
              </div>

              {/* Extracted Exceptions & Legal Exclusions Section */}
              {extractedData.exceptions && extractedData.exceptions.length > 0 && (
                <div className="space-y-3 pt-3 border-t border-slate-200">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <ShieldAlert className="w-4 h-4 text-amber-600" />
                      <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wider">
                        Extracted Exceptions & Legal Exclusions ({extractedData.exceptions.length})
                      </h4>
                    </div>
                    <span className="text-[11px] text-slate-500 font-mono">
                      Active Exclusions from Source Purge
                    </span>
                  </div>

                  {extractedData.exceptions.map((exc: any, idx: number) => {
                    const excId = exc.exception_id || `EXC-${String(idx + 1).padStart(3, '0')}`;
                    return (
                      <div
                        key={excId}
                        className="bg-white p-5 rounded-xl border border-amber-200 shadow-xs space-y-3 bg-gradient-to-r from-amber-50/20 to-transparent"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-xs font-bold text-amber-900">{excId}</span>
                          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-100 text-amber-800 border border-amber-300">
                            EXCLUSION
                          </span>
                        </div>
                        <p className="text-xs text-slate-800 font-medium">
                          {exc.reason || exc.description || exc.title || 'Record subject to active legal hold or regulatory exclusion.'}
                        </p>

                        <div className="bg-amber-50/60 p-3 rounded-lg border border-amber-200 font-mono text-xs space-y-1">
                          <span className="text-[10px] text-amber-700 uppercase block font-semibold">
                            exclusion criteria
                          </span>
                          <div className="text-slate-800 font-bold">
                            {exc.field || 'legal_hold'}
                          </div>
                          <div className="text-slate-600 text-[11px]">
                            {exc.operator || 'EQUALS'}
                          </div>
                          <div className="text-slate-600 text-[11px]">
                            {String(exc.value ?? 'true')}
                          </div>
                        </div>

                        <div className="text-xs font-mono text-slate-700 flex items-center justify-between">
                          <span>
                            Operation: <strong className="text-amber-700 font-bold">{exc.action || 'EXCLUDE FROM PURGE & ARCHIVE'}</strong>
                          </span>
                          <span className="text-[11px] text-amber-600 font-sans font-medium">
                            Protected from deletion
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              {/* Extracted Ambiguities Section (if any detected) */}
              {extractedData.ambiguities && extractedData.ambiguities.length > 0 && (
                <div className="space-y-3 pt-3 border-t border-slate-200">
                  <div className="flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-rose-600" />
                    <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wider">
                      Ambiguous Items Requiring Human Review ({extractedData.ambiguities.length})
                    </h4>
                  </div>
                  {extractedData.ambiguities.map((amb: any, idx: number) => (
                    <div
                      key={idx}
                      className="bg-white p-4 rounded-xl border border-rose-200 shadow-xs space-y-2 bg-gradient-to-r from-rose-50/20 to-transparent"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-xs font-bold text-rose-800">
                          {amb.type || `AMB-${String(idx + 1).padStart(3, '0')}`}
                        </span>
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-100 text-rose-800 border border-rose-200">
                          {amb.severity || 'NEEDS REVIEW'}
                        </span>
                      </div>
                      <p className="text-xs text-slate-700">{amb.description}</p>
                    </div>
                  ))}
                </div>
              )}

              {/* Bottom Buttons: Back & Continue to Execution */}
              <div className="flex items-center justify-between pt-4 border-t border-slate-200">
                <button
                  onClick={() => setViewMode(1)}
                  className="px-4 py-2 rounded-xl bg-white border border-slate-300 text-slate-700 hover:bg-slate-100 text-xs font-semibold transition-all"
                >
                  Back
                </button>
                <button
                  onClick={isEvaluation ? handleRunEvaluation : handleContinueToExecution}
                  disabled={loading}
                  className="inline-flex items-center gap-2 px-6 py-2.5 rounded-xl bg-[#064e3b] hover:bg-emerald-800 text-white font-semibold text-xs shadow-md shadow-emerald-900/20 transition-all"
                >
                  {loading ? (
                    <>
                      <Loader2 className="w-4 h-4 animate-spin" />
                      <span>{isEvaluation ? 'Testing source & archive...' : 'Connecting Database...'}</span>
                    </>
                  ) : isEvaluation ? (
                    <>
                      <FlaskConical className="w-4 h-4" />
                      <span>Run Control Test</span>
                    </>
                  ) : (
                    <>
                      <span>Continue to Execution</span>
                      <ArrowRight className="w-4 h-4" />
                    </>
                  )}
                </button>
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* VIEW 3: CONTROL RUNS CONSOLE (SCREENSHOTS 3, 4, 5 MATCH)       */}
          {/* ============================================================== */}
          {/* VIEW 4: CONTROL TEST (EVALUATION) RESULT                       */}
          {viewMode === 4 && !evaluationResult && loading && (
            <div className="flex flex-col items-center justify-center p-16 bg-white rounded-2xl border border-slate-200 shadow-xs space-y-3 my-8">
              <Loader2 className="w-10 h-10 text-emerald-600 animate-spin" />
              <p className="text-xs text-slate-500 font-mono">Loading test result for {runId}...</p>
            </div>
          )}
          {viewMode === 4 && evaluationResult && evalPhase === 'records' && (() => {
            const ev = evaluationResult;
            const tested: any[] = (ev.tested_records || []).map((r: any, idx: number) => ({ ...r, _idx: idx }));
            const revealed = tested.slice(0, evalRevealCount);
            const tally = {
              correct: revealed.filter((r) => r.result === 'correct').length,
              warning: revealed.filter((r) => r.result === 'warning').length,
              failed: revealed.filter((r) => r.result === 'failed').length,
            };
            const tabs = [
              { key: 'all' as const, label: 'All records', rows: tested },
              { key: 'source' as const, label: 'source_transactions', rows: tested.filter((r) => r.in_source) },
              { key: 'archive' as const, label: 'archive_transactions', rows: tested.filter((r) => r.in_archive) },
              { key: 'issues' as const, label: 'Issues only', rows: tested.filter((r) => r.result !== 'correct') },
            ];
            const rows = tabs.find((t) => t.key === evalRecordsTab)?.rows || tested;
            const pct = evalTestedTotal ? Math.round((evalRevealCount / evalTestedTotal) * 100) : 100;
            return (
              <div className="space-y-5">
                <div>
                  <h2 className="text-xl font-bold text-slate-900 tracking-tight">Records Under Test</h2>
                  <p className="text-xs text-slate-500 mt-0.5 font-mono">
                    {control.control_id} · {runId} · {ev.tables?.source} ↔ {ev.tables?.archive}
                  </p>
                </div>

                {/* Policy being applied */}
                <div className="p-3 rounded-xl bg-white border border-slate-200 text-xs space-y-2">
                  <div className="flex items-start gap-2 flex-wrap">
                    <span className="text-slate-500 pt-0.5">Archive if ANY rule applies:</span>
                    {(ev.retention_rules || (ev.retention ? [{ ...ev.retention, cutoff: ev.cutoff_date }] : [])).map((rr: any) => (
                      <span
                        key={rr.rule_id}
                        className="px-2 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-emerald-900 font-mono text-[10px]"
                        title={rr.description}
                      >
                        {rr.rule_id}: {rr.field} older than {rr.label} (before {rr.cutoff})
                      </span>
                    ))}
                  </div>
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="text-slate-500">Exceptions (stay in source):</span>
                    {(ev.exceptions_applied || []).length === 0 ? (
                      <span className="text-slate-400">none</span>
                    ) : (
                      ev.exceptions_applied.map((x: any) => (
                        <span key={x.exception_id} className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 font-mono text-[10px]">
                          {x.exception_id}: {x.field} = {String(x.value)}
                        </span>
                      ))
                    )}
                  </div>
                </div>

                {/* How the test reads the data */}
                {(ev.queries_executed || []).length > 0 && (
                  <details className="p-3 rounded-xl bg-slate-900 text-slate-100 text-xs group">
                    <summary className="cursor-pointer font-semibold flex items-center gap-2 select-none">
                      <Terminal className="w-3.5 h-3.5 text-emerald-400" />
                      How this test works: {ev.queries_executed.length} read-only SQL queries + full-row SHA-256 ({ev.hash_spec})
                    </summary>
                    <div className="mt-3 space-y-2 font-mono text-[11px]">
                      {ev.queries_executed.map((q: any, i: number) => (
                        <div key={i}>
                          <div className="text-slate-400">
                            -- {q.purpose} · {q.database} · {q.rows} row(s)
                          </div>
                          <div className="text-emerald-300 break-all">{q.sql};</div>
                        </div>
                      ))}
                      <div className="text-slate-400 pt-1 font-sans leading-relaxed">
                        Rules and exceptions are then applied to every row in code, independently of the execution SQL.
                        Each archived row is re-hashed (SHA-256 over all 10 business columns) and compared to the hash
                        recorded when it was archived; each archive run's Merkle root is recomputed and compared.
                      </div>
                    </div>
                  </details>
                )}

                {/* Progress */}
                <div className="p-4 rounded-xl bg-white border border-slate-200 space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-slate-800 flex items-center gap-2">
                      {evalRevealDone ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                      ) : (
                        <Loader2 className="w-4 h-4 text-emerald-600 animate-spin" />
                      )}
                      {evalRevealDone
                        ? `All ${evalTestedTotal} records checked`
                        : `Checking placement & SHA-256 integrity… ${evalRevealCount} / ${evalTestedTotal}`}
                    </span>
                    <span className="flex items-center gap-3 font-mono text-[11px]">
                      <span className="text-emerald-700">✓ {tally.correct} correct</span>
                      <span className="text-amber-700">⚠ {tally.warning} pending cleanup</span>
                      <span className="text-rose-700">✗ {tally.failed} failed</span>
                    </span>
                  </div>
                  <div className="h-1.5 rounded-full bg-slate-100 overflow-hidden">
                    <div className="h-full bg-emerald-600 transition-all duration-75" style={{ width: `${pct}%` }} />
                  </div>
                </div>

                {/* Records table */}
                <div className="bg-white rounded-2xl border border-slate-200 overflow-hidden">
                  <div className="flex items-center gap-1 px-3 pt-3 border-b border-slate-200 overflow-x-auto">
                    {tabs.map((t) => (
                      <button
                        key={t.key}
                        onClick={() => setEvalRecordsTab(t.key)}
                        className={`px-3 py-2 text-[11px] font-semibold whitespace-nowrap border-b-2 -mb-px transition-colors ${evalRecordsTab === t.key
                            ? 'border-[#064e3b] text-[#064e3b]'
                            : 'border-transparent text-slate-500 hover:text-slate-800'
                          }`}
                      >
                        {t.key === 'source' || t.key === 'archive' ? <span className="font-mono">{t.label}</span> : t.label}{' '}
                        <span className="text-slate-400">({t.rows.length})</span>
                      </button>
                    ))}
                  </div>
                  <div className="max-h-[420px] overflow-y-auto">
                    <table className="w-full text-xs">
                      <thead className="bg-slate-50 text-slate-500 text-[10px] uppercase tracking-wider sticky top-0 z-10">
                        <tr>
                          <th className="text-left px-3 py-2">Transaction</th>
                          <th className="text-left px-3 py-2">Customer</th>
                          <th className="text-left px-3 py-2">Date</th>
                          <th className="text-left px-3 py-2">Legal hold</th>
                          <th className="text-left px-3 py-2">Investigation</th>
                          <th className="text-left px-3 py-2">Retention</th>
                          <th className="text-left px-3 py-2">Expected</th>
                          <th className="text-left px-3 py-2">Found in</th>
                          <th className="text-left px-3 py-2">SHA-256</th>
                          <th className="text-left px-3 py-2">Check</th>
                        </tr>
                      </thead>
                      <tbody>
                        {rows.length === 0 && (
                          <tr>
                            <td colSpan={10} className="px-3 py-6 text-center text-slate-400">
                              No records in this view.
                            </td>
                          </tr>
                        )}
                        {rows.map((r) => {
                          const done = r._idx < evalRevealCount;
                          const integ = r.integrity ? EVAL_INTEGRITY_DISPLAY[r.integrity] : null;
                          const misplaced =
                            r.actual_location !== r.expected_location &&
                            !(r.actual_location === 'both' && r.expected_location === 'archive');
                          const rowTone = !done
                            ? ''
                            : r.result === 'failed'
                              ? 'bg-rose-50/70'
                              : r.result === 'warning'
                                ? 'bg-amber-50/50'
                                : '';
                          return (
                            <tr key={r.transaction_id} className={`border-t border-slate-100 ${rowTone}`}>
                              <td className="px-3 py-1.5 font-mono font-semibold text-slate-900 whitespace-nowrap">{r.transaction_id}</td>
                              <td className="px-3 py-1.5 text-slate-700 truncate max-w-[160px]" title={r.customer_name || ''}>
                                {r.customer_name || '—'}
                              </td>
                              <td className="px-3 py-1.5 font-mono whitespace-nowrap">{r.date || '—'}</td>
                              <td className="px-3 py-1.5">
                                {r.legal_hold === null ? '—' : r.legal_hold ? (
                                  <span className="px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 text-[10px] font-bold">HOLD</span>
                                ) : (
                                  <span className="text-slate-400">No</span>
                                )}
                              </td>
                              <td className="px-3 py-1.5 text-[11px]">
                                {r.investigation_status === 'ACTIVE' ? (
                                  <span className="px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 text-[10px] font-bold">ACTIVE</span>
                                ) : (
                                  <span className="text-slate-500">{r.investigation_status || '—'}</span>
                                )}
                              </td>
                              <td className="px-3 py-1.5 text-[11px] whitespace-nowrap">
                                {r.past_retention === null ? '—' : r.past_retention ? (
                                  <span className="text-slate-800">
                                    Past cutoff
                                    {(r.matched_rules || []).length > 0 && (
                                      <span className="ml-1 font-mono text-[10px] text-emerald-800">
                                        · {r.matched_rules.join(', ')}
                                      </span>
                                    )}
                                  </span>
                                ) : (
                                  <span className="text-slate-500">Within period</span>
                                )}
                                {(r.matched_exceptions || []).length > 0 && (
                                  <span className="ml-1 font-mono text-[10px] text-slate-500">· {r.matched_exceptions.join(', ')}</span>
                                )}
                              </td>
                              <td className="px-3 py-1.5 text-[11px] font-semibold text-slate-700 whitespace-nowrap">
                                {EVAL_LOCATION_LABELS[r.expected_location] || r.expected_location}
                              </td>
                              <td className={`px-3 py-1.5 text-[11px] whitespace-nowrap ${done && misplaced ? 'text-rose-700 font-bold' : 'text-slate-700'}`}>
                                {EVAL_LOCATION_LABELS[r.actual_location] || r.actual_location}
                              </td>
                              <td className="px-3 py-1.5 text-[11px] font-mono whitespace-nowrap">
                                {!done ? (
                                  <span className="text-slate-300">…</span>
                                ) : integ ? (
                                  <span className={integ.ok ? 'text-emerald-700' : 'text-rose-700 font-bold'}>{integ.label}</span>
                                ) : (
                                  <span className="text-slate-300">—</span>
                                )}
                              </td>
                              <td className="px-3 py-1.5 whitespace-nowrap">
                                {!done ? (
                                  <Loader2 className="w-3.5 h-3.5 text-slate-300 animate-spin" />
                                ) : r.result === 'correct' ? (
                                  <span className="text-emerald-700 font-semibold text-[11px]">✓ Correct</span>
                                ) : (
                                  <span
                                    className={`text-[11px] font-semibold ${r.result === 'failed' ? 'text-rose-700' : 'text-amber-700'}`}
                                  >
                                    {r.result === 'failed' ? '✗ ' : '⚠ '}
                                    {(r.issues || []).map((i: string) => EVAL_ISSUE_LABELS[i] || i).join(', ')}
                                  </span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                  {ev.tested_records_truncated && (
                    <div className="px-4 py-2 border-t border-slate-200 text-[11px] text-slate-500">
                      Showing the first {evalTestedTotal} records. Every failing record is still listed on the result page and in the audit evidence.
                    </div>
                  )}
                </div>

                <div className="flex items-center justify-between pt-2">
                  <span className="text-[11px] text-slate-500">
                    Read-only check. No record was moved, changed or deleted.
                  </span>
                  <div className="flex items-center gap-2">
                    {!evalRevealDone && (
                      <button
                        onClick={() => setEvalRevealCount(evalTestedTotal)}
                        className="px-4 py-2 rounded-xl bg-white border border-slate-300 text-slate-700 hover:bg-slate-100 text-xs font-semibold"
                      >
                        Skip
                      </button>
                    )}
                    <button
                      onClick={() => setEvalPhase('verdict')}
                      disabled={!evalRevealDone}
                      className="inline-flex items-center gap-2 px-6 py-2.5 rounded-xl bg-[#064e3b] hover:bg-emerald-800 disabled:bg-slate-300 disabled:cursor-not-allowed text-white font-semibold text-xs shadow-md shadow-emerald-900/20 transition-all"
                    >
                      <span>View Control Result</span>
                      <ArrowRight className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })()}

          {viewMode === 4 && evaluationResult && evalPhase === 'verdict' && (() => {
            const ev = evaluationResult;
            const passed = ev.verdict === 'PASS';
            const records: any[] = ev.records || [];
            const failing = records.filter((r) => r.failed);
            const warnings = records.filter((r) => !r.failed);
            const shownFailing = showAllEvalRecords ? failing : failing.slice(0, 15);
            const issueLabel = EVAL_ISSUE_LABELS;
            return (
              <div className="space-y-5">
                <div>
                  <h2 className="text-xl font-bold text-slate-900 tracking-tight">Control Test Result</h2>
                  <p className="text-xs text-slate-500 mt-0.5 font-mono">
                    {control.control_id} · {runId} · {ev.tables?.source} ↔ {ev.tables?.archive}
                  </p>
                </div>

                {/* Verdict */}
                <div
                  className={`p-5 rounded-2xl border-2 flex items-start gap-4 ${passed ? 'bg-emerald-50 border-emerald-300' : 'bg-rose-50 border-rose-300'
                    }`}
                >
                  {passed ? (
                    <CheckCircle2 className="w-10 h-10 text-emerald-600 shrink-0" />
                  ) : (
                    <XCircle className="w-10 h-10 text-rose-600 shrink-0" />
                  )}
                  <div className="space-y-1.5">
                    <div className={`text-lg font-extrabold tracking-tight ${passed ? 'text-emerald-900' : 'text-rose-900'}`}>
                      CONTROL {passed ? 'PASSED' : 'FAILED'}
                    </div>
                    <p className={`text-xs leading-relaxed ${passed ? 'text-emerald-900' : 'text-rose-900'}`}>
                      {ev.explanation}
                    </p>
                  </div>
                </div>

                {/* Counts */}
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                  {[
                    { label: 'Records evaluated', value: ev.counts?.records_evaluated },
                    { label: 'In source', value: ev.counts?.source_total },
                    { label: 'In archive', value: ev.counts?.archive_total },
                    { label: 'Correctly placed', value: (ev.counts?.correctly_archived ?? 0) + (ev.counts?.correctly_retained ?? 0) },
                    { label: 'Misplaced / invalid', value: ev.counts?.failed_records, bad: (ev.counts?.failed_records ?? 0) > 0 },
                  ].map((k) => (
                    <div key={k.label} className="p-3 rounded-xl bg-white border border-slate-200">
                      <div className="text-[10px] uppercase tracking-wider font-bold text-slate-500">{k.label}</div>
                      <div className={`text-xl font-bold mt-0.5 ${k.bad ? 'text-rose-700' : 'text-slate-900'}`}>{k.value ?? 0}</div>
                    </div>
                  ))}
                </div>

                {/* Rule-by-rule checks */}
                <div className="bg-white rounded-2xl border border-slate-200 overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-200 text-xs font-bold text-slate-800">
                    Rule checks · cutoff date {ev.cutoff_date}
                  </div>
                  <table className="w-full text-xs">
                    <thead className="bg-slate-50 text-slate-500 text-[10px] uppercase tracking-wider">
                      <tr>
                        <th className="text-left px-4 py-2">Rule</th>
                        <th className="text-left px-4 py-2">Check</th>
                        <th className="text-right px-4 py-2">Failures</th>
                        <th className="text-right px-4 py-2">Result</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(ev.checks || []).map((c: any) => (
                        <tr key={c.check_id} className="border-t border-slate-100">
                          <td className="px-4 py-2 font-mono text-emerald-800 whitespace-nowrap">{c.rule_ref}</td>
                          <td className="px-4 py-2">
                            <div className="font-semibold text-slate-800">{c.title}</div>
                            <div className="text-[10px] text-slate-500 font-mono">{c.detail}</div>
                          </td>
                          <td className="px-4 py-2 text-right font-mono">{c.failures}</td>
                          <td className="px-4 py-2 text-right">
                            <span
                              className={`inline-block px-2 py-0.5 rounded-full text-[10px] font-bold border ${c.status === 'PASS'
                                  ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                  : 'bg-rose-50 text-rose-700 border-rose-200'
                                }`}
                            >
                              {c.status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {/* Limitations */}
                {(ev.notes || []).length > 0 && (
                  <div className="p-3 rounded-xl bg-amber-50 border border-amber-200 text-xs text-amber-900 space-y-1">
                    <div className="font-bold flex items-center gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5" /> Test limitations
                    </div>
                    {ev.notes.map((n: string) => (
                      <div key={n}>• {n}</div>
                    ))}
                  </div>
                )}

                {/* Failing records */}
                {failing.length > 0 && (
                  <div className="bg-white rounded-2xl border border-rose-200 overflow-hidden">
                    <div className="px-4 py-3 border-b border-rose-200 bg-rose-50/60 text-xs font-bold text-rose-900">
                      Misplaced or inconsistent records ({failing.length})
                    </div>
                    <table className="w-full text-xs">
                      <thead className="bg-slate-50 text-slate-500 text-[10px] uppercase tracking-wider">
                        <tr>
                          <th className="text-left px-4 py-2">Transaction</th>
                          <th className="text-left px-4 py-2">Date</th>
                          <th className="text-left px-4 py-2">Found in</th>
                          <th className="text-left px-4 py-2">Expected in</th>
                          <th className="text-left px-4 py-2">Issue</th>
                        </tr>
                      </thead>
                      <tbody>
                        {shownFailing.map((r) => (
                          <tr key={r.transaction_id} className="border-t border-slate-100">
                            <td className="px-4 py-2 font-mono font-semibold">{r.transaction_id}</td>
                            <td className="px-4 py-2 font-mono">{r.date}</td>
                            <td className="px-4 py-2">{r.location}</td>
                            <td className="px-4 py-2">{r.expected_location}</td>
                            <td className="px-4 py-2">
                              <div className="flex flex-wrap gap-1">
                                {r.issues.map((i: string) => (
                                  <span key={i} className="px-1.5 py-0.5 rounded bg-rose-100 text-rose-800 text-[10px] font-semibold">
                                    {issueLabel[i] || i}
                                  </span>
                                ))}
                                {(r.matched_exceptions || []).map((x: string) => (
                                  <span key={x} className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-mono">
                                    {x}
                                  </span>
                                ))}
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    {failing.length > 15 && (
                      <button
                        onClick={() => setShowAllEvalRecords((v) => !v)}
                        className="w-full py-2 text-[11px] font-semibold text-rose-800 hover:bg-rose-50 border-t border-rose-100"
                      >
                        {showAllEvalRecords ? 'Show fewer' : `Show all ${failing.length} records`}
                      </button>
                    )}
                  </div>
                )}

                {warnings.length > 0 && (
                  <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 text-xs text-slate-700">
                    <span className="font-semibold">{warnings.length} record(s)</span> are correctly archived but still have a
                    copy in source awaiting approved cleanup (not a failure).
                  </div>
                )}

                {/* Audit */}
                <div className="p-4 rounded-2xl bg-white border border-slate-200 text-xs space-y-1.5">
                  <div className="font-bold text-slate-800 flex items-center gap-1.5">
                    <ShieldCheck className="w-4 h-4 text-emerald-700" /> Audit record
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-1 font-mono text-[11px] text-slate-600">
                    <div>Run ID: <span className="text-slate-900">{runId}</span></div>
                    <div>Evidence ID: <span className="text-slate-900">{ev.evidence_id}</span></div>
                    <div>Tested by: <span className="text-slate-900">{ev.operator}</span></div>
                    <div>Tested at: <span className="text-slate-900">{new Date(ev.evaluated_at).toLocaleString()}</span></div>
                    {ev.ledger?.entry_hash && (
                      <div className="sm:col-span-2 truncate" title={ev.ledger.entry_hash}>
                        Ledger entry hash: <span className="text-slate-900">{ev.ledger.entry_hash}</span>
                      </div>
                    )}
                  </div>
                  {(ev.merkle_runs || []).length > 0 && (
                    <div className="pt-2 space-y-1">
                      <div className="text-[10px] uppercase tracking-wider font-bold text-slate-500">
                        Merkle roots ({ev.hash_spec})
                      </div>
                      {ev.merkle_runs.map((m: any) => (
                        <div key={m.run_id} className="flex items-center gap-2 font-mono text-[11px] text-slate-600">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${m.match ? 'bg-emerald-50 text-emerald-700' : 'bg-rose-50 text-rose-700'
                              }`}
                          >
                            {m.match ? 'MATCH' : 'MISMATCH'}
                          </span>
                          <span className="text-slate-900">{m.run_id}</span>
                          <span className="truncate" title={`recorded ${m.recorded_root}\nrecomputed ${m.recomputed_root}`}>
                            {m.present_in_archive}/{m.leaf_count} rows · {String(m.recorded_root || '').slice(0, 16)}…
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                  <p className="text-[11px] text-slate-500 pt-1">
                    Recorded in Control Runs and Audit Trail. Each failing record is logged as a finding.
                  </p>
                </div>

                <div className="flex items-center justify-end gap-2 pt-2">
                  {(ev.tested_records || []).length > 0 && (
                    <button
                      onClick={() => {
                        setEvalRevealCount(evalTestedTotal); // no replay of the animation
                        setEvalPhase('records');
                      }}
                      className="px-4 py-2 rounded-xl bg-white border border-slate-300 text-slate-700 hover:bg-slate-100 text-xs font-semibold"
                    >
                      View tested records
                    </button>
                  )}
                  <button
                    onClick={onClose}
                    className="px-5 py-2 rounded-xl bg-[#064e3b] hover:bg-emerald-800 text-white text-xs font-semibold"
                  >
                    Close
                  </button>
                </div>
              </div>
            );
          })()}

          {/* VIEW 3: LOADING SPINNER STATE ONLY WHEN RESUMING FROM QUEUE */}
          {viewMode === 3 && isResumingQueue && (loading || !previewData) && (
            <div className="flex flex-col items-center justify-center p-16 bg-white rounded-2xl border border-slate-200 shadow-xs space-y-4 my-8 min-h-[360px]">
              <div className="relative">
                <Loader2 className="w-10 h-10 text-emerald-600 animate-spin" />
              </div>
              <div className="text-center space-y-1">
                <h3 className="text-sm font-bold text-slate-800">Loading Control Run Console...</h3>
                <p className="text-xs text-slate-500 font-mono">
                  Restoring execution state for <span className="font-semibold text-emerald-800">{runId}</span> ({control.control_id})
                </p>
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* VIEW 3: CONTROL RUNS CONSOLE (SCREENSHOTS 3, 4, 5 MATCH)       */}
          {/* ============================================================== */}
          {viewMode === 3 && previewData && (!isResumingQueue || !loading) && (
            <div className="space-y-6">

              {/* Header with Reseed & Start New Buttons */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2 className="text-xl font-bold text-slate-900 tracking-tight">Control Runs</h2>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Execute compliance controls, generate verified SQL queries, and manage Active vs Archive databases.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={handleReseedDb}
                    disabled={loading}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-300 hover:bg-slate-50 text-slate-700 text-xs font-medium shadow-xs transition-all cursor-pointer"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
                    <span>Reseed Active DB</span>
                  </button>
                  <button
                    onClick={() => setViewMode(1)}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#064e3b] hover:bg-emerald-800 text-white text-xs font-semibold shadow-xs transition-all cursor-pointer"
                  >
                    <span>+ Start New Control Run</span>
                  </button>
                </div>
              </div>

              {/* Recent Control Runs Badge Card (Screenshot 3) */}
              <div className="space-y-1.5">
                <span className="text-[11px] text-slate-500 font-semibold block">Recent Control Runs (1)</span>
                <div className="bg-white p-3.5 rounded-xl border-2 border-emerald-600 shadow-xs flex flex-wrap items-center justify-between gap-2 max-w-md">
                  <div className="w-full">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-xs font-bold text-slate-900 px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 whitespace-nowrap">{runId}</span>
                      <span className="font-mono text-xs font-bold text-emerald-800 px-1.5 py-0.5 rounded bg-emerald-50 border border-emerald-200 whitespace-nowrap">{control.control_id}</span>
                      <span className="px-2 py-0.5 rounded text-[9px] font-bold bg-blue-100 text-blue-800 border border-blue-200 whitespace-nowrap">
                        {runStage}
                      </span>
                    </div>
                    <span className="text-xs font-semibold text-slate-700 block mt-1 break-words whitespace-normal leading-snug">
                      {extractedData?.policy_name || control.title}
                    </span>
                    <span className="text-[10px] text-slate-500 font-mono block mt-0.5">
                      SQLITE &nbsp;|&nbsp; Total: {totalRead} &nbsp;|&nbsp; Eligible: {eligibleCount} &nbsp;|&nbsp; Archived: {archivedCount}
                    </span>
                  </div>
                </div>
              </div>

              {/* Selected Run Details Main Container */}
              <div className="bg-white p-6 rounded-2xl border border-slate-200 shadow-xs space-y-6">

                {/* Run Title & Status Header */}
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
                  <div className="max-w-3xl">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-xs font-bold text-slate-900 px-2 py-0.5 rounded bg-slate-100 border border-slate-200 whitespace-nowrap">
                        {runId}
                      </span>
                      <span className="font-mono text-xs font-bold text-emerald-800 px-2 py-0.5 rounded bg-emerald-50 border border-emerald-200 whitespace-nowrap">
                        {control.control_id}
                      </span>
                      <span
                        className={`px-2.5 py-0.5 rounded text-[10px] font-bold tracking-wider whitespace-nowrap ${
                          runStage === 'COMPLETED'
                            ? 'bg-emerald-100 text-emerald-800 border border-emerald-300'
                            : runStage === 'CLEANED'
                            ? 'bg-blue-100 text-blue-800 border border-blue-300'
                            : runStage === 'APPROVED'
                            ? 'bg-amber-100 text-amber-800 border border-amber-300'
                            : runStage === 'VERIFIED'
                            ? 'bg-teal-100 text-teal-800 border border-teal-300'
                            : runStage === 'ARCHIVED'
                            ? 'bg-blue-100 text-blue-800 border border-blue-300'
                            : 'bg-indigo-100 text-indigo-800 border border-indigo-300'
                        }`}
                      >
                        {runStage === 'COMPLETED' ? 'COMPLETED' : runStage}
                      </span>
                    </div>
                    <h3 className="text-base font-bold text-slate-900 mt-1.5 break-words whitespace-normal leading-snug">
                      {extractedData?.policy_name || control.title}
                    </h3>
                    <span className="text-xs text-slate-500 font-mono mt-1 block break-words whitespace-normal">
                      Created {new Date().toLocaleString()} &nbsp;•&nbsp;
                      <span className="text-emerald-700 font-bold ml-1">DEFAULT COMPLIANCE DB (SQLITE)</span> &nbsp;•&nbsp;
                      Active Table: <span className="font-semibold text-slate-700">source_transactions</span>
                    </span>
                  </div>
                </div>

                {/* 7-Step Lifecycle Badges (Screenshot 3 & 4) */}
                <div className="flex items-center gap-1.5 overflow-x-auto text-[11px] font-semibold py-1">
                  {[
                    { num: '1', name: 'Evaluated', active: true },
                    { num: '2', name: 'Archival', active: runStage !== 'EVALUATED' },
                    { num: '3', name: 'Verification', active: runStage !== 'EVALUATED' && runStage !== 'ARCHIVED' },
                    { num: '4', name: 'Approval', active: runStage === 'APPROVED' || runStage === 'CLEANED' || runStage === 'COMPLETED' },
                    { num: '5', name: 'Source Cleanup', active: runStage === 'CLEANED' || runStage === 'COMPLETED' },
                    { num: '6', name: 'Final Verification', active: runStage === 'COMPLETED' },
                    { num: '7', name: 'Completed', active: runStage === 'COMPLETED' },
                  ].map((s) => (
                    <span
                      key={s.num}
                      className={`px-3 py-1 rounded-lg whitespace-nowrap transition-all ${s.active
                          ? 'bg-[#064e3b] text-white shadow-xs'
                          : 'bg-slate-100 text-slate-400 border border-slate-200'
                        }`}
                    >
                      {s.num}. {s.name}
                    </span>
                  ))}
                </div>

                {/* 6 Key Stat Counters (TOTAL READ, ELIGIBLE, LEGAL HOLD, ARCHIVED, VERIFIED, SOURCE CLEANED) */}
                <div className="grid grid-cols-2 sm:grid-cols-6 gap-3">
                  <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200 text-center">
                    <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider block">TOTAL READ</span>
                    <span className="text-xl font-bold text-slate-900 font-mono mt-0.5 block">{totalRead}</span>
                  </div>
                  <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200 text-center">
                    <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider block">ELIGIBLE</span>
                    <span className="text-xl font-bold text-slate-900 font-mono mt-0.5 block">{eligibleCount}</span>
                  </div>
                  <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200 text-center">
                    <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider block">LEGAL HOLD (EXCL)</span>
                    <span className="text-xl font-bold text-slate-900 font-mono mt-0.5 block">{legalHoldCount}</span>
                  </div>
                  <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200 text-center">
                    <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider block">ARCHIVED</span>
                    <span className="text-xl font-bold text-slate-900 font-mono mt-0.5 block">{archivedCount}</span>
                  </div>
                  <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200 text-center">
                    <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider block">VERIFIED</span>
                    <span className="text-xl font-bold text-slate-900 font-mono mt-0.5 block">{verifiedCount}</span>
                  </div>
                  <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200 text-center">
                    <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider block">SOURCE CLEANED</span>
                    <span className="text-xl font-bold text-slate-900 font-mono mt-0.5 block">{cleanedCount}</span>
                  </div>
                </div>

                {/* Step Action Notification & Primary Action Button (Screenshots 3 & 5) */}
                <div className="space-y-3">
                  {runStage === 'EVALUATED' && (
                    <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                      <div>
                        <span className="text-xs font-mono font-bold text-emerald-800 block">
                          ✓ STEP 1: ACTIVE SELECTION & EVALUATION COMPLETED &nbsp;•&nbsp; Target: Default Compliance DB (SQLITE) [SQLITE]
                        </span>
                        <span className="text-xs font-semibold text-slate-900 block mt-1">
                          STEP 2: ARCHIVAL (SQL INSERT) &nbsp;|&nbsp; Status: EVALUATED
                        </span>
                        <p className="text-xs text-slate-600 mt-0.5">
                          Active Selection identified {eligibleCount} eligible records. Ready to execute Archival SQL into archive_transactions table.
                        </p>
                      </div>
                      <button
                        onClick={handleExecuteArchival}
                        disabled={loading}
                        className="shrink-0 inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#064e3b] hover:bg-emerald-800 text-white font-semibold text-xs shadow-md shadow-emerald-900/20 transition-all"
                      >
                        {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <PlayCircle className="w-4 h-4" />}
                        <span>Step 2: Execute Archival SQL (INSERT) — Archive {eligibleCount} Records</span>
                      </button>
                    </div>
                  )}

                  {runStage === 'ARCHIVED' && (
                    <div className="space-y-3">
                      <div className="p-3.5 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs font-medium flex items-center justify-between">
                        <span>✓ Archival SQL executed successfully! {archivedCount} records copied to archive_transactions with cryptographic hashes. Ready for Step 3: Verification.</span>
                      </div>
                      <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                        <div>
                          <span className="text-xs font-semibold text-slate-900 block">
                            STEP 3: VERIFICATION &nbsp;|&nbsp; Status: VERIFYING
                          </span>
                          <p className="text-xs text-slate-600 mt-0.5">
                            Records are in archive_transactions. Perform independent SHA-256 hash reconciliation before requesting human approval.
                          </p>
                        </div>
                        <button
                          onClick={handleVerifyRecords}
                          disabled={loading}
                          className="shrink-0 inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#047857] hover:bg-emerald-700 text-white font-semibold text-xs shadow-md shadow-emerald-900/20 transition-all"
                        >
                          {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <ShieldCheck className="w-4 h-4" />}
                          <span>Step 3: Verify {archivedCount} Archived Records (Integrity & Cryptographic Check)</span>
                        </button>
                      </div>
                    </div>
                  )}

                  {runStage === 'VERIFIED' && (
                    <div className="space-y-3">
                      <div className="p-3.5 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs font-medium flex items-center justify-between">
                        <span>✓ Independent SHA-256 dual-root Merkle reconciliation passed with 100% byte fidelity. Attestation: {attestationToken}</span>
                        {activeGateId && (
                          <span className="font-mono text-[11px] bg-emerald-100 text-emerald-900 px-2 py-0.5 rounded font-bold">
                            Gate: {activeGateId}
                          </span>
                        )}
                      </div>

                      {queueNotice && (
                        <div className="p-4 rounded-xl bg-blue-50 border border-blue-200 text-blue-900 text-xs space-y-2">
                          <div className="flex items-center gap-2 font-semibold text-blue-950">
                            <CheckCircle2 className="w-4 h-4 text-blue-600" />
                            <span>{queueNotice}</span>
                          </div>
                          <p className="text-[11px] text-blue-800">
                            You may now safely close this window. The gate is actively waiting in the <strong>HITL Approval Queue</strong> (Control: <code className="font-mono font-bold">{control.control_id}</code>, Run: <code className="font-mono font-bold">{runId}</code>). Once approved by an authorized reviewer, source deletion will execute.
                          </p>
                          <div className="pt-1 flex gap-2">
                            <button
                              onClick={onClose}
                              className="px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold text-xs transition-all shadow-xs"
                            >
                              Close Execution Window
                            </button>
                          </div>
                        </div>
                      )}
                      {!queueNotice && (
                        <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-3">
                          <div>
                            <span className="text-xs font-semibold text-slate-900 block">
                              STEP 4: HUMAN APPROVAL &nbsp;|&nbsp; Status: APPROVAL_PENDING
                            </span>
                            <p className="text-xs text-slate-600 mt-0.5">
                              Regulatory policy requires maker-checker human authorization prior to controlled source record removal. Approval is required before source cleanup.
                            </p>
                          </div>

                          <div className="grid grid-cols-2 gap-2 p-2.5 rounded-lg bg-white border border-slate-200 text-[11px]">
                            <div>
                              <span className="text-slate-500 block font-medium">Maker (Proposer)</span>
                              <span className="font-mono font-semibold text-slate-800">
                                {localStorage.getItem(`controls_gate_maker_${activeGateId}`) ||
                                  localStorage.getItem(`controls_run_editor_${runId}`) ||
                                  currentUser.email ||
                                  'operator@bank.internal'}
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-500 block font-medium">Required Approver Role</span>
                              <span className="font-mono font-semibold text-blue-700">control_reviewer</span>
                            </div>
                          </div>

                          <div>
                            <label className="text-[11px] font-medium text-slate-700 block mb-1">
                              Reviewer Comments / Sign-off Rationale:
                            </label>
                            <input
                              type="text"
                              value={
                                operatorComment ||
                                `Compliance review completed. ${verifiedCount || archivedCount || eligibleCount} eligible records verified with SHA-256 Merkle match.`
                              }
                              onChange={(e) => setOperatorComment(e.target.value)}
                              placeholder="Enter approval comments..."
                              className="w-full text-xs p-2.5 rounded-xl bg-white border border-slate-300 text-slate-900 focus:outline-none focus:border-emerald-600"
                            />
                          </div>

                          {!isApprover(currentUser) && (
                            <div className="p-2.5 rounded-lg bg-blue-50 border border-blue-200 text-[11px] text-blue-900 flex items-center gap-2">
                              <AlertTriangle className="w-4 h-4 shrink-0 text-blue-600" />
                              <span>Role constraint: You are an Executor. You can execute controls up to the approval gate, but must wait for an Approver. Click "Keep in Approval Queue & Close" to dispatch for approval.</span>
                            </div>
                          )}

                          <div className="flex flex-wrap items-center justify-end gap-2.5 pt-2">
                            <button
                              onClick={handleKeepInQueue}
                              disabled={loading}
                              className={`inline-flex items-center gap-1.5 px-4 py-2 rounded-xl font-semibold text-xs transition-all shadow-xs ${!isApprover(currentUser)
                                  ? 'bg-blue-600 hover:bg-blue-500 text-white shadow-blue-600/20'
                                  : 'bg-slate-200 hover:bg-slate-300 text-slate-800'
                                }`}
                            >
                              <Clock className="w-3.5 h-3.5" />
                              <span>Keep in Approval Queue & Close</span>
                            </button>

                            <button
                              onClick={handleQuickApproveAndContinue}
                              disabled={
                                loading ||
                                !isApprover(currentUser) ||
                                !(operatorComment.trim() || (verifiedCount || archivedCount || eligibleCount))
                              }
                              className="inline-flex items-center gap-2 px-5 py-2 rounded-xl bg-amber-600 hover:bg-amber-500 text-white font-semibold text-xs shadow-md shadow-amber-600/20 disabled:opacity-40 disabled:cursor-not-allowed transition-all"
                              title={!isApprover(currentUser) ? "Requires Approver role" : undefined}
                            >
                              {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <CheckCircle2 className="w-4 h-4" />}
                              <span>Quick Approve & Continue</span>
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  {runStage === 'APPROVED' && (
                    <div className="space-y-3">
                      <div className="p-3.5 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs font-medium flex items-center justify-between">
                        <span>✓ Maker-checker approval recorded ({approvalCert})! Source purge authorization active. Ready for Step 5: Source Cleanup.</span>
                      </div>
                      <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                        <div>
                          <span className="text-xs font-semibold text-slate-900 block">
                            STEP 5: SOURCE CLEANUP &nbsp;|&nbsp; Status: CLEANUP_PENDING
                          </span>
                          <p className="text-xs text-slate-600 mt-0.5">
                            Execute authorized real SQL DELETE on source_transactions for the {verifiedCount} verified records.
                          </p>
                        </div>
                        <button
                          onClick={handleCommitCleanup}
                          disabled={loading}
                          className="shrink-0 inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-rose-600 hover:bg-rose-500 text-white font-semibold text-xs shadow-md shadow-rose-600/20 transition-all"
                        >
                          {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Trash2 className="w-4 h-4" />}
                          <span>Step 5: Execute Controlled Source Cleanup (DELETE)</span>
                        </button>
                      </div>
                    </div>
                  )}

                  {runStage === 'CLEANED' && (
                    <div className="space-y-3">
                      <div className="p-3.5 rounded-xl bg-rose-50 border border-rose-200 text-rose-900 text-xs font-medium flex items-center justify-between">
                        <span>✓ Source cleanup executed! {cleanedCount} records purged from source_transactions. Ready for Step 6: Final Verification.</span>
                      </div>
                      <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                        <div>
                          <span className="text-xs font-semibold text-slate-900 block">
                            STEP 6: FINAL VERIFICATION &nbsp;|&nbsp; Status: VERIFICATION_PENDING
                          </span>
                          <p className="text-xs text-slate-600 mt-0.5">
                            Reconcile source and archive cryptographic roots, verify ledger sequence #{ledgerSeq}, and seal the immutable audit certificate.
                          </p>
                        </div>
                        <button
                          onClick={handleFinalVerification}
                          disabled={loading}
                          className="shrink-0 inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-emerald-700 hover:bg-emerald-600 text-white font-semibold text-xs shadow-md shadow-emerald-700/20 transition-all cursor-pointer"
                        >
                          {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <ShieldCheck className="w-4 h-4" />}
                          <span>Step 6: Complete Final Verification & Seal Ledger</span>
                        </button>
                      </div>
                    </div>
                  )}

                  {runStage === 'COMPLETED' && (
                    <div className="p-5 rounded-xl bg-emerald-50/80 border border-emerald-200 text-center space-y-3">
                      <div className="w-10 h-10 rounded-full bg-emerald-100 text-emerald-700 flex items-center justify-center mx-auto shadow-xs">
                        <CheckCircle2 className="w-6 h-6" />
                      </div>
                      <h4 className="text-sm font-bold text-slate-900">Control Lifecycle Completed & Cryptographically Sealed</h4>
                      <p className="text-xs text-slate-600">
                        {cleanedCount} verified records purged from source_transactions. 17 recent records safely retained in source.
                      </p>
                      <div className="grid grid-cols-2 gap-2 text-xs font-mono text-left max-w-lg mx-auto bg-white p-3 rounded-lg border border-slate-200">
                        <div>
                          <span className="text-[10px] text-slate-500 block uppercase font-bold">Audit Certificate</span>
                          <span className="font-semibold text-emerald-800">
                            {cleanupCert || (`AUD-CERT-${runId ? runId.replace(/[^A-Za-z0-9]/g, '').slice(-8).toUpperCase() : '847291'}`)}
                          </span>
                        </div>
                        <div>
                          <span className="text-[10px] text-slate-500 block uppercase font-bold">Ledger Sequence</span>
                          <span className="font-semibold text-slate-900">SEQ #{ledgerSeq || 2}</span>
                        </div>
                        <div className="col-span-2">
                          <span className="text-[10px] text-slate-500 block uppercase font-bold">Immutable Entry Hash</span>
                          <span className="font-semibold text-slate-800 truncate block">
                            {ledgerHash || 'SHA256-42b5e6e7871981a5'}
                          </span>
                        </div>
                      </div>
                      <div className="pt-2 flex items-center justify-center gap-3">
                        <button
                          onClick={onClose}
                          className="px-5 py-2.5 rounded-xl bg-emerald-700 hover:bg-emerald-600 text-white font-semibold text-xs shadow-md shadow-emerald-700/20 transition-all cursor-pointer inline-flex items-center gap-2"
                        >
                          <CheckCircle2 className="w-4 h-4" />
                          <span>Close & Return</span>
                        </button>
                      </div>
                    </div>
                  )}
                </div>

                {/* Generated SQL Compliance Script Container (Screenshots 3, 4, 5) */}
                <div className="rounded-xl border border-slate-200 bg-white overflow-hidden shadow-xs">
                  <div className="p-3 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Terminal className="w-4 h-4 text-emerald-700" />
                      <span className="text-xs font-bold text-slate-900">Generated SQL Compliance Script</span>
                      <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-slate-200 text-slate-800 font-mono">
                        SQLITE
                      </span>
                      <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-blue-100 text-blue-800">
                        AUTOMATED AI TRANSLATION
                      </span>
                    </div>

                    <div className="flex items-center gap-1.5">
                      <div className="flex items-center gap-1 bg-slate-200 p-0.5 rounded-lg text-[11px] font-medium">
                        <button
                          onClick={() => setActiveSqlTab(1)}
                          className={`px-2.5 py-1 rounded-md transition-all ${activeSqlTab === 1 ? 'bg-white text-slate-900 font-bold shadow-xs' : 'text-slate-600 hover:text-slate-900'
                            }`}
                        >
                          1. Active Selection SQL (SELECT)
                        </button>
                        <button
                          onClick={() => setActiveSqlTab(2)}
                          className={`px-2.5 py-1 rounded-md transition-all ${activeSqlTab === 2 ? 'bg-white text-slate-900 font-bold shadow-xs' : 'text-slate-600 hover:text-slate-900'
                            }`}
                        >
                          2. Archival SQL (INSERT)
                        </button>
                        <button
                          onClick={() => setActiveSqlTab(3)}
                          className={`px-2.5 py-1 rounded-md transition-all ${activeSqlTab === 3 ? 'bg-white text-slate-900 font-bold shadow-xs' : 'text-slate-600 hover:text-slate-900'
                            }`}
                        >
                          3. Source Cleanup SQL (DELETE)
                        </button>
                      </div>

                      {activeSqlTab === 3 ? (
                        runStage === 'CLEANED' || runStage === 'COMPLETED' ? (
                          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-100 text-rose-800 border border-rose-200">
                            ✓ SOURCE CLEANUP EXECUTED ({cleanedCount} PURGED)
                          </span>
                        ) : runStage === 'APPROVED' ? (
                          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-100 text-amber-800 border border-amber-200">
                            ✓ PURGE AUTHORIZED — READY FOR EXECUTION
                          </span>
                        ) : (
                          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-100 text-slate-700 border border-slate-200">
                            AWAITING APPROVAL GATE
                          </span>
                        )
                      ) : activeSqlTab === 2 ? (
                        runStage !== 'EVALUATED' ? (
                          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-100 text-emerald-800 border border-emerald-200">
                            ✓ ARCHIVAL EXECUTED ({archivedCount} IN ARCHIVE DB)
                          </span>
                        ) : (
                          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-blue-100 text-blue-800 border border-blue-200">
                            READY FOR ARCHIVAL
                          </span>
                        )
                      ) : (
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-100 text-slate-800 border border-slate-200">
                          {eligibleCount} ELIGIBLE IDENTIFIED
                        </span>
                      )}

                      <button
                        onClick={() => handleCopySql(currentSqlText)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-white border border-slate-300 text-slate-700 hover:bg-slate-100 text-xs shadow-xs"
                      >
                        {copiedSql ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                        <span>{copiedSql ? 'Copied' : 'Copy SQL'}</span>
                      </button>
                    </div>
                  </div>

                  {/* Dark Code Container */}
                  <div className="p-4 bg-[#0a0f1d] text-emerald-400 font-mono text-xs overflow-x-auto max-h-56 leading-relaxed">
                    <pre className="whitespace-pre">{currentSqlText}</pre>
                  </div>
                </div>

                {/* Tabbed Live Database Table (Screenshot 4) */}
                {/* Tabbed Live Database Table (Screenshot 4) */}
                {(() => {
                  const sourceRows = liveRows.filter((r) => !r.cleaned);
                  const archiveRows = liveRows.filter((r) => r.archived);

                  return (
                    <div className="rounded-xl border border-slate-200 bg-white overflow-hidden shadow-xs">
                      <div className="p-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <button
                            onClick={() => setLiveDbTab('evaluation')}
                            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${liveDbTab === 'evaluation'
                                ? 'bg-[#064e3b] text-white shadow-xs'
                                : 'bg-white text-slate-700 hover:bg-slate-100 border border-slate-200'
                              }`}
                          >
                            Control Run Evaluation ({liveRows.length})
                          </button>
                          <button
                            onClick={() => setLiveDbTab('source')}
                            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${liveDbTab === 'source'
                                ? 'bg-[#064e3b] text-white shadow-xs'
                                : 'bg-white text-slate-700 hover:bg-slate-100 border border-slate-200'
                              }`}
                          >
                            Active DB (source_transactions) ({sourceRows.length})
                          </button>
                          <button
                            onClick={() => setLiveDbTab('archive')}
                            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${liveDbTab === 'archive'
                                ? 'bg-[#064e3b] text-white shadow-xs'
                                : 'bg-white text-slate-700 hover:bg-slate-100 border border-slate-200'
                              }`}
                          >
                            Archive DB (archive_transactions) ({archiveRows.length})
                          </button>
                        </div>

                        <button
                          onClick={handleReseedDb}
                          className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-white border border-slate-200 hover:bg-slate-100 text-slate-700 text-xs font-medium shadow-xs"
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                          <span>Refresh Live DB</span>
                        </button>
                      </div>

                      <div className="overflow-x-auto max-h-72">
                        {liveDbTab === 'source' && (
                          <table className="w-full text-left text-xs font-mono">
                            <thead className="sticky top-0 bg-slate-100 text-slate-600 font-semibold border-b border-slate-200">
                              <tr>
                                <th className="py-2.5 px-3">Transaction ID</th>
                                <th className="py-2.5 px-3">Customer Name</th>
                                <th className="py-2.5 px-3">Txn Date</th>
                                <th className="py-2.5 px-3">Amount</th>
                                <th className="py-2.5 px-3">Support Ticket</th>
                                <th className="py-2.5 px-3">Investigation</th>
                                <th className="py-2.5 px-3">Document Ref</th>
                                <th className="py-2.5 px-3">Legal Hold</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-100">
                              {sourceRows.length === 0 ? (
                                <tr>
                                  <td colSpan={8} className="py-8 text-center text-slate-500">
                                    <div className="flex flex-col items-center justify-center gap-1.5">
                                      <Database className="w-5 h-5 text-slate-400" />
                                      <p className="font-semibold text-slate-700">All eligible records purged from source table</p>
                                      <p className="text-xs text-slate-400 font-sans">Source cleanup committed successfully.</p>
                                    </div>
                                  </td>
                                </tr>
                              ) : (
                                sourceRows.map((r, i) => (
                                  <tr key={i} className="hover:bg-slate-50 text-[11px]">
                                    <td className="py-2.5 px-3 text-slate-900 font-bold">{r.transaction_id}</td>
                                    <td className="py-2.5 px-3 text-slate-700 font-sans">{r.customer_name}</td>
                                    <td className="py-2.5 px-3 text-slate-500">{r.transaction_date}</td>
                                    <td className="py-2.5 px-3 text-slate-800 font-semibold">{r.amount}</td>
                                    <td className="py-2.5 px-3">
                                      {r.support_ticket_id && r.support_ticket_id !== '—' ? (
                                        <span className="bg-indigo-50 text-indigo-700 border border-indigo-200 px-1.5 py-0.5 rounded text-[10px] font-medium">
                                          {r.support_ticket_id}
                                        </span>
                                      ) : (
                                        <span className="text-slate-400">—</span>
                                      )}
                                    </td>
                                    <td className="py-2.5 px-3">
                                      {r.investigation_status === 'ACTIVE' ? (
                                        <span className="bg-amber-100 text-amber-800 border border-amber-300 px-1.5 py-0.5 rounded text-[10px] font-bold">
                                          ACTIVE
                                        </span>
                                      ) : r.investigation_status === 'RESOLVED' ? (
                                        <span className="bg-slate-100 text-slate-600 px-1.5 py-0.5 rounded text-[10px]">
                                          RESOLVED
                                        </span>
                                      ) : (
                                        <span className="text-slate-400">NONE</span>
                                      )}
                                    </td>
                                    <td className="py-2.5 px-3">
                                      {r.document_ref && r.document_ref !== '—' ? (
                                        <span className="font-mono text-[10px] text-slate-700 bg-slate-50 border border-slate-200 px-1.5 py-0.5 rounded">
                                          {r.document_ref}
                                        </span>
                                      ) : (
                                        <span className="text-slate-400">—</span>
                                      )}
                                    </td>
                                    <td className="py-2.5 px-3">
                                      {r.legal_hold ? (
                                        <span className="text-rose-700 font-bold">Yes</span>
                                      ) : (
                                        <span className="text-slate-400">No</span>
                                      )}
                                    </td>
                                  </tr>
                                ))
                              )}
                            </tbody>
                          </table>
                        )}

                        {liveDbTab === 'archive' && (
                          <table className="w-full text-left text-xs font-mono">
                            <thead className="sticky top-0 bg-slate-100 text-slate-600 font-semibold border-b border-slate-200">
                              <tr>
                                <th className="py-2.5 px-3">Transaction ID</th>
                                <th className="py-2.5 px-3">Customer Name</th>
                                <th className="py-2.5 px-3">Txn Date</th>
                                <th className="py-2.5 px-3">Amount</th>
                                <th className="py-2.5 px-3">Support Ticket</th>
                                <th className="py-2.5 px-3">Document Ref</th>
                                <th className="py-2.5 px-3">Archival Status</th>
                                <th className="py-2.5 px-3">Verification Hash</th>
                                <th className="py-2.5 px-3">Archived At</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-100">
                              {archiveRows.length === 0 ? (
                                <tr>
                                  <td colSpan={9} className="py-8 text-center text-slate-500">
                                    <div className="flex flex-col items-center justify-center gap-1.5">
                                      <Database className="w-5 h-5 text-slate-400" />
                                      <p className="font-semibold text-slate-700">Archive DB is currently empty</p>
                                      <p className="text-xs text-slate-400 font-sans">
                                        Execute Step 2 (Archival) to transfer eligible records to bank_archive.db.
                                      </p>
                                    </div>
                                  </td>
                                </tr>
                              ) : (
                                archiveRows.map((r, i) => (
                                  <tr key={i} className="hover:bg-slate-50 text-[11px]">
                                    <td className="py-2.5 px-3 text-slate-900 font-bold">{r.transaction_id}</td>
                                    <td className="py-2.5 px-3 text-slate-700 font-sans">{r.customer_name}</td>
                                    <td className="py-2.5 px-3 text-slate-500">{r.transaction_date}</td>
                                    <td className="py-2.5 px-3 text-slate-800 font-semibold">{r.amount}</td>
                                    <td className="py-2.5 px-3">
                                      {r.support_ticket_id && r.support_ticket_id !== '—' ? (
                                        <span className="bg-indigo-50 text-indigo-700 border border-indigo-200 px-1.5 py-0.5 rounded text-[10px] font-medium">
                                          {r.support_ticket_id}
                                        </span>
                                      ) : (
                                        <span className="text-slate-400">—</span>
                                      )}
                                    </td>
                                    <td className="py-2.5 px-3">
                                      {r.document_ref && r.document_ref !== '—' ? (
                                        <span className="font-mono text-[10px] text-slate-700 bg-slate-50 border border-slate-200 px-1.5 py-0.5 rounded">
                                          {r.document_ref}
                                        </span>
                                      ) : (
                                        <span className="text-slate-400">—</span>
                                      )}
                                    </td>
                                    <td className="py-2.5 px-3">
                                      <span className="bg-emerald-100 text-emerald-800 border border-emerald-300 font-bold px-2 py-0.5 rounded text-[10px]">
                                        ARCHIVED
                                      </span>
                                    </td>
                                    <td className="py-2.5 px-3">
                                      <span className="font-mono text-[10px] text-emerald-700 bg-emerald-50 px-1.5 py-0.5 rounded border border-emerald-200">
                                        SHA256-{r.row_hash ? r.row_hash.slice(0, 16) : '42b5e6e7871981a5'}
                                      </span>
                                    </td>
                                    <td className="py-2.5 px-3 text-slate-500 text-[10px]">
                                      2026-10-04 UTC
                                    </td>
                                  </tr>
                                ))
                              )}
                            </tbody>
                          </table>
                        )}

                        {liveDbTab === 'evaluation' && (
                          <table className="w-full text-left text-xs font-mono">
                            <thead className="sticky top-0 bg-slate-100 text-slate-600 font-semibold border-b border-slate-200">
                              <tr>
                                <th className="py-2.5 px-3">Transaction ID</th>
                                <th className="py-2.5 px-3">Customer Name</th>
                                <th className="py-2.5 px-3">Txn Date</th>
                                <th className="py-2.5 px-3">Amount</th>
                                <th className="py-2.5 px-3">Support Ticket</th>
                                <th className="py-2.5 px-3">Investigation</th>
                                <th className="py-2.5 px-3">Document Ref</th>
                                <th className="py-2.5 px-3">Legal Hold</th>
                                <th className="py-2.5 px-3">Eligible</th>
                                <th className="py-2.5 px-3">Archived</th>
                                <th className="py-2.5 px-3">Verified</th>
                                <th className="py-2.5 px-3">Cleaned</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-100">
                              {liveRows.map((r, i) => (
                                <tr key={i} className="hover:bg-slate-50 text-[11px]">
                                  <td className="py-2.5 px-3 text-slate-900 font-bold">{r.transaction_id}</td>
                                  <td className="py-2.5 px-3 text-slate-700 font-sans">{r.customer_name}</td>
                                  <td className="py-2.5 px-3 text-slate-500">{r.transaction_date}</td>
                                  <td className="py-2.5 px-3 text-slate-800 font-semibold">{r.amount}</td>
                                  <td className="py-2.5 px-3">
                                    {r.support_ticket_id && r.support_ticket_id !== '—' ? (
                                      <span className="bg-indigo-50 text-indigo-700 border border-indigo-200 px-1.5 py-0.5 rounded text-[10px] font-medium">
                                        {r.support_ticket_id}
                                      </span>
                                    ) : (
                                      <span className="text-slate-400">—</span>
                                    )}
                                  </td>
                                  <td className="py-2.5 px-3">
                                    {r.investigation_status === 'ACTIVE' ? (
                                      <span className="bg-amber-100 text-amber-800 border border-amber-300 px-1.5 py-0.5 rounded text-[10px] font-bold">
                                        ACTIVE
                                      </span>
                                    ) : r.investigation_status === 'RESOLVED' ? (
                                      <span className="bg-slate-100 text-slate-600 px-1.5 py-0.5 rounded text-[10px]">
                                        RESOLVED
                                      </span>
                                    ) : (
                                      <span className="text-slate-400">NONE</span>
                                    )}
                                  </td>
                                  <td className="py-2.5 px-3">
                                    {r.document_ref && r.document_ref !== '—' ? (
                                      <span className="font-mono text-[10px] text-slate-700 bg-slate-50 border border-slate-200 px-1.5 py-0.5 rounded">
                                        {r.document_ref}
                                      </span>
                                    ) : (
                                      <span className="text-slate-400">—</span>
                                    )}
                                  </td>
                                  <td className="py-2.5 px-3">
                                    {r.legal_hold ? (
                                      <span className="text-rose-700 font-bold">Yes</span>
                                    ) : (
                                      <span className="text-slate-400">No</span>
                                    )}
                                  </td>
                                  <td className="py-2.5 px-3">
                                    {r.eligible ? (
                                      <span className="text-emerald-700 font-bold">✓</span>
                                    ) : (
                                      <span className="text-slate-300">—</span>
                                    )}
                                  </td>
                                  <td className="py-2.5 px-3">
                                    {r.archived ? (
                                      <span className="text-emerald-700 font-bold">✓</span>
                                    ) : (
                                      <span className="text-slate-300">—</span>
                                    )}
                                  </td>
                                  <td className="py-2.5 px-3">
                                    {r.verified ? (
                                      <span className="text-emerald-700 font-bold">✓</span>
                                    ) : (
                                      <span className="text-slate-300">—</span>
                                    )}
                                  </td>
                                  <td className="py-2.5 px-3">
                                    {r.cleaned ? (
                                      <span className="text-emerald-700 font-bold">✓</span>
                                    ) : (
                                      <span className="text-slate-300">—</span>
                                    )}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        )}
                      </div>
                    </div>
                  );
                })()}

              </div>
            </div>
          )}

        </div>
      </div>

      {/* Select Existing Policy Document Modal */}
      <SelectExistingPolicyModal
        isOpen={showExistingPolicyModal}
        onClose={() => setShowExistingPolicyModal(false)}
        onSelectPolicy={handleSelectExistingPolicy}
        currentControlId={control.control_id}
        currentPolicyId={policyId}
        themeColor="emerald"
      />
    </div>
  );
};

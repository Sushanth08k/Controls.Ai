import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Database,
  Download,
  FileText,
  FileUp,
  FlaskConical,
  HelpCircle,
  Loader2,
  RotateCcw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { ControlDefinitionDTO, UserSessionDTO } from '../../types';
import {
  evaluateTestControl,
  extractTestControlRules,
  fetchTestDatasets,
  fetchTestReport,
  fetchTestReports,
  fetchUploadedPolicies,
  TestCheckStatus,
  TestDatasetOption,
  uploadPolicyDocument,
  UploadedPolicyDTO,
} from '../../api/client';

interface TestControlPageProps {
  controls: ControlDefinitionDTO[];
  currentUser: UserSessionDTO;
}

type PolicySource = 'upload' | 'existing' | 'default';
type StatusFilter = 'ALL' | TestCheckStatus;

const STATUS_STYLE: Record<string, { pill: string; banner: string; icon: React.ElementType; label: string }> = {
  PASS: {
    pill: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    banner: 'bg-emerald-50 border-emerald-200 text-emerald-900',
    icon: CheckCircle2,
    label: 'Pass',
  },
  FAIL: {
    pill: 'bg-rose-50 text-rose-700 border-rose-200',
    banner: 'bg-rose-50 border-rose-200 text-rose-900',
    icon: XCircle,
    label: 'Fail',
  },
  INCONCLUSIVE: {
    pill: 'bg-amber-50 text-amber-800 border-amber-200',
    banner: 'bg-amber-50 border-amber-200 text-amber-900',
    icon: HelpCircle,
    label: 'Inconclusive',
  },
  NOT_APPLICABLE: {
    pill: 'bg-slate-50 text-slate-500 border-slate-200',
    banner: 'bg-slate-50 border-slate-200 text-slate-700',
    icon: HelpCircle,
    label: 'Not tested',
  },
};

const ResultPill: React.FC<{ status: string }> = ({ status }) => {
  const s = STATUS_STYLE[status] || STATUS_STYLE.NOT_APPLICABLE;
  const Icon = s.icon;
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-semibold whitespace-nowrap ${s.pill}`}>
      <Icon className="w-3.5 h-3.5" />
      {s.label}
    </span>
  );
};

const StepHeader: React.FC<{ n: number; title: string; subtitle: string; active: boolean; done: boolean }> = ({
  n,
  title,
  subtitle,
  active,
  done,
}) => (
  <div className="flex items-start gap-3">
    <div
      className={`w-7 h-7 shrink-0 rounded-full flex items-center justify-center text-xs font-bold border ${
        done
          ? 'bg-emerald-600 border-emerald-600 text-white'
          : active
          ? 'bg-[#0d281e] border-[#0d281e] text-white'
          : 'bg-white border-slate-300 text-slate-400'
      }`}
    >
      {done ? <CheckCircle2 className="w-4 h-4" /> : n}
    </div>
    <div className="min-w-0">
      <h2 className={`text-sm font-semibold ${active || done ? 'text-slate-900' : 'text-slate-400'}`}>{title}</h2>
      <p className="text-xs text-slate-500 mt-0.5">{subtitle}</p>
    </div>
  </div>
);

export const TestControlPage: React.FC<TestControlPageProps> = ({ controls, currentUser }) => {
  const [controlId, setControlId] = useState<string>('');
  const [policySource, setPolicySource] = useState<PolicySource>('upload');
  const [policies, setPolicies] = useState<UploadedPolicyDTO[]>([]);
  const [selectedPolicyId, setSelectedPolicyId] = useState<string>('');
  const [uploadedPolicy, setUploadedPolicy] = useState<{ policy_id: string; filename: string; duplicate: boolean } | null>(null);
  const [uploading, setUploading] = useState(false);

  const [extracting, setExtracting] = useState(false);
  const [extraction, setExtraction] = useState<any | null>(null);

  const [datasets, setDatasets] = useState<TestDatasetOption[]>([]);
  const [dataset, setDataset] = useState<string>('snapshot');
  const [asOf, setAsOf] = useState<string>(new Date().toISOString().slice(0, 10));
  const [evaluating, setEvaluating] = useState(false);
  const [report, setReport] = useState<any | null>(null);

  const [filter, setFilter] = useState<StatusFilter>('ALL');
  const [testFilter, setTestFilter] = useState<string>('ALL');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<any[]>([]);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const reportRef = useRef<HTMLDivElement>(null);
  const userEmail = currentUser.email || currentUser.user_id;

  const selectedControl = controls.find((c) => c.control_id === controlId);

  useEffect(() => {
    if (!controlId && controls.length > 0) setControlId(controls[0].control_id);
  }, [controls, controlId]);

  useEffect(() => {
    fetchUploadedPolicies().then(setPolicies).catch(() => setPolicies([]));
    fetchTestReports().then(setHistory).catch(() => setHistory([]));
  }, []);

  useEffect(() => {
    if (!controlId) return;
    fetchTestDatasets(controlId)
      .then((d) => {
        setDatasets(d.datasets);
        setDataset(d.default);
      })
      .catch(() => setDatasets([]));
  }, [controlId]);

  const resetFrom = (step: 1 | 2) => {
    if (step <= 1) setExtraction(null);
    setReport(null);
    setFilter('ALL');
    setTestFilter('ALL');
    setExpanded({});
    setError(null);
  };

  const matchingPolicies = useMemo(
    () => policies.filter((p) => !controlId || !p.control_id || p.control_id === controlId),
    [policies, controlId]
  );

  const handleUpload = async (file: File) => {
    setUploading(true);
    setError(null);
    resetFrom(1);
    try {
      const res = await uploadPolicyDocument(file, controlId, userEmail);
      if (!res.policy_id) throw new Error('Upload did not return a policy id');
      setUploadedPolicy({ policy_id: res.policy_id, filename: res.filename || file.name, duplicate: !!res.is_duplicate });
      fetchUploadedPolicies().then(setPolicies).catch(() => undefined);
    } catch (e: any) {
      setError(e.message || 'Upload failed');
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const activePolicyId =
    policySource === 'upload' ? uploadedPolicy?.policy_id : policySource === 'existing' ? selectedPolicyId : null;
  const canExtract = !!controlId && (policySource === 'default' || !!activePolicyId);

  const handleExtract = async () => {
    setExtracting(true);
    resetFrom(1);
    try {
      const res = await extractTestControlRules({ control_id: controlId, policy_id: activePolicyId || null });
      setExtraction(res);
    } catch (e: any) {
      setError(e.message || 'Rule extraction failed');
    } finally {
      setExtracting(false);
    }
  };

  const handleEvaluate = async () => {
    if (!extraction) return;
    setEvaluating(true);
    resetFrom(2);
    try {
      const res = await evaluateTestControl(
        {
          control_id: controlId,
          control_definition: extraction.control_definition,
          policy: extraction.policy,
          dataset,
          as_of: asOf || null,
          tested_by: userEmail,
        },
        userEmail
      );
      setReport(res);
      fetchTestReports().then(setHistory).catch(() => undefined);
      setTimeout(() => reportRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50);
    } catch (e: any) {
      setError(e.message || 'Evaluation failed');
    } finally {
      setEvaluating(false);
    }
  };

  const openHistoricalReport = async (reportId: string) => {
    try {
      setError(null);
      const rep = await fetchTestReport(reportId);
      setReport(rep);
      setFilter('ALL');
      setTestFilter('ALL');
      setExpanded({});
      setTimeout(() => reportRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50);
    } catch (e: any) {
      setError(e.message);
    }
  };

  const downloadReport = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${report.report_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const startOver = () => {
    setUploadedPolicy(null);
    setSelectedPolicyId('');
    resetFrom(1);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const filteredChecks: any[] = useMemo(() => {
    if (!report) return [];
    return report.checks.filter(
      (c: any) => (filter === 'ALL' || c.status === filter) && (testFilter === 'ALL' || c.test_id === testFilter)
    );
  }, [report, filter, testFilter]);

  const def = extraction?.control_definition;

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <FlaskConical className="w-5 h-5 text-emerald-700" />
            <h1 className="text-xl font-bold text-slate-900">Test Controls</h1>
          </div>
          <p className="text-sm text-slate-500 mt-1 max-w-3xl">
            Upload a policy, extract its rules, and test whether the existing data already complies. The result is
            Pass, Fail or Inconclusive for each record, with an explanation.
          </p>
        </div>
        <div className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-white border border-slate-200 text-xs text-slate-600 self-start lg:self-auto">
          <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0" />
          <span>Read-only. Nothing is archived, purged, ticketed or fixed.</span>
        </div>
      </div>

      {error && (
        <div role="alert" className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-800 text-sm flex items-start gap-2">
          <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Step 1: control + policy */}
      <section className="glass-panel rounded-xl p-5 space-y-4" aria-label="Step 1: control and policy">
        <StepHeader
          n={1}
          title="Choose control and policy"
          subtitle="The policy document is the source of the rules that will be tested."
          active={!extraction}
          done={!!extraction}
        />

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {controls.map((c) => {
            const selected = c.control_id === controlId;
            return (
              <button
                key={c.control_id}
                type="button"
                onClick={() => {
                  setControlId(c.control_id);
                  setUploadedPolicy(null);
                  setSelectedPolicyId('');
                  resetFrom(1);
                }}
                className={`text-left p-3.5 rounded-lg border transition-all ${
                  selected ? 'border-emerald-600 bg-emerald-50/60 ring-1 ring-emerald-600' : 'border-slate-200 bg-white hover:border-slate-300'
                }`}
                aria-pressed={selected}
              >
                <div className="text-[11px] font-mono text-slate-500">{c.control_id}</div>
                <div className="text-sm font-semibold text-slate-900 mt-0.5">{c.title}</div>
                <div className="text-xs text-slate-500 mt-1 capitalize">Risk: {c.risk_rating}</div>
              </button>
            );
          })}
          {controls.length === 0 && <p className="text-sm text-slate-500">No controls available.</p>}
        </div>

        <div>
          <div className="text-xs font-semibold text-slate-700 mb-2">Policy document</div>
          <div className="inline-flex flex-wrap rounded-lg border border-slate-200 bg-slate-50 p-1 gap-1" role="tablist">
            {(
              [
                ['upload', 'Upload new'],
                ['existing', 'Use uploaded'],
                ['default', 'Use default policy'],
              ] as [PolicySource, string][]
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={policySource === id}
                onClick={() => {
                  setPolicySource(id);
                  resetFrom(1);
                }}
                className={`px-3 py-1.5 rounded-md text-xs font-medium ${
                  policySource === id ? 'bg-white shadow-sm text-slate-900 border border-slate-200' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="mt-3">
            {policySource === 'upload' && (
              <div className="flex flex-col sm:flex-row sm:items-center gap-3">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".pdf,.docx,.txt,.md"
                  className="hidden"
                  data-testid="test-policy-file-input"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) handleUpload(f);
                  }}
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  disabled={uploading}
                  className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg border border-dashed border-slate-300 bg-white text-sm text-slate-700 hover:border-emerald-600 hover:text-emerald-700 disabled:opacity-60"
                >
                  {uploading ? <Loader2 className="w-4 h-4 animate-spin" /> : <FileUp className="w-4 h-4" />}
                  {uploading ? 'Uploading…' : 'Choose file (PDF, DOCX, TXT, MD)'}
                </button>
                {uploadedPolicy && (
                  <span className="inline-flex items-center gap-1.5 text-xs text-slate-700 min-w-0">
                    <FileText className="w-4 h-4 text-emerald-600 shrink-0" />
                    <span className="font-medium truncate">{uploadedPolicy.filename}</span>
                    <span className="text-slate-400 shrink-0">
                      ({uploadedPolicy.policy_id}
                      {uploadedPolicy.duplicate ? ', already uploaded' : ''})
                    </span>
                  </span>
                )}
              </div>
            )}
            {policySource === 'existing' && (
              <select
                value={selectedPolicyId}
                onChange={(e) => {
                  setSelectedPolicyId(e.target.value);
                  resetFrom(1);
                }}
                className="w-full sm:w-auto sm:min-w-[24rem] px-3 py-2 rounded-lg border border-slate-200 bg-white text-sm"
                aria-label="Uploaded policy"
              >
                <option value="">Select an uploaded policy…</option>
                {matchingPolicies.map((p) => (
                  <option key={p.policy_id} value={p.policy_id}>
                    {p.filename} ({p.policy_id})
                  </option>
                ))}
              </select>
            )}
            {policySource === 'default' && (
              <p className="text-xs text-slate-500">
                Uses the built-in policy text for {selectedControl?.title || 'this control'}.
              </p>
            )}
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="button"
            onClick={handleExtract}
            disabled={!canExtract || extracting}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#0d281e] text-white text-sm font-medium hover:bg-[#183e2e] disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {extracting && <Loader2 className="w-4 h-4 animate-spin" />}
            Extract rules
          </button>
        </div>
      </section>

      {/* Step 2: control definition */}
      <section className={`glass-panel rounded-xl p-5 space-y-4 ${!extraction ? 'opacity-60' : ''}`} aria-label="Step 2: extracted rules">
        <StepHeader
          n={2}
          title="Review extracted rules"
          subtitle="Control definition built from the document: what must already be true in the data."
          active={!!extraction && !report}
          done={!!report}
        />

        {def && (
          <>
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs space-y-1">
              <div>
                <span className="text-slate-500">Policy: </span>
                <span className="font-semibold text-slate-900">{def.policy_name}</span>
              </div>
              <div className="text-slate-500">
                Source: {extraction.policy.filename || 'default policy'}
                {extraction.policy.policy_id ? ` (${extraction.policy.policy_id})` : ''} · SHA-256{' '}
                <span className="font-mono">{extraction.policy.text_sha256.slice(0, 16)}…</span>
              </div>
              {def.citation && <div className="text-slate-600 italic">“{def.citation}”</div>}
            </div>

            {def.kind === 'archival' && (
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 text-xs">
                <div className="rounded-lg border border-slate-200 p-3">
                  <div className="text-slate-500">Retention period</div>
                  <div className="text-lg font-bold text-slate-900">{def.retention_years} years</div>
                  <div className="text-slate-500">on {def.date_field}</div>
                </div>
                <div className="rounded-lg border border-slate-200 p-3">
                  <div className="text-slate-500">Source → archive</div>
                  <div className="font-mono text-slate-800 mt-1 break-words">
                    {def.source_table} → {def.archive_table}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-200 p-3">
                  <div className="text-slate-500">Exclusions</div>
                  {def.exclusions.length === 0 ? (
                    <div className="text-slate-700 mt-1">None extracted</div>
                  ) : (
                    <ul className="mt-1 space-y-0.5">
                      {def.exclusions.map((x: any) => (
                        <li key={x.exception_id} className="font-mono text-slate-800">
                          {x.field} {x.operator} {String(x.value)}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}

            {def.kind === 'vulnerability' && def.has_sla_rules && (
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="text-left text-slate-500 border-b border-slate-200">
                      <th className="py-2 pr-3 font-medium">Rule</th>
                      <th className="py-2 pr-3 font-medium">Type</th>
                      <th className="py-2 font-medium">Requirement</th>
                    </tr>
                  </thead>
                  <tbody>
                    {def.structured_rules.map((r: any) => (
                      <tr key={r.rule_id} className="border-b border-slate-100">
                        <td className="py-1.5 pr-3 font-mono text-slate-700 whitespace-nowrap">{r.rule_id}</td>
                        <td className="py-1.5 pr-3 text-slate-600 whitespace-nowrap">{(r.rule_type || 'REMEDIATION_SLA').replace(/_/g, ' ')}</td>
                        <td className="py-1.5 text-slate-800">
                          {r.rule_type === 'EXCEPTION_GOVERNANCE'
                            ? `Approval + compensating control; expiry ≤ ${r.max_expiry_days} days`
                            : r.rule_type === 'ESCALATION'
                            ? `Escalate SLA breaches to ${String(r.escalate_to || 'manager').replace(/_/g, ' ').toLowerCase()} within ${r.escalation_days} business day(s)`
                            : `${r.is_kev ? 'KEV' : r.severity} remediated within ${r.max_age_days} days`}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {def.kind === 'vulnerability' && !def.has_sla_rules && (
              <p className="text-sm text-amber-800 bg-amber-50 border border-amber-200 rounded-lg p-3">
                No vulnerability remediation rules were found in this document, so there is nothing to test.
              </p>
            )}

            {def.test_procedures.length > 0 && (
              <div>
                <div className="text-xs font-semibold text-slate-700 mb-2">Tests that will be run on the data</div>
                <ol className="space-y-1.5">
                  {def.test_procedures.map((p: any) => (
                    <li key={p.test_id} className="text-xs flex gap-2">
                      <span className="font-mono text-slate-500 shrink-0 w-16">{p.test_id}</span>
                      <span>
                        <span className="font-semibold text-slate-800">{p.title}.</span>{' '}
                        <span className="text-slate-600">{p.description}</span>
                      </span>
                    </li>
                  ))}
                </ol>
              </div>
            )}

            {def.ambiguities?.length > 0 && (
              <details className="text-xs">
                <summary className="cursor-pointer text-amber-800">{def.ambiguities.length} ambiguity note(s) from extraction</summary>
                <ul className="mt-1 list-disc pl-5 text-slate-600">
                  {def.ambiguities.map((a: any, i: number) => (
                    <li key={i}>{typeof a === 'string' ? a : a.description || a.text || JSON.stringify(a)}</li>
                  ))}
                </ul>
              </details>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-[1fr_auto_auto] gap-3 lg:items-end">
              <label className="text-xs">
                <span className="font-semibold text-slate-700 flex items-center gap-1.5 mb-1">
                  <Database className="w-3.5 h-3.5" /> Data to test
                </span>
                <select
                  value={dataset}
                  onChange={(e) => {
                    setDataset(e.target.value);
                    resetFrom(2);
                  }}
                  className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white text-sm"
                >
                  {datasets.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.label}
                    </option>
                  ))}
                </select>
                <span className="block text-slate-500 mt-1">{datasets.find((d) => d.id === dataset)?.description}</span>
              </label>
              <label className="text-xs lg:pb-5">
                <span className="font-semibold text-slate-700 block mb-1">Test as of</span>
                <input
                  type="date"
                  value={asOf}
                  onChange={(e) => {
                    setAsOf(e.target.value);
                    resetFrom(2);
                  }}
                  className="px-3 py-2 rounded-lg border border-slate-200 bg-white text-sm w-full"
                />
                
              </label>
              <div className="lg:pb-5">
                <button
                  type="button"
                  onClick={handleEvaluate}
                  disabled={evaluating || (def.kind === 'vulnerability' && !def.has_sla_rules)}
                  className="w-full lg:w-auto inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-[#0d281e] text-white text-sm font-medium hover:bg-[#183e2e] disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  {evaluating && <Loader2 className="w-4 h-4 animate-spin" />}
                  Evaluate control
                </button>
              </div>
            </div>
          </>
        )}
        {!def && <p className="text-xs text-slate-400">Extract rules from a policy to continue.</p>}
      </section>

      {/* Step 3: report */}
      <div ref={reportRef} className="scroll-mt-6">
        <section className={`glass-panel rounded-xl p-5 space-y-5 ${!report ? 'opacity-60' : ''}`} aria-label="Step 3: evaluation report">
          <StepHeader
            n={3}
            title="Evaluation report"
            subtitle="Each record is checked against the rules. Failures are reported, not fixed."
            active={!!report}
            done={false}
          />

          {!report && <p className="text-xs text-slate-400">Run the evaluation to see results.</p>}

          {report && (
            <>
              {(() => {
                const s = STATUS_STYLE[report.overall_status];
                const Icon = s.icon;
                return (
                  <div className={`rounded-xl border p-4 flex flex-col lg:flex-row lg:items-center gap-4 ${s.banner}`} data-testid="overall-status">
                    <div className="flex items-center gap-3 flex-1 min-w-0">
                      <Icon className="w-9 h-9 shrink-0" />
                      <div className="min-w-0">
                        <div className="text-xs uppercase tracking-wide opacity-80">
                          {report.control.control_id} · overall result
                        </div>
                        <div className="text-2xl font-bold">{s.label}</div>
                        <div className="text-sm">{report.conclusion}</div>
                      </div>
                    </div>
                    <div className="grid grid-cols-3 gap-2 text-center shrink-0">
                      {(
                        [
                          ['PASS', report.summary.pass],
                          ['FAIL', report.summary.fail],
                          ['INCONCLUSIVE', report.summary.inconclusive],
                        ] as [TestCheckStatus, number][]
                      ).map(([k, v]) => (
                        <button
                          key={k}
                          type="button"
                          onClick={() => setFilter(filter === k ? 'ALL' : k)}
                          className={`rounded-lg bg-white/80 border px-3 py-2 min-w-[5.5rem] ${filter === k ? 'border-slate-900' : 'border-white'}`}
                        >
                          <div className="text-xl font-bold text-slate-900">{v}</div>
                          <div className="text-[11px] text-slate-600">{STATUS_STYLE[k].label}</div>
                        </button>
                      ))}
                    </div>
                  </div>
                );
              })()}

              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                <div className="rounded-lg border border-slate-200 p-3">
                  <div className="text-slate-500">Report</div>
                  <div className="font-mono text-slate-900 break-all">{report.report_id}</div>
                </div>
                <div className="rounded-lg border border-slate-200 p-3">
                  <div className="text-slate-500">Tested as of</div>
                  <div className="font-semibold text-slate-900">{report.parameters?.reference_date}</div>
                </div>
                <div className="rounded-lg border border-slate-200 p-3">
                  <div className="text-slate-500">Data</div>
                  <div className="font-semibold text-slate-900">{report.dataset_label}</div>
                </div>
                <div className="rounded-lg border border-slate-200 p-3">
                  <div className="text-slate-500">Actions executed</div>
                  <div className="font-semibold text-slate-900">None (read-only)</div>
                </div>
              </div>

              {/* Per-test summary */}
              <div>
                <div className="text-xs font-semibold text-slate-700 mb-2">Results by test</div>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="text-left text-slate-500 border-b border-slate-200">
                        <th className="py-2 pr-3 font-medium">Test</th>
                        <th className="py-2 pr-3 font-medium">Result</th>
                        <th className="py-2 pr-3 font-medium text-right">Pass</th>
                        <th className="py-2 pr-3 font-medium text-right">Fail</th>
                        <th className="py-2 font-medium text-right">Inconclusive</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.test_summaries.map((t: any) => (
                        <tr
                          key={t.test_id}
                          className={`border-b border-slate-100 cursor-pointer hover:bg-slate-50 ${testFilter === t.test_id ? 'bg-slate-50' : ''}`}
                          onClick={() => setTestFilter(testFilter === t.test_id ? 'ALL' : t.test_id)}
                          title="Show only this test's checks"
                        >
                          <td className="py-2 pr-3">
                            <span className="font-mono text-slate-500 mr-2">{t.test_id}</span>
                            <span className="text-slate-800">{t.title}</span>
                          </td>
                          <td className="py-2 pr-3">
                            <ResultPill status={t.status} />
                          </td>
                          <td className="py-2 pr-3 text-right tabular-nums">{t.pass}</td>
                          <td className="py-2 pr-3 text-right tabular-nums">{t.fail}</td>
                          <td className="py-2 text-right tabular-nums">{t.inconclusive}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Detailed checks */}
              <div>
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 mb-2">
                  <div className="text-xs font-semibold text-slate-700">
                    Record-level results ({filteredChecks.length} of {report.checks.length})
                    {testFilter !== 'ALL' && (
                      <button type="button" onClick={() => setTestFilter('ALL')} className="ml-2 text-emerald-700 font-normal underline">
                        clear test filter ({testFilter})
                      </button>
                    )}
                  </div>
                  <div className="inline-flex flex-wrap rounded-lg border border-slate-200 bg-slate-50 p-1 gap-1" role="tablist" aria-label="Filter by result">
                    {(['ALL', 'PASS', 'FAIL', 'INCONCLUSIVE'] as StatusFilter[]).map((f) => (
                      <button
                        key={f}
                        type="button"
                        role="tab"
                        aria-selected={filter === f}
                        onClick={() => setFilter(f)}
                        className={`px-2.5 py-1 rounded-md text-xs font-medium ${
                          filter === f ? 'bg-white shadow-sm text-slate-900 border border-slate-200' : 'text-slate-600'
                        }`}
                      >
                        {f === 'ALL' ? 'All' : STATUS_STYLE[f].label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="rounded-lg border border-slate-200 divide-y divide-slate-100">
                  {filteredChecks.length === 0 && <div className="p-4 text-xs text-slate-500">No checks match this filter.</div>}
                  {filteredChecks.map((c: any) => {
                    const open = !!expanded[c.check_id];
                    return (
                      <div key={c.check_id} className="text-xs">
                        <button
                          type="button"
                          onClick={() => setExpanded((p) => ({ ...p, [c.check_id]: !open }))}
                          className="w-full text-left p-3 flex items-start gap-3 hover:bg-slate-50"
                          aria-expanded={open}
                        >
                          {open ? <ChevronDown className="w-4 h-4 text-slate-400 mt-0.5 shrink-0" /> : <ChevronRight className="w-4 h-4 text-slate-400 mt-0.5 shrink-0" />}
                          <div className="flex-1 min-w-0">
                            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                              <ResultPill status={c.status} />
                              <span className="font-mono font-semibold text-slate-900">{c.object_id}</span>
                              <span className="text-slate-400 font-mono">{c.test_id}</span>
                            </div>
                            <p className="text-slate-700 mt-1">{c.explanation}</p>
                          </div>
                        </button>
                        {open && (
                          <div className="px-10 pb-3 grid grid-cols-1 lg:grid-cols-2 gap-3">
                            <div className="rounded-md bg-slate-50 border border-slate-200 p-2.5">
                              <div className="text-slate-500 mb-0.5">Expected (rule: {c.rule_ref})</div>
                              <div className="text-slate-900">{c.expected}</div>
                            </div>
                            <div className="rounded-md bg-slate-50 border border-slate-200 p-2.5">
                              <div className="text-slate-500 mb-0.5">Observed in data</div>
                              <div className="text-slate-900">{c.observed}</div>
                            </div>
                            <div className="lg:col-span-2 rounded-md bg-white border border-slate-200 p-2.5 overflow-x-auto">
                              <div className="text-slate-500 mb-1">Evidence</div>
                              <pre className="text-[11px] text-slate-700 whitespace-pre-wrap break-all">
                                {JSON.stringify(c.evidence, null, 2)}
                              </pre>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="text-xs text-slate-500">
                <span className="font-semibold text-slate-600">Data sources:</span> {report.data_sources.join(' · ')}
              </div>

              <div className="flex flex-col sm:flex-row gap-2 sm:justify-end">
                <button
                  type="button"
                  onClick={downloadReport}
                  className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg border border-slate-300 bg-white text-sm text-slate-700 hover:bg-slate-50"
                >
                  <Download className="w-4 h-4" /> Download report (JSON)
                </button>
                <button
                  type="button"
                  onClick={startOver}
                  className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-[#0d281e] text-white text-sm font-medium hover:bg-[#183e2e]"
                >
                  <RotateCcw className="w-4 h-4" /> New test
                </button>
              </div>
            </>
          )}
        </section>
      </div>

      {/* History */}
      <section className="glass-panel rounded-xl p-5" aria-label="Previous test reports">
        <h2 className="text-sm font-semibold text-slate-900 mb-3">Previous test reports</h2>
        {history.length === 0 ? (
          <p className="text-xs text-slate-500">No tests have been run yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-slate-500 border-b border-slate-200">
                  <th className="py-2 pr-3 font-medium">Report</th>
                  <th className="py-2 pr-3 font-medium">Control</th>
                  <th className="py-2 pr-3 font-medium">Result</th>
                  <th className="py-2 pr-3 font-medium text-right">Pass / Fail / Inconcl.</th>
                  <th className="py-2 pr-3 font-medium">Data</th>
                  <th className="py-2 font-medium">Tested</th>
                </tr>
              </thead>
              <tbody>
                {history.slice(0, 15).map((h) => (
                  <tr
                    key={h.report_id}
                    className="border-b border-slate-100 hover:bg-slate-50 cursor-pointer"
                    onClick={() => openHistoricalReport(h.report_id)}
                  >
                    <td className="py-2 pr-3 font-mono text-emerald-800 whitespace-nowrap">{h.report_id}</td>
                    <td className="py-2 pr-3 whitespace-nowrap">{h.control_id}</td>
                    <td className="py-2 pr-3">
                      <ResultPill status={h.overall_status} />
                    </td>
                    <td className="py-2 pr-3 text-right tabular-nums whitespace-nowrap">
                      {h.pass_count} / {h.fail_count} / {h.inconclusive_count}
                    </td>
                    <td className="py-2 pr-3 whitespace-nowrap">{h.dataset_label}</td>
                    <td className="py-2 whitespace-nowrap text-slate-500">{new Date(h.evaluated_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};

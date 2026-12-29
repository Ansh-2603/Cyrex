import React, { useMemo, useState } from 'react';
import {
  CheckSquare,
  Download,
  FileCode2,
  FileJson,
  FileText,
  Loader2,
  Printer,
  RotateCcw,
  Save,
  ShieldAlert,
  Sparkles,
  Square,
  Trash2,
} from 'lucide-react';
import {
  Engagement,
  Finding,
  ReconScan,
  ReportRecord,
  SeverityLevel,
  formatShortDate,
} from '../../types';
import { deleteReport, saveReport } from '../../lib/firestore';
import {
  DEFAULT_REPORT_SECTIONS,
  OverallRiskRating,
  ReportSectionFlags,
  SEVERITY_ORDER,
  buildDefaultRiskOverview,
  buildRemediationRoadmap,
  buildReportJson,
  buildReportMarkdown,
  computeBaselineRiskRating,
  computeSeverityCounts,
  makeReportSlug,
  sortFindingsByRisk,
  triggerFileDownload,
} from '../../lib/reportExport';

interface ReportsViewProps {
  engagements: Engagement[];
  activeEngagement: Engagement | null;
  findings: Finding[];
  reconScans: ReconScan[];
  reports: ReportRecord[];
  onSelectEngagement: (id: string) => void;
}

const SECTION_CONFIG: Array<{
  key: keyof ReportSectionFlags;
  label: string;
  description: string;
}> = [
  {
    key: 'executiveSummary',
    label: 'Executive Summary',
    description: 'Non-technical summary, risk rating & severity chart',
  },
  {
    key: 'scopeAndRoe',
    label: 'Scope & Rules of Engagement',
    description: 'Target boundaries, client metadata & testing constraints',
  },
  {
    key: 'reconSummary',
    label: 'Recon Summary',
    description: 'Saved passive DNS, header & TLS scan records',
  },
  {
    key: 'detailedFindings',
    label: 'Detailed Findings',
    description: 'CVSS index table, descriptions & remediation guidance',
  },
  {
    key: 'remediationRoadmap',
    label: 'Remediation Roadmap',
    description: 'Phased 0–7d, 8–30d, and 31–90d action timeline',
  },
];

const SEVERITY_BADGE_LIGHT: Record<SeverityLevel, string> = {
  Critical: 'bg-red-100 text-red-800 border-red-300',
  High: 'bg-orange-100 text-orange-800 border-orange-300',
  Medium: 'bg-amber-100 text-amber-800 border-amber-300',
  Low: 'bg-sky-100 text-sky-800 border-sky-300',
  Info: 'bg-slate-100 text-slate-700 border-slate-300',
};

const SEVERITY_BAR_COLOR: Record<SeverityLevel, string> = {
  Critical: 'bg-red-600',
  High: 'bg-orange-500',
  Medium: 'bg-amber-500',
  Low: 'bg-sky-500',
  Info: 'bg-slate-400',
};

const RISK_RATING_STYLES: Record<OverallRiskRating, string> = {
  Critical: 'bg-red-600 text-white',
  High: 'bg-orange-600 text-white',
  Medium: 'bg-amber-500 text-slate-950',
  Low: 'bg-sky-600 text-white',
  Informational: 'bg-emerald-600 text-white',
};

export const ReportsView: React.FC<ReportsViewProps> = ({
  engagements,
  activeEngagement,
  findings,
  reconScans,
  reports,
  onSelectEngagement,
}) => {
  const [sections, setSections] = useState<ReportSectionFlags>(DEFAULT_REPORT_SECTIONS);
  const [executiveSummary, setExecutiveSummary] = useState('');
  const [aiRiskRating, setAiRiskRating] = useState<OverallRiskRating | null>(null);
  const [aiRiskOverview, setAiRiskOverview] = useState('');
  const [aiPriorities, setAiPriorities] = useState<string[]>([]);
  const [generating, setGenerating] = useState(false);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const selected = activeEngagement || engagements[0] || null;

  const scopedFindings = useMemo(() => {
    if (!selected) return [];
    return sortFindingsByRisk(findings.filter((f) => f.engagementId === selected.id));
  }, [findings, selected]);

  const scopedScans = useMemo(
    () => (selected ? reconScans.filter((s) => s.engagementId === selected.id) : []),
    [reconScans, selected],
  );

  const counts = useMemo(() => computeSeverityCounts(scopedFindings), [scopedFindings]);
  const critHighCount = counts.Critical + counts.High;
  const totalFindings = scopedFindings.length;
  const baselineRating = useMemo(
    () => computeBaselineRiskRating(scopedFindings),
    [scopedFindings],
  );
  const effectiveRiskRating = aiRiskRating || baselineRating;

  const defaultSummary = selected
    ? `This report summarizes the authorized penetration testing assessment "${selected.projectName}" performed for ${selected.clientName} covering ${selected.targetScope}. Across ${scopedScans.length} saved reconnaissance check(s), ${totalFindings} security finding(s) were documented, including ${critHighCount} rated Critical or High.`
    : '';

  const effectiveSummary = executiveSummary || defaultSummary;
  const effectiveRiskOverview = useMemo(
    () =>
      aiRiskOverview ||
      buildDefaultRiskOverview(effectiveRiskRating, scopedFindings, scopedScans.length),
    [aiRiskOverview, effectiveRiskRating, scopedFindings, scopedScans.length],
  );

  const roadmap = useMemo(
    () => buildRemediationRoadmap(scopedFindings),
    [scopedFindings],
  );

  const enabledSectionCount = Object.values(sections).filter(Boolean).length;

  const resetDraft = () => {
    setExecutiveSummary('');
    setAiRiskRating(null);
    setAiRiskOverview('');
    setAiPriorities([]);
  };

  const toggleSection = (key: keyof ReportSectionFlags) => {
    setSections((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const getSectionNumber = (key: keyof ReportSectionFlags): string => {
    let idx = 0;
    for (const item of SECTION_CONFIG) {
      if (sections[item.key]) idx += 1;
      if (item.key === key) return String(idx).padStart(2, '0');
    }
    return '00';
  };

  const handleGenerateAiSummary = async () => {
    if (!selected) return;
    setGenerating(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch('/api/ai/report-summary', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectName: selected.projectName,
          clientName: selected.clientName,
          targetScope: selected.targetScope,
          rulesOfEngagement: selected.rulesOfEngagement || '',
          status: selected.status,
          findings: scopedFindings.map((f) => ({
            title: f.title,
            severity: f.severity,
            cvssScore: f.cvssScore,
            status: f.status,
            cweId: f.cweId || undefined,
            affectedAsset: f.affectedAsset || undefined,
          })),
          reconHighlights: scopedScans.slice(0, 20).map((s) => ({
            target: s.target,
            scanType: s.scanType,
            summary: s.summary,
          })),
          scanCount: scopedScans.length,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not generate executive summary.');
      setExecutiveSummary(data.executiveSummary || '');
      if (data.overallRiskRating) {
        setAiRiskRating(data.overallRiskRating as OverallRiskRating);
      }
      if (typeof data.riskOverview === 'string') {
        setAiRiskOverview(data.riskOverview);
      }
      if (Array.isArray(data.topPriorities)) {
        setAiPriorities(data.topPriorities.filter((x: unknown): x is string => typeof x === 'string'));
      }
      setSections((prev) => ({ ...prev, executiveSummary: true }));
      setNotice('Executive summary and risk overview generated from active engagement data.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate summary.');
    } finally {
      setGenerating(false);
    }
  };

  const handleSaveSnapshot = async () => {
    if (!selected) return;
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      await saveReport({
        engagementId: selected.id,
        title: `${selected.projectName} — Assessment Report`,
        executiveSummary: effectiveSummary,
        findingCount: totalFindings,
        criticalHighCount: critHighCount,
      });
      setNotice('Report snapshot saved to Firestore.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save report.');
    } finally {
      setSaving(false);
    }
  };

  const buildPayload = () => ({
    engagement: selected!,
    findings: scopedFindings,
    reconScans: scopedScans,
    sections,
    executiveSummary: effectiveSummary,
    riskRating: effectiveRiskRating,
    riskOverview: effectiveRiskOverview,
    topPriorities: aiPriorities,
    generatedAtIso: new Date().toISOString(),
  });

  const handleExportMarkdown = () => {
    if (!selected) return;
    const md = buildReportMarkdown(buildPayload());
    triggerFileDownload(
      md,
      `${makeReportSlug(selected.projectName)}-report.md`,
      'text/markdown;charset=utf-8',
    );
    setNotice('Markdown report (.md) downloaded.');
  };

  const handleExportJson = () => {
    if (!selected) return;
    const json = buildReportJson(buildPayload());
    triggerFileDownload(
      json,
      `${makeReportSlug(selected.projectName)}-report.json`,
      'application/json;charset=utf-8',
    );
    setNotice('JSON report (.json) downloaded.');
  };

  const handlePrintPdf = () => {
    if (!selected) return;
    window.print();
  };

  const handleLoadSnapshot = (snapshot: ReportRecord) => {
    if (selected?.id !== snapshot.engagementId) {
      onSelectEngagement(snapshot.engagementId);
    }
    setExecutiveSummary(snapshot.executiveSummary);
    setNotice(`Loaded snapshot "${snapshot.title}" into report preview.`);
  };

  const todayDisplay = new Date().toLocaleDateString('en-US', {
    month: 'long',
    day: 'numeric',
    year: 'numeric',
  });

  const engagementSnapshots = selected
    ? reports.filter((r) => r.engagementId === selected.id)
    : reports;

  return (
    <div className="space-y-6">
      {/* Top Page Header (Hidden in Print) */}
      <div className="no-print flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">Reports</h1>
          <p className="text-sm text-slate-400 mt-1">
            Build, customize, and export client-ready penetration testing deliverables from live engagement records.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={selected?.id || ''}
            onChange={(e) => {
              resetDraft();
              onSelectEngagement(e.target.value);
            }}
            aria-label="Select engagement for report"
            className="rounded-md border border-slate-700 bg-[#0f1623] px-3 py-2 text-xs text-slate-100 max-w-[240px]"
          >
            {engagements.length === 0 && <option value="">No engagements</option>}
            {engagements.map((e) => (
              <option key={e.id} value={e.id}>
                {e.projectName}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={handleExportMarkdown}
            disabled={!selected || enabledSectionCount === 0}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#0f1623] px-3 py-2 text-xs font-medium text-slate-200 hover:border-slate-500 disabled:opacity-40 cursor-pointer"
          >
            <FileCode2 className="h-3.5 w-3.5 text-emerald-400" />
            Export .md
          </button>

          <button
            type="button"
            onClick={handleExportJson}
            disabled={!selected || enabledSectionCount === 0}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#0f1623] px-3 py-2 text-xs font-medium text-slate-200 hover:border-slate-500 disabled:opacity-40 cursor-pointer"
          >
            <FileJson className="h-3.5 w-3.5 text-amber-400" />
            Export .json
          </button>

          <button
            type="button"
            onClick={handlePrintPdf}
            disabled={!selected || enabledSectionCount === 0}
            className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-40 cursor-pointer"
          >
            <Printer className="h-3.5 w-3.5" />
            Print / PDF
          </button>
        </div>
      </div>

      {error && (
        <div className="no-print rounded-md border border-red-500/35 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {error}
        </div>
      )}
      {notice && (
        <div className="no-print rounded-md border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300">
          {notice}
        </div>
      )}

      {!selected ? (
        <div className="rounded-lg border border-slate-800 bg-[#0f1623] py-16 text-center space-y-2">
          <FileText className="h-7 w-7 text-slate-600 mx-auto" />
          <p className="text-sm text-slate-300 font-medium">No engagement selected</p>
          <p className="text-xs text-slate-500">
            Create an authorized engagement to generate penetration testing reports.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Left Builder Controls Panel (Hidden in Print) */}
          <aside className="no-print xl:col-span-4 space-y-5">
            {/* Active Data Snapshot */}
            <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-4">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-[11px] font-mono text-emerald-400">ACTIVE REPORT DATA</div>
                  <div className="text-sm font-semibold text-slate-100 truncate mt-0.5">
                    {selected.projectName}
                  </div>
                  <div className="text-xs text-slate-400 truncate">{selected.clientName}</div>
                </div>
                <span className="font-mono text-[11px] px-2 py-0.5 rounded border border-slate-700 text-slate-300 shrink-0">
                  {selected.status}
                </span>
              </div>

              <div className="grid grid-cols-3 gap-2 pt-3 border-t border-slate-800/80">
                <div>
                  <div className="text-[11px] text-slate-400">Findings</div>
                  <div className="font-mono text-lg font-semibold text-slate-100 tabular-nums">
                    {totalFindings}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Crit / High</div>
                  <div className="font-mono text-lg font-semibold text-amber-400 tabular-nums">
                    {critHighCount}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Recon Scans</div>
                  <div className="font-mono text-lg font-semibold text-emerald-400 tabular-nums">
                    {scopedScans.length}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  type="button"
                  onClick={handleGenerateAiSummary}
                  disabled={generating}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-md bg-emerald-500/15 border border-emerald-500/40 px-3 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50 cursor-pointer"
                >
                  {generating ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Sparkles className="h-3.5 w-3.5" />
                  )}
                  {generating ? 'Generating...' : 'Generate Executive Summary'}
                </button>
                <button
                  type="button"
                  onClick={handleSaveSnapshot}
                  disabled={saving}
                  title="Save report snapshot to Firestore"
                  className="inline-flex items-center justify-center gap-1.5 rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs font-medium text-slate-200 hover:border-slate-500 disabled:opacity-50 cursor-pointer"
                >
                  {saving ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Save className="h-3.5 w-3.5" />
                  )}
                  Save
                </button>
              </div>
            </div>

            {/* Section Checkboxes */}
            <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  Report Sections
                </h2>
                <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                  {enabledSectionCount}/{SECTION_CONFIG.length} included
                </span>
              </div>

              <div className="space-y-1.5">
                {SECTION_CONFIG.map((item) => {
                  const checked = sections[item.key];
                  return (
                    <label
                      key={item.key}
                      className={`flex items-start gap-2.5 rounded-md border px-3 py-2.5 cursor-pointer transition-colors ${
                        checked
                          ? 'border-emerald-500/35 bg-emerald-500/8'
                          : 'border-slate-800 bg-[#0a0e17]/60 hover:border-slate-700'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleSection(item.key)}
                        className="sr-only"
                      />
                      {checked ? (
                        <CheckSquare className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" />
                      ) : (
                        <Square className="h-4 w-4 text-slate-500 shrink-0 mt-0.5" />
                      )}
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-slate-100">{item.label}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          {item.description}
                        </div>
                      </div>
                    </label>
                  );
                })}
              </div>
            </div>

            {/* Summary Editor */}
            <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="exec-summary-editor"
                  className="text-xs font-semibold uppercase tracking-wider text-slate-300"
                >
                  Edit Executive Summary
                </label>
                {(executiveSummary || aiRiskOverview) && (
                  <button
                    type="button"
                    onClick={resetDraft}
                    className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-slate-200 cursor-pointer"
                  >
                    <RotateCcw className="h-3 w-3" />
                    Reset
                  </button>
                )}
              </div>
              <textarea
                id="exec-summary-editor"
                rows={6}
                value={effectiveSummary}
                onChange={(e) => setExecutiveSummary(e.target.value)}
                placeholder="Click 'Generate Executive Summary' to draft a non-technical summary with AI, or type your own..."
                className="w-full rounded-md border border-slate-700 bg-[#0a0e17] p-3 text-xs text-slate-200 leading-relaxed focus:border-emerald-500"
              />
              {aiRiskOverview && (
                <div className="space-y-1.5 pt-2 border-t border-slate-800/80">
                  <label
                    htmlFor="risk-overview-editor"
                    className="text-[11px] font-medium text-slate-400"
                  >
                    Risk Overview
                  </label>
                  <textarea
                    id="risk-overview-editor"
                    rows={3}
                    value={aiRiskOverview}
                    onChange={(e) => setAiRiskOverview(e.target.value)}
                    className="w-full rounded-md border border-slate-700 bg-[#0a0e17] p-2.5 text-xs text-slate-200 leading-relaxed focus:border-emerald-500"
                  />
                </div>
              )}
            </div>

            {/* Saved Snapshots History */}
            {engagementSnapshots.length > 0 && (
              <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-3">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  Saved Snapshots
                </h2>
                <ul className="divide-y divide-slate-800/80">
                  {engagementSnapshots.map((rep) => (
                    <li
                      key={rep.id}
                      className="py-2.5 flex items-center justify-between gap-2 text-xs"
                    >
                      <button
                        type="button"
                        onClick={() => handleLoadSnapshot(rep)}
                        className="text-left min-w-0 flex-1 hover:text-emerald-300 transition-colors cursor-pointer"
                        title="Load this snapshot's summary into the preview"
                      >
                        <div className="font-medium text-slate-200 truncate">{rep.title}</div>
                        <div className="font-mono text-[11px] text-slate-500 tabular-nums">
                          {rep.findingCount} findings · {formatShortDate(rep.createdAt)}
                        </div>
                      </button>
                      <button
                        type="button"
                        onClick={() => deleteReport(rep.id)}
                        className="p-1.5 text-slate-500 hover:text-red-400 cursor-pointer shrink-0"
                        aria-label={`Delete snapshot ${rep.title}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </aside>

          {/* Right: Crisp Print-Ready Document Preview */}
          <div className="xl:col-span-8">
            <article className="print-surface rounded-lg border border-slate-700 bg-white text-slate-900 shadow-2xl p-6 sm:p-10 space-y-8">
              {/* Document Masthead */}
              <div className="print-avoid-break pb-6 border-b-2 border-slate-900 flex flex-col sm:flex-row sm:items-start justify-between gap-4">
                <div className="space-y-1.5">
                  <div className="text-[11px] font-mono font-semibold tracking-widest uppercase text-emerald-700">
                    Cyrex · Confidential — Authorized Security Assessment
                  </div>
                  <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-950">
                    {selected.projectName}
                  </h2>
                  <p className="text-sm text-slate-600">
                    Penetration Testing &amp; Vulnerability Assessment Report
                  </p>
                </div>

                <div className="sm:text-right shrink-0 space-y-2">
                  <div
                    className={`inline-block font-mono text-xs font-bold uppercase tracking-wider px-3 py-1 rounded ${RISK_RATING_STYLES[effectiveRiskRating]}`}
                  >
                    Risk: {effectiveRiskRating}
                  </div>
                  <div className="font-mono text-[11px] text-slate-500">{todayDisplay}</div>
                </div>
              </div>

              {/* Document Metadata Strip */}
              <div className="print-avoid-break grid grid-cols-2 sm:grid-cols-4 gap-4 pb-6 border-b border-slate-200 text-xs">
                <div>
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Client
                  </div>
                  <div className="font-semibold text-slate-900 mt-0.5">{selected.clientName}</div>
                </div>
                <div>
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Status
                  </div>
                  <div className="font-semibold text-slate-900 mt-0.5">{selected.status}</div>
                </div>
                <div>
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Total Findings
                  </div>
                  <div className="font-mono font-semibold text-slate-900 mt-0.5 tabular-nums">
                    {totalFindings} ({critHighCount} Crit/High)
                  </div>
                </div>
                <div>
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Saved Recon Scans
                  </div>
                  <div className="font-mono font-semibold text-slate-900 mt-0.5 tabular-nums">
                    {scopedScans.length}
                  </div>
                </div>
              </div>

              {enabledSectionCount === 0 && (
                <div className="py-12 text-center text-sm text-slate-500">
                  Select at least one section checkbox in the Report Builder to preview content.
                </div>
              )}

              {/* Section: Executive Summary */}
              {sections.executiveSummary && (
                <section className="space-y-5">
                  <div className="flex items-baseline gap-2.5 border-b border-slate-200 pb-2">
                    <span className="font-mono text-xs font-semibold text-emerald-700">
                      {getSectionNumber('executiveSummary')}
                    </span>
                    <h3 className="text-lg font-bold text-slate-950">Executive Summary</h3>
                  </div>

                  <div className="space-y-3 text-sm text-slate-700 leading-relaxed whitespace-pre-line">
                    {effectiveSummary}
                  </div>

                  {/* Risk Overview Callout */}
                  <div className="print-avoid-break rounded-md border border-slate-200 bg-slate-50 p-4 space-y-2">
                    <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-800">
                      <ShieldAlert className="h-4 w-4 text-slate-700" />
                      Risk Overview — {effectiveRiskRating} Posture
                    </div>
                    <p className="text-xs text-slate-700 leading-relaxed">
                      {effectiveRiskOverview}
                    </p>
                    {aiPriorities.length > 0 && (
                      <div className="pt-2 border-t border-slate-200/80">
                        <div className="text-[11px] font-semibold text-slate-800 mb-1.5">
                          Recommended Leadership Priorities
                        </div>
                        <ul className="list-disc pl-4 space-y-1 text-xs text-slate-700">
                          {aiPriorities.map((item, i) => (
                            <li key={i}>{item}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>

                  {/* Severity Distribution */}
                  <div className="print-avoid-break space-y-3 pt-1">
                    <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                      Severity Distribution
                    </div>
                    <div className="h-3 w-full rounded overflow-hidden bg-slate-100 flex">
                      {totalFindings > 0 ? (
                        SEVERITY_ORDER.map((sev) => {
                          const pct = (counts[sev] / totalFindings) * 100;
                          if (pct <= 0) return null;
                          return (
                            <div
                              key={sev}
                              className={SEVERITY_BAR_COLOR[sev]}
                              style={{ width: `${pct}%` }}
                              title={`${sev}: ${counts[sev]}`}
                            />
                          );
                        })
                      ) : (
                        <div className="bg-emerald-200 w-full" />
                      )}
                    </div>
                    <div className="grid grid-cols-5 gap-2">
                      {SEVERITY_ORDER.map((sev) => (
                        <div
                          key={sev}
                          className="rounded border border-slate-200 bg-white px-3 py-2 text-center"
                        >
                          <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                            {sev}
                          </div>
                          <div className="font-mono text-xl font-bold text-slate-900 mt-0.5 tabular-nums">
                            {counts[sev]}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </section>
              )}

              {/* Section: Scope & Rules of Engagement */}
              {sections.scopeAndRoe && (
                <section className="print-avoid-break space-y-4 pt-2">
                  <div className="flex items-baseline gap-2.5 border-b border-slate-200 pb-2">
                    <span className="font-mono text-xs font-semibold text-emerald-700">
                      {getSectionNumber('scopeAndRoe')}
                    </span>
                    <h3 className="text-lg font-bold text-slate-950">
                      Scope &amp; Rules of Engagement
                    </h3>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
                    <div className="rounded border border-slate-200 bg-slate-50 p-3.5 space-y-1">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        Authorized Target Scope
                      </div>
                      <div className="font-mono text-xs text-slate-900 break-words">
                        {selected.targetScope}
                      </div>
                    </div>
                    <div className="rounded border border-slate-200 bg-slate-50 p-3.5 space-y-1">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        Engagement Authorization
                      </div>
                      <div className="text-xs text-slate-800">
                        Client: <span className="font-semibold">{selected.clientName}</span> ·
                        Status: <span className="font-semibold">{selected.status}</span>
                      </div>
                    </div>
                  </div>

                  <div className="rounded border border-slate-200 p-4 space-y-1.5">
                    <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                      Rules of Engagement &amp; Constraints
                    </div>
                    <p className="text-xs text-slate-700 leading-relaxed whitespace-pre-line">
                      {selected.rulesOfEngagement?.trim() ||
                        'Testing was restricted to the authorized scope listed above. Destructive actions, denial-of-service attempts, and social engineering were excluded unless explicitly authorized.'}
                    </p>
                  </div>
                </section>
              )}

              {/* Section: Recon Summary */}
              {sections.reconSummary && (
                <section className="space-y-4 pt-2">
                  <div className="flex items-baseline gap-2.5 border-b border-slate-200 pb-2">
                    <span className="font-mono text-xs font-semibold text-emerald-700">
                      {getSectionNumber('reconSummary')}
                    </span>
                    <h3 className="text-lg font-bold text-slate-950">
                      Reconnaissance Summary ({scopedScans.length})
                    </h3>
                  </div>

                  {scopedScans.length === 0 ? (
                    <p className="text-xs text-slate-500 italic">
                      No saved reconnaissance scans are attached to this engagement.
                    </p>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="border-b-2 border-slate-300 text-[10px] uppercase tracking-wider text-slate-600">
                            <th className="py-2 pr-3 font-semibold">Target</th>
                            <th className="py-2 pr-3 font-semibold">Scan Type</th>
                            <th className="py-2 pr-3 font-semibold">Status</th>
                            <th className="py-2 pr-3 font-semibold text-right">Records</th>
                            <th className="py-2 font-semibold">Summary &amp; Highlights</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200">
                          {scopedScans.map((scan) => (
                            <tr key={scan.id} className="align-top">
                              <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-900 whitespace-nowrap">
                                {scan.target}
                              </td>
                              <td className="py-2.5 pr-3 text-slate-700 whitespace-nowrap">
                                {scan.scanType}
                              </td>
                              <td className="py-2.5 pr-3">
                                <span
                                  className={`font-mono text-[10px] px-1.5 py-0.5 rounded border ${
                                    scan.status === 'Completed'
                                      ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
                                      : 'bg-red-50 text-red-800 border-red-200'
                                  }`}
                                >
                                  {scan.status}
                                </span>
                              </td>
                              <td className="py-2.5 pr-3 font-mono text-right tabular-nums text-slate-700">
                                {scan.resultCount}
                              </td>
                              <td className="py-2.5 text-slate-700 space-y-1">
                                <p className="leading-snug">{scan.summary}</p>
                                {scan.highlights.length > 0 && (
                                  <ul className="list-disc pl-4 text-[11px] text-slate-600 space-y-0.5">
                                    {scan.highlights.slice(0, 5).map((h, i) => (
                                      <li key={i}>{h}</li>
                                    ))}
                                  </ul>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>
              )}

              {/* Section: Detailed Findings */}
              {sections.detailedFindings && (
                <section className="space-y-5 pt-2">
                  <div className="flex items-baseline gap-2.5 border-b border-slate-200 pb-2">
                    <span className="font-mono text-xs font-semibold text-emerald-700">
                      {getSectionNumber('detailedFindings')}
                    </span>
                    <h3 className="text-lg font-bold text-slate-950">
                      Detailed Findings ({totalFindings})
                    </h3>
                  </div>

                  {scopedFindings.length === 0 ? (
                    <p className="text-xs text-slate-500 italic">
                      No findings have been logged for this engagement yet.
                    </p>
                  ) : (
                    <>
                      {/* Findings Index Table */}
                      <div className="print-avoid-break overflow-x-auto">
                        <table className="w-full text-left border-collapse text-xs">
                          <thead>
                            <tr className="border-b-2 border-slate-300 text-[10px] uppercase tracking-wider text-slate-600">
                              <th className="py-2 pr-2 font-semibold">#</th>
                              <th className="py-2 pr-3 font-semibold">Severity</th>
                              <th className="py-2 pr-3 font-semibold text-right">CVSS</th>
                              <th className="py-2 pr-3 font-semibold">Finding Title</th>
                              <th className="py-2 font-semibold">Status</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-200">
                            {scopedFindings.map((f, idx) => (
                              <tr key={f.id}>
                                <td className="py-2 pr-2 font-mono text-slate-500 tabular-nums">
                                  {idx + 1}
                                </td>
                                <td className="py-2 pr-3">
                                  <span
                                    className={`inline-block font-mono text-[10px] font-semibold px-2 py-0.5 rounded border ${SEVERITY_BADGE_LIGHT[f.severity]}`}
                                  >
                                    {f.severity}
                                  </span>
                                </td>
                                <td className="py-2 pr-3 font-mono text-right font-semibold tabular-nums text-slate-800">
                                  {f.cvssScore.toFixed(1)}
                                </td>
                                <td className="py-2 pr-3 font-medium text-slate-900">
                                  {f.title}
                                </td>
                                <td className="py-2 text-slate-600 whitespace-nowrap">
                                  {f.status}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>

                      {/* Detailed Finding Cards */}
                      <div className="space-y-4">
                        {scopedFindings.map((f, idx) => (
                          <div
                            key={f.id}
                            className="print-avoid-break rounded-md border border-slate-200 p-4 space-y-3"
                          >
                            <div className="flex flex-wrap items-start justify-between gap-2 pb-2.5 border-b border-slate-100">
                              <div className="space-y-1">
                                <div className="text-sm font-bold text-slate-950">
                                  {getSectionNumber('detailedFindings')}.{idx + 1} {f.title}
                                </div>
                                <div className="font-mono text-[11px] text-slate-500 flex flex-wrap gap-x-2 gap-y-0.5">
                                  <span>Asset: {f.affectedAsset || selected.targetScope}</span>
                                  {f.cweId && <span>· {f.cweId}</span>}
                                  <span>· Source: {f.source}</span>
                                </div>
                              </div>
                              <div className="flex items-center gap-2 shrink-0">
                                <span
                                  className={`font-mono text-[10px] font-semibold px-2 py-0.5 rounded border ${SEVERITY_BADGE_LIGHT[f.severity]}`}
                                >
                                  {f.severity}
                                </span>
                                <span className="font-mono text-[11px] font-semibold text-slate-700 tabular-nums">
                                  CVSS {f.cvssScore.toFixed(1)}
                                </span>
                                <span className="text-[11px] text-slate-500">· {f.status}</span>
                              </div>
                            </div>

                            <div className="space-y-1">
                              <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">
                                Description &amp; Risk Impact
                              </div>
                              <p className="text-xs text-slate-700 leading-relaxed whitespace-pre-line">
                                {f.description}
                              </p>
                            </div>

                            <div className="rounded bg-emerald-50 border border-emerald-200/80 p-3 space-y-1">
                              <div className="text-[10px] font-bold uppercase tracking-wider text-emerald-800">
                                Remediation Guidance
                              </div>
                              <p className="text-xs text-slate-800 leading-relaxed whitespace-pre-line">
                                {f.remediation ||
                                  'Review with engineering and implement standard defensive remediation controls.'}
                              </p>
                            </div>
                          </div>
                        ))}
                      </div>
                    </>
                  )}
                </section>
              )}

              {/* Section: Remediation Roadmap */}
              {sections.remediationRoadmap && (
                <section className="space-y-4 pt-2">
                  <div className="flex items-baseline gap-2.5 border-b border-slate-200 pb-2">
                    <span className="font-mono text-xs font-semibold text-emerald-700">
                      {getSectionNumber('remediationRoadmap')}
                    </span>
                    <h3 className="text-lg font-bold text-slate-950">Remediation Roadmap</h3>
                  </div>

                  <div className="space-y-3">
                    {roadmap.phases.map((phase) => (
                      <div
                        key={phase.id}
                        className="print-avoid-break rounded-md border border-slate-200 overflow-hidden"
                      >
                        <div className="bg-slate-50 border-b border-slate-200 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <div className="text-xs font-bold text-slate-900">{phase.label}</div>
                            <div className="text-[11px] text-slate-600">{phase.goal}</div>
                          </div>
                          <span className="font-mono text-[11px] font-semibold px-2 py-0.5 rounded bg-white border border-slate-300 text-slate-700 shrink-0">
                            {phase.timeframe}
                          </span>
                        </div>
                        <div className="p-4">
                          {phase.items.length === 0 ? (
                            <p className="text-xs text-slate-500 italic">
                              No open findings scheduled in this timeframe.
                            </p>
                          ) : (
                            <ul className="space-y-2">
                              {phase.items.map((item) => (
                                <li
                                  key={item.id}
                                  className="text-xs text-slate-800 flex items-start gap-2.5"
                                >
                                  <span
                                    className={`font-mono text-[10px] font-semibold px-1.5 py-0.5 rounded border shrink-0 mt-0.5 ${SEVERITY_BADGE_LIGHT[item.severity]}`}
                                  >
                                    {item.severity}
                                  </span>
                                  <div className="min-w-0">
                                    <span className="font-semibold text-slate-900">
                                      {item.title}
                                    </span>{' '}
                                    <span className="font-mono text-[11px] text-slate-500">
                                      (CVSS {item.cvssScore.toFixed(1)})
                                    </span>
                                    {item.remediation && (
                                      <p className="text-[11px] text-slate-600 mt-0.5">
                                        {item.remediation}
                                      </p>
                                    )}
                                  </div>
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>

                  {(roadmap.resolvedCount > 0 || roadmap.acceptedCount > 0) && (
                    <p className="text-xs text-slate-600 pt-1">
                      Closed items not requiring active scheduling:{' '}
                      <span className="font-mono font-semibold text-slate-900">
                        {roadmap.resolvedCount}
                      </span>{' '}
                      remediated,{' '}
                      <span className="font-mono font-semibold text-slate-900">
                        {roadmap.acceptedCount}
                      </span>{' '}
                      risk-accepted.
                    </p>
                  )}
                </section>
              )}

              {/* Report Footer */}
              <div className="print-avoid-break pt-5 border-t border-slate-200 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
                <span>
                  Cyrex Security Assessment Report · {selected.clientName}
                </span>
                <span className="font-mono">
                  <Download className="h-3 w-3 inline mr-1 no-print" />
                  Authorized Distribution Only · {todayDisplay}
                </span>
              </div>
            </article>
          </div>
        </div>
      )}
    </div>
  );
};

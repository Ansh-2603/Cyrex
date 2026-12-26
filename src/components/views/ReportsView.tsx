import React, { useMemo, useState } from 'react';
import { Download, Printer, Sparkles, Loader2, Save, Trash2 } from 'lucide-react';
import {
  Engagement,
  Finding,
  ReconScan,
  ReportRecord,
  formatShortDate,
} from '../../types';
import { deleteReport, saveReport } from '../../lib/firestore';

interface ReportsViewProps {
  engagements: Engagement[];
  activeEngagement: Engagement | null;
  findings: Finding[];
  reconScans: ReconScan[];
  reports: ReportRecord[];
  onSelectEngagement: (id: string) => void;
}

const SEVERITY_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Info'] as const;

export const ReportsView: React.FC<ReportsViewProps> = ({
  engagements,
  activeEngagement,
  findings,
  reconScans,
  reports,
  onSelectEngagement,
}) => {
  const [executiveSummary, setExecutiveSummary] = useState('');
  const [generating, setGenerating] = useState(false);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const selected = activeEngagement || engagements[0] || null;

  const scopedFindings = useMemo(() => {
    if (!selected) return [];
    return [...findings]
      .filter((f) => f.engagementId === selected.id)
      .sort(
        (a, b) =>
          SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
          b.cvssScore - a.cvssScore,
      );
  }, [findings, selected]);

  const scopedScans = useMemo(
    () => (selected ? reconScans.filter((s) => s.engagementId === selected.id) : []),
    [reconScans, selected],
  );

  const counts = useMemo(() => {
    const map: Record<string, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
    for (const f of scopedFindings) map[f.severity] = (map[f.severity] || 0) + 1;
    return map;
  }, [scopedFindings]);

  const critHighCount = counts.Critical + counts.High;

  const defaultSummary = selected
    ? `This report summarizes the authorized penetration testing assessment "${selected.projectName}" performed for ${selected.clientName} covering ${selected.targetScope}. Across ${scopedScans.length} saved reconnaissance checks, ${scopedFindings.length} finding(s) were documented, including ${critHighCount} rated Critical or High.`
    : '';

  const effectiveSummary = executiveSummary || defaultSummary;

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
          findings: scopedFindings.map((f) => ({
            title: f.title,
            severity: f.severity,
            cvssScore: f.cvssScore,
            status: f.status,
          })),
          scanCount: scopedScans.length,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not generate executive summary.');
      setExecutiveSummary(data.executiveSummary);
      setNotice('AI executive summary generated from live engagement data.');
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
        findingCount: scopedFindings.length,
        criticalHighCount: critHighCount,
      });
      setNotice('Report snapshot saved to Firestore.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save report.');
    } finally {
      setSaving(false);
    }
  };

  const handleDownloadMarkdown = () => {
    if (!selected) return;
    const lines = [
      `# ${selected.projectName} — Penetration Testing Report`,
      '',
      `- **Client:** ${selected.clientName}`,
      `- **Scope:** \`${selected.targetScope}\``,
      `- **Status:** ${selected.status}`,
      `- **Generated:** ${new Date().toISOString().slice(0, 10)}`,
      '',
      '## Executive Summary',
      effectiveSummary,
      '',
      '## Severity Summary',
      ...SEVERITY_ORDER.map((s) => `- ${s}: ${counts[s]}`),
      '',
      '## Findings',
      ...(scopedFindings.length === 0
        ? ['No findings recorded for this engagement.']
        : scopedFindings.flatMap((f, i) => [
            `### ${i + 1}. [${f.severity}] ${f.title}`,
            `- **CVSS:** ${f.cvssScore.toFixed(1)} | **CWE:** ${f.cweId || 'N/A'} | **Status:** ${f.status}`,
            `- **Affected Asset:** \`${f.affectedAsset || 'N/A'}\``,
            '',
            f.description,
            '',
            `**Remediation:** ${f.remediation || 'See engineering review.'}`,
            '',
          ])),
      '## Reconnaissance Summary',
      ...(scopedScans.length === 0
        ? ['No saved recon scans attached.']
        : scopedScans.map(
            (s) => `- **${s.target}** (${s.scanType}): ${s.summary}`,
          )),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${selected.projectName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-report.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="no-print flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">Reports</h1>
          <p className="text-sm text-slate-400 mt-1">
            Compile executive-ready assessment reports from live Firestore findings and scans.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={selected?.id || ''}
            onChange={(e) => {
              setExecutiveSummary('');
              onSelectEngagement(e.target.value);
            }}
            className="rounded-md border border-slate-700 bg-[#0f1623] px-3 py-2 text-xs text-slate-100 max-w-[220px]"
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
            onClick={handleDownloadMarkdown}
            disabled={!selected}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#0f1623] px-3 py-2 text-xs font-medium text-slate-200 hover:border-slate-500 disabled:opacity-45 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" />
            Export MD
          </button>

          <button
            type="button"
            onClick={() => window.print()}
            disabled={!selected}
            className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-45 cursor-pointer"
          >
            <Printer className="h-3.5 w-3.5" />
            Print / PDF
          </button>
        </div>
      </div>

      {error && (
        <div className="no-print rounded border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {error}
        </div>
      )}
      {notice && (
        <div className="no-print rounded border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300">
          {notice}
        </div>
      )}

      {!selected ? (
        <div className="rounded-lg border border-slate-800 bg-[#0f1623] py-16 text-center text-sm text-slate-400">
          Create an engagement to generate assessment reports.
        </div>
      ) : (
        <article className="print-surface rounded-lg border border-slate-800 bg-[#0f1623] p-6 sm:p-8 space-y-8">
          <header className="pb-6 border-b border-slate-800 flex flex-col sm:flex-row sm:items-start justify-between gap-4">
            <div>
              <p className="text-xs font-mono text-emerald-400 mb-1">
                Authorized Security Assessment Report
              </p>
              <h2 className="text-2xl font-semibold text-slate-50">{selected.projectName}</h2>
              <div className="text-xs text-slate-400 mt-2 flex flex-wrap gap-x-3 gap-y-1">
                <span>Client: {selected.clientName}</span>
                <span>·</span>
                <span className="font-mono">Scope: {selected.targetScope}</span>
                <span>·</span>
                <span>Status: {selected.status}</span>
              </div>
            </div>
            <div className="no-print flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleGenerateAiSummary}
                disabled={generating}
                className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-400 hover:bg-emerald-500/20 disabled:opacity-50 cursor-pointer"
              >
                {generating ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Sparkles className="h-3.5 w-3.5" />
                )}
                {generating ? 'Drafting...' : 'AI Executive Summary'}
              </button>
              <button
                type="button"
                onClick={handleSaveSnapshot}
                disabled={saving}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-500 cursor-pointer"
              >
                <Save className="h-3.5 w-3.5" />
                Save Snapshot
              </button>
            </div>
          </header>

          {/* Executive Summary */}
          <section className="space-y-2">
            <h3 className="text-sm font-semibold text-slate-100">Executive Summary</h3>
            <textarea
              rows={4}
              value={effectiveSummary}
              onChange={(e) => setExecutiveSummary(e.target.value)}
              className="w-full rounded-md border border-slate-800 bg-[#0a0e17] p-3 text-xs text-slate-200 leading-relaxed focus:border-emerald-500"
            />
          </section>

          {/* Severity Breakdown */}
          <section className="grid grid-cols-2 sm:grid-cols-5 gap-3 pt-2">
            {SEVERITY_ORDER.map((sev) => (
              <div key={sev} className="border-t border-slate-800 pt-3">
                <div className="text-xs text-slate-400">{sev}</div>
                <div className="font-mono text-2xl font-semibold text-slate-100 mt-1 tabular-nums">
                  {counts[sev]}
                </div>
              </div>
            ))}
          </section>

          {/* Findings Breakdown */}
          <section className="space-y-4">
            <h3 className="text-sm font-semibold text-slate-100">
              Detailed Findings ({scopedFindings.length})
            </h3>
            {scopedFindings.length === 0 ? (
              <p className="text-xs text-slate-500">No findings logged for this engagement yet.</p>
            ) : (
              <div className="divide-y divide-slate-800/80">
                {scopedFindings.map((f, idx) => (
                  <div key={f.id} className="py-4 space-y-2">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <h4 className="text-sm font-semibold text-slate-100">
                        {idx + 1}. {f.title}
                      </h4>
                      <div className="font-mono text-xs text-slate-300 tabular-nums">
                        {f.severity} · CVSS {f.cvssScore.toFixed(1)} · {f.status}
                      </div>
                    </div>
                    <div className="font-mono text-[11px] text-slate-400">
                      {f.cweId && `${f.cweId} · `}
                      {f.affectedAsset || selected.targetScope}
                    </div>
                    <p className="text-xs text-slate-300 leading-relaxed whitespace-pre-line">
                      {f.description}
                    </p>
                    {f.remediation && (
                      <p className="text-xs text-emerald-300/90 leading-relaxed">
                        Remediation: {f.remediation}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Saved Reports History */}
          {reports.length > 0 && (
            <section className="no-print pt-6 border-t border-slate-800 space-y-3">
              <h3 className="text-sm font-semibold text-slate-100">Saved Snapshots</h3>
              <ul className="divide-y divide-slate-800/80">
                {reports.map((rep) => (
                  <li key={rep.id} className="py-2.5 flex items-center justify-between gap-3 text-xs">
                    <div>
                      <span className="font-medium text-slate-200">{rep.title}</span>
                      <span className="font-mono text-slate-500 ml-2 tabular-nums">
                        {rep.findingCount} findings · {formatShortDate(rep.createdAt)}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => deleteReport(rep.id)}
                      className="p-1 text-slate-500 hover:text-red-400 cursor-pointer"
                      title="Delete snapshot"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </article>
      )}
    </div>
  );
};

import React, { useMemo, useState } from 'react';
import { Sparkles, Loader2, Save, Plus, Trash2, Copy, Check } from 'lucide-react';
import {
  AiAnalysisResult,
  Engagement,
  Finding,
  FindingStatus,
  SeverityLevel,
  formatShortDate,
} from '../../types';
import { createFinding, deleteFinding, updateFindingStatus } from '../../lib/firestore';

interface AiAnalyzerViewProps {
  activeEngagement: Engagement | null;
  findings: Finding[];
  onQuickCreateEngagement: () => void;
}

const CONTEXT_TYPES = [
  'Source Code',
  'HTTP Request / Response',
  'Configuration / IaC',
  'Observation Note',
] as const;

const SEVERITY_TEXT: Record<SeverityLevel, string> = {
  Critical: 'text-red-400',
  High: 'text-amber-400',
  Medium: 'text-yellow-400',
  Low: 'text-emerald-400',
  Info: 'text-slate-400',
};

const SAMPLE_SNIPPET = `app.get('/api/invoices/:id', async (req, res) => {
  const query = "SELECT * FROM invoices WHERE id = '" + req.params.id + "'";
  const rows = await db.query(query);
  res.json(rows[0]);
});`;

export const AiAnalyzerView: React.FC<AiAnalyzerViewProps> = ({
  activeEngagement,
  findings,
  onQuickCreateEngagement,
}) => {
  const [contextType, setContextType] = useState<(typeof CONTEXT_TYPES)[number]>('Source Code');
  const [input, setInput] = useState('');
  const [affectedAsset, setAffectedAsset] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<AiAnalysisResult | null>(null);
  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [copiedSecure, setCopiedSecure] = useState(false);

  // Manual finding toggle
  const [showManualForm, setShowManualForm] = useState(false);
  const [manualTitle, setManualTitle] = useState('');
  const [manualSeverity, setManualSeverity] = useState<SeverityLevel>('Medium');
  const [manualCvss, setManualCvss] = useState('5.5');
  const [manualCwe, setManualCwe] = useState('CWE-');
  const [manualAsset, setManualAsset] = useState('');
  const [manualDesc, setManualDesc] = useState('');
  const [manualRem, setManualRem] = useState('');
  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | 'All'>('All');

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSavedMsg(null);
    if (input.trim().length < 10) {
      setError('Paste at least 10 characters of code, HTTP traffic, or notes to analyze.');
      return;
    }

    setAnalyzing(true);
    try {
      const res = await fetch('/api/ai/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          input: input.trim(),
          contextType,
          engagementScope: activeEngagement?.targetScope || '',
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Analysis request failed.');
      }
      setAnalysis(data.analysis as AiAnalysisResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to analyze artifact.');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleSaveAnalysis = async () => {
    if (!analysis || !activeEngagement) return;
    setSaving(true);
    setError(null);
    try {
      const description = [
        analysis.summary,
        '',
        `Impact: ${analysis.impact}`,
        '',
        'Safe Verification:',
        ...analysis.verificationSteps.map((s, i) => `${i + 1}. ${s}`),
      ].join('\n');

      await createFinding({
        engagementId: activeEngagement.id,
        title: analysis.title,
        severity: analysis.severity,
        cvssScore: analysis.cvssScore,
        cweId: analysis.cweId,
        affectedAsset: affectedAsset.trim() || activeEngagement.targetScope.split(',')[0].trim(),
        description,
        remediation: analysis.remediation,
        status: 'Open',
        source: 'AI Analyzer',
      });
      setSavedMsg(`Saved "${analysis.title}" to ${activeEngagement.projectName}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save finding.');
    } finally {
      setSaving(false);
    }
  };

  const handleManualSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeEngagement) return;
    setError(null);
    setSaving(true);
    try {
      await createFinding({
        engagementId: activeEngagement.id,
        title: manualTitle,
        severity: manualSeverity,
        cvssScore: parseFloat(manualCvss) || 0,
        cweId: manualCwe,
        affectedAsset: manualAsset,
        description: manualDesc,
        remediation: manualRem,
        status: 'Open',
        source: 'Manual',
      });
      setManualTitle('');
      setManualDesc('');
      setManualRem('');
      setManualAsset('');
      setManualCwe('CWE-');
      setShowManualForm(false);
      setSavedMsg('Manual finding recorded.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to record manual finding.');
    } finally {
      setSaving(false);
    }
  };

  const scopedFindings = useMemo(() => {
    const base = activeEngagement
      ? findings.filter((f) => f.engagementId === activeEngagement.id)
      : findings;
    if (severityFilter === 'All') return base;
    return base.filter((f) => f.severity === severityFilter);
  }, [findings, activeEngagement, severityFilter]);

  const copySecure = () => {
    if (!analysis?.secureExample) return;
    navigator.clipboard.writeText(analysis.secureExample);
    setCopiedSecure(true);
    setTimeout(() => setCopiedSecure(false), 1800);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">AI Vuln Analyzer</h1>
          <p className="text-sm text-slate-400 mt-1">
            Structured security review for source code, HTTP exchanges, and infrastructure configs.
          </p>
        </div>
        <div className="flex items-center gap-2.5 shrink-0">
          {activeEngagement ? (
            <button
              type="button"
              onClick={() => setShowManualForm((prev) => !prev)}
              className="inline-flex items-center gap-2 rounded-md border border-slate-700 bg-[#0f1623] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-slate-500 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              {showManualForm ? 'Hide Manual Form' : 'Log Manual Finding'}
            </button>
          ) : (
            <button
              type="button"
              onClick={onQuickCreateEngagement}
              className="inline-flex items-center gap-2 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-xs font-medium text-emerald-400 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              Create Engagement
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {error}
        </div>
      )}
      {savedMsg && (
        <div className="rounded border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300">
          {savedMsg}
        </div>
      )}

      {/* Split Panel Analyzer */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <form
          onSubmit={handleAnalyze}
          className="lg:col-span-6 rounded-lg border border-slate-800 bg-[#0f1623] p-5 flex flex-col gap-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-100">Artifact Input</h2>
            <button
              type="button"
              onClick={() => {
                setContextType('Source Code');
                setInput(SAMPLE_SNIPPET);
                setAffectedAsset('api.example.com/api/invoices/:id');
              }}
              className="text-xs font-mono text-emerald-400 hover:text-emerald-300 cursor-pointer"
            >
              Load Sample Snippet
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Artifact Type</label>
              <select
                value={contextType}
                onChange={(e) => setContextType(e.target.value as (typeof CONTEXT_TYPES)[number])}
                className="w-full rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs text-slate-100 focus:border-emerald-500"
              >
                {CONTEXT_TYPES.map((ct) => (
                  <option key={ct} value={ct}>
                    {ct}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Affected Asset (optional)</label>
              <input
                type="text"
                value={affectedAsset}
                onChange={(e) => setAffectedAsset(e.target.value)}
                placeholder="api.example.com/v1/users"
                className="w-full rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500"
              />
            </div>
          </div>

          <div className="flex-1 flex flex-col">
            <label className="block text-xs text-slate-400 mb-1.5">
              Paste Code, HTTP Traffic, or Config
            </label>
            <textarea
              value={input}
              onChange={(e) => setInput(e.target.value)}
              rows={11}
              maxLength={16000}
              placeholder="Paste authorized source code, API response headers, Terraform/Kubernetes YAML, or field notes..."
              className="w-full flex-1 rounded-md border border-slate-700 bg-[#0a0e17] p-3 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-emerald-500 leading-relaxed"
            />
          </div>

          <div className="flex items-center justify-between gap-3 pt-1">
            <span className="font-mono text-[11px] text-slate-500 tabular-nums">
              {input.length} / 16000 chars
            </span>
            <button
              type="submit"
              disabled={analyzing}
              className="inline-flex items-center gap-2 rounded-md bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-60 transition-colors cursor-pointer"
            >
              {analyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  Analyzing...
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5" />
                  Analyze Artifact
                </>
              )}
            </button>
          </div>
        </form>

        {/* Output Panel */}
        <section className="lg:col-span-6 rounded-lg border border-slate-800 bg-[#0f1623] p-5 flex flex-col">
          <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <h2 className="text-sm font-semibold text-slate-100">Assessment Output</h2>
            {analysis && (
              <button
                type="button"
                onClick={handleSaveAnalysis}
                disabled={!activeEngagement || saving}
                title={
                  activeEngagement
                    ? `Save finding to ${activeEngagement.projectName}`
                    : 'Select an engagement first'
                }
                className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-400 hover:bg-emerald-500/20 disabled:opacity-45 cursor-pointer"
              >
                <Save className="h-3.5 w-3.5" />
                {saving ? 'Saving...' : 'Save as Finding'}
              </button>
            )}
          </div>

          {!analysis ? (
            <div className="flex-1 min-h-[260px] flex flex-col items-center justify-center text-center px-6">
              <p className="text-sm font-medium text-slate-300">Ready for review</p>
              <p className="text-xs text-slate-500 mt-1 max-w-sm leading-relaxed">
                Submit code, HTTP responses, or configuration files to receive CWE classification,
                CVSS estimate, safe verification guidance, and a hardened remediation snippet.
              </p>
            </div>
          ) : (
            <div className="pt-4 space-y-4 overflow-y-auto max-h-[520px] pr-1">
              <div>
                <h3 className="text-base font-semibold text-slate-50">{analysis.title}</h3>
                <div className="flex flex-wrap items-center gap-2 mt-1.5 text-xs font-mono">
                  <span className={`font-semibold ${SEVERITY_TEXT[analysis.severity]}`}>
                    {analysis.severity}
                  </span>
                  <span className="text-slate-600">·</span>
                  <span className="text-slate-300 tabular-nums">
                    CVSS {analysis.cvssScore.toFixed(1)}
                  </span>
                  <span className="text-slate-600">·</span>
                  <span className="text-slate-300">{analysis.cweId}</span>
                </div>
              </div>

              <div className="pt-3 border-t border-slate-800/80">
                <h4 className="text-xs font-semibold text-slate-300 mb-1">Summary</h4>
                <p className="text-xs text-slate-400 leading-relaxed">{analysis.summary}</p>
              </div>

              <div>
                <h4 className="text-xs font-semibold text-slate-300 mb-1">Impact</h4>
                <p className="text-xs text-slate-400 leading-relaxed">{analysis.impact}</p>
              </div>

              <div>
                <h4 className="text-xs font-semibold text-slate-300 mb-1.5">
                  Safe Verification Steps
                </h4>
                <ol className="list-decimal list-inside space-y-1 text-xs text-slate-400 leading-relaxed">
                  {analysis.verificationSteps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
              </div>

              <div>
                <h4 className="text-xs font-semibold text-slate-300 mb-1">Remediation</h4>
                <p className="text-xs text-slate-400 leading-relaxed">{analysis.remediation}</p>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <h4 className="text-xs font-semibold text-slate-300">Hardened Example</h4>
                  <button
                    type="button"
                    onClick={copySecure}
                    className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-400 hover:text-emerald-300 cursor-pointer"
                  >
                    {copiedSecure ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                    {copiedSecure ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="rounded-md border border-slate-800 bg-[#0a0e17] p-3 font-mono text-[11px] text-emerald-300/95 overflow-x-auto leading-relaxed">
                  {analysis.secureExample}
                </pre>
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Optional Manual Finding Form */}
      {showManualForm && activeEngagement && (
        <form
          onSubmit={handleManualSubmit}
          className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-4"
        >
          <h2 className="text-sm font-semibold text-slate-100">
            Log Manual Finding under {activeEngagement.projectName}
          </h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <input
              type="text"
              required
              value={manualTitle}
              onChange={(e) => setManualTitle(e.target.value)}
              placeholder="Finding title"
              className="lg:col-span-2 rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs text-slate-100"
            />
            <select
              value={manualSeverity}
              onChange={(e) => setManualSeverity(e.target.value as SeverityLevel)}
              className="rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs text-slate-100"
            >
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Info">Info</option>
            </select>
            <input
              type="number"
              step="0.1"
              min="0"
              max="10"
              value={manualCvss}
              onChange={(e) => setManualCvss(e.target.value)}
              placeholder="CVSS"
              className="rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 font-mono text-xs text-slate-100"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <input
              type="text"
              value={manualCwe}
              onChange={(e) => setManualCwe(e.target.value)}
              placeholder="CWE-79"
              className="rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 font-mono text-xs text-slate-100"
            />
            <input
              type="text"
              value={manualAsset}
              onChange={(e) => setManualAsset(e.target.value)}
              placeholder="Affected endpoint or host"
              className="rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 font-mono text-xs text-slate-100"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <textarea
              required
              rows={3}
              value={manualDesc}
              onChange={(e) => setManualDesc(e.target.value)}
              placeholder="Technical description and impact..."
              className="rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs text-slate-100"
            />
            <textarea
              rows={3}
              value={manualRem}
              onChange={(e) => setManualRem(e.target.value)}
              placeholder="Recommended remediation..."
              className="rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs text-slate-100"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowManualForm(false)}
              className="rounded-md border border-slate-700 px-3.5 py-1.5 text-xs text-slate-300 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-md bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
            >
              Save Finding
            </button>
          </div>
        </form>
      )}

      {/* Findings Registry */}
      <section className="rounded-lg border border-slate-800 bg-[#0f1623] overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Findings Registry</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              {activeEngagement
                ? `Scoped to ${activeEngagement.projectName}`
                : 'Showing findings across all engagements'}
            </p>
          </div>
          <div className="flex items-center gap-1 p-1 rounded border border-slate-800 bg-[#0a0e17] overflow-x-auto">
            {(['All', 'Critical', 'High', 'Medium', 'Low', 'Info'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`px-2.5 py-1 text-[11px] font-medium rounded whitespace-nowrap shrink-0 cursor-pointer ${
                  severityFilter === sev
                    ? 'bg-emerald-500/15 text-emerald-400'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>
        </div>

        {scopedFindings.length === 0 ? (
          <div className="py-12 px-6 text-center text-xs text-slate-500">
            No findings recorded matching the current scope and severity filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400">
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4">Finding</th>
                  <th className="py-3 px-4 text-right">CVSS</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Logged</th>
                  <th className="py-3 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-xs">
                {scopedFindings.map((f) => (
                  <tr key={f.id} className="hover:bg-slate-800/30">
                    <td className="py-3 px-4 align-top whitespace-nowrap font-mono font-semibold">
                      <span className={SEVERITY_TEXT[f.severity]}>{f.severity}</span>
                    </td>
                    <td className="py-3 px-4 align-top">
                      <div className="font-medium text-slate-100">{f.title}</div>
                      <div className="font-mono text-[11px] text-slate-400 mt-0.5 flex flex-wrap gap-x-2">
                        {f.cweId && <span>{f.cweId}</span>}
                        {f.affectedAsset && <span>· {f.affectedAsset}</span>}
                        <span>· {f.source}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4 align-top text-right font-mono text-slate-300 tabular-nums whitespace-nowrap">
                      {f.cvssScore.toFixed(1)}
                    </td>
                    <td className="py-3 px-4 align-top whitespace-nowrap">
                      <select
                        value={f.status}
                        onChange={(e) =>
                          updateFindingStatus(
                            f.id,
                            f.engagementId,
                            f.title,
                            e.target.value as FindingStatus,
                          )
                        }
                        className="rounded border border-slate-700 bg-[#0a0e17] px-2 py-1 text-[11px] text-slate-200"
                      >
                        <option value="Open">Open</option>
                        <option value="Confirmed">Confirmed</option>
                        <option value="Remediated">Remediated</option>
                        <option value="Accepted">Accepted</option>
                      </select>
                    </td>
                    <td className="py-3 px-4 align-top font-mono text-slate-400 whitespace-nowrap tabular-nums">
                      {formatShortDate(f.createdAt)}
                    </td>
                    <td className="py-3 px-4 align-top text-right">
                      <button
                        type="button"
                        onClick={() => deleteFinding(f.id, f.engagementId, f.title)}
                        className="p-1 text-slate-500 hover:text-red-400 cursor-pointer"
                        title="Delete finding"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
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

import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Sparkles,
  Loader2,
  Plus,
  Trash2,
  Copy,
  Check,
  Upload,
  FileText,
  X,
  ChevronDown,
  ChevronRight,
  BookmarkPlus,
} from 'lucide-react';
import {
  AiAnalysisMode,
  AiAnalysisResult,
  AiFindingItem,
  AnalyzerPrefill,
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
  prefill?: AnalyzerPrefill | null;
  onClearPrefill?: () => void;
}

const ANALYSIS_MODES: AiAnalysisMode[] = [
  'Network Scan Triage',
  'Web App / HTTP Analysis',
  'Secure Code Review',
];

const SEVERITY_ORDER: SeverityLevel[] = ['Critical', 'High', 'Medium', 'Low', 'Info'];

const SEVERITY_BADGE: Record<SeverityLevel, string> = {
  Critical: 'bg-red-500/15 text-red-400 border-red-500/35',
  High: 'bg-amber-500/15 text-amber-400 border-amber-500/35',
  Medium: 'bg-yellow-500/15 text-yellow-300 border-yellow-500/30',
  Low: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  Info: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
};

const SEVERITY_TEXT: Record<SeverityLevel, string> = {
  Critical: 'text-red-400',
  High: 'text-amber-400',
  Medium: 'text-yellow-400',
  Low: 'text-emerald-400',
  Info: 'text-slate-400',
};

const SAMPLE_INPUTS: Record<AiAnalysisMode, string> = {
  'Network Scan Triage': `Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for staging.example.com (203.0.113.42)
PORT     STATE SERVICE     VERSION
22/tcp   open  ssh         OpenSSH 7.4 (protocol 2.0)
80/tcp   open  http        Apache httpd 2.4.29 ((Ubuntu))
443/tcp  open  ssl/http    nginx 1.18.0
3306/tcp open  mysql       MySQL 5.7.32
6379/tcp open  redis       Redis key-value store 6.0.9 (protected-mode no)`,
  'Web App / HTTP Analysis': `- Nikto v2.5.0
+ Target IP:          203.0.113.42
+ Target Hostname:    portal.example.com
+ Server: Apache/2.4.49 (Unix)
+ /: The anti-clickjacking X-Frame-Options header is not present.
+ /: Uncommon header 'x-powered-by' found, with contents: PHP/7.4.12.
+ /admin/: Directory indexing found.
+ /.env: Accessible environment configuration file returned HTTP 200.
+ /: Cookie PHPSESSID created without the HttpOnly or Secure flags.`,
  'Secure Code Review': `app.get('/api/invoices/:id', async (req, res) => {
  const sql = "SELECT * FROM invoices WHERE id = '" + req.params.id + "'";
  const rows = await db.query(sql);
  res.json(rows[0]);
});

app.get('/api/export', (req, res) => {
  const filePath = path.join('/exports', req.query.file);
  res.sendFile(filePath);
});`,
};

const ALLOWED_EXTENSIONS = ['.txt', '.xml', '.json'];
const MAX_UPLOAD_BYTES = 200 * 1024;
const MAX_INPUT_CHARS = 60000;

export const AiAnalyzerView: React.FC<AiAnalyzerViewProps> = ({
  activeEngagement,
  findings,
  onQuickCreateEngagement,
  prefill,
  onClearPrefill,
}) => {
  const [mode, setMode] = useState<AiAnalysisMode>('Network Scan Triage');
  const [input, setInput] = useState('');
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [truncatedNotice, setTruncatedNotice] = useState(false);

  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<AiAnalysisResult | null>(null);
  const [expandedCards, setExpandedCards] = useState<Record<number, boolean>>({});
  const [loggedIndices, setLoggedIndices] = useState<Record<number, boolean>>({});
  const [loggingIndex, setLoggingIndex] = useState<number | null>(null);
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!prefill) return;
    setMode(prefill.mode);
    const trimmed = prefill.input.slice(0, MAX_INPUT_CHARS);
    setInput(trimmed);
    setTruncatedNotice(prefill.input.length > MAX_INPUT_CHARS);
    setUploadedFileName(prefill.fileName || 'repeater-exchange.txt');
    setError(null);
    setAnalysis(null);
    setExpandedCards({});
    setLoggedIndices({});
    setSavedMsg('Loaded HTTP request/response from HTTP Repeater. Click Analyze to scan for flaws.');
    onClearPrefill?.();
  }, [prefill, onClearPrefill]);

  // Manual finding toggle
  const [showManualForm, setShowManualForm] = useState(false);
  const [manualTitle, setManualTitle] = useState('');
  const [manualSeverity, setManualSeverity] = useState<SeverityLevel>('Medium');
  const [manualCvss, setManualCvss] = useState('5.5');
  const [manualCwe, setManualCwe] = useState('CWE-');
  const [manualAsset, setManualAsset] = useState('');
  const [manualDesc, setManualDesc] = useState('');
  const [manualRem, setManualRem] = useState('');
  const [savingManual, setSavingManual] = useState(false);
  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | 'All'>('All');

  const processLogFile = async (file: File) => {
    setError(null);
    setTruncatedNotice(false);
    const lowerName = file.name.toLowerCase();
    const hasValidExt = ALLOWED_EXTENSIONS.some((ext) => lowerName.endsWith(ext));
    if (!hasValidExt) {
      setError('Only .txt, .xml, and .json log files are supported.');
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      setError('File exceeds the 200 KB upload limit. Please trim the log to relevant sections.');
      return;
    }
    try {
      const content = await file.text();
      if (!content.trim()) {
        setError('The uploaded file appears to be empty.');
        return;
      }
      if (content.length > MAX_INPUT_CHARS) {
        setInput(content.slice(0, MAX_INPUT_CHARS));
        setTruncatedNotice(true);
      } else {
        setInput(content);
      }
      setUploadedFileName(file.name);
    } catch {
      setError('Unable to read the selected file.');
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void processLogFile(file);
    e.target.value = '';
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void processLogFile(file);
  };

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSavedMsg(null);
    if (input.trim().length < 10) {
      setError('Paste at least 10 characters of scan output, HTTP traffic, or code to analyze.');
      return;
    }

    setAnalyzing(true);
    setAnalysis(null);
    setExpandedCards({});
    setLoggedIndices({});

    try {
      const res = await fetch('/api/ai/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          input: input.trim(),
          mode,
          engagementScope: activeEngagement?.targetScope || '',
          fileName: uploadedFileName || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Analysis request failed.');
      }
      const parsed = data.analysis as AiAnalysisResult;
      const ordered = [...(parsed.findings || [])].sort(
        (a, b) =>
          SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
          b.cvssScore - a.cvssScore,
      );
      setAnalysis({
        summary: parsed.summary || '',
        findings: ordered,
      });
      if (ordered.length > 0) {
        setExpandedCards({ 0: true });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to analyze artifact.');
    } finally {
      setAnalyzing(false);
    }
  };

  const toggleCard = (idx: number) => {
    setExpandedCards((prev) => ({ ...prev, [idx]: !prev[idx] }));
  };

  const handleLogFinding = async (item: AiFindingItem, idx: number) => {
    if (!activeEngagement || loggedIndices[idx]) return;
    setLoggingIndex(idx);
    setError(null);
    try {
      const description = [
        item.frameworkMapping ? `Mapping: ${item.frameworkMapping}` : '',
        '',
        item.technicalDescription,
        '',
        'Proof-of-Concept / Verification Steps:',
        ...item.verificationSteps.map((s, i) => `${i + 1}. ${s}`),
      ]
        .filter((line, i, arr) => !(line === '' && arr[i - 1] === ''))
        .join('\n')
        .trim();

      await createFinding({
        engagementId: activeEngagement.id,
        title: item.title,
        severity: item.severity,
        cvssScore: item.cvssScore,
        cweId: item.cweId || '',
        affectedAsset:
          item.affectedAsset || activeEngagement.targetScope.split(',')[0].trim(),
        description,
        remediation: item.remediation,
        status: 'Open',
        source: 'AI Analyzer',
      });

      setLoggedIndices((prev) => ({ ...prev, [idx]: true }));
      setSavedMsg(`Logged "${item.title}" to ${activeEngagement.projectName}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not log finding to Firestore.');
    } finally {
      setLoggingIndex(null);
    }
  };

  const handleCopyExample = (idx: number, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedIndex(idx);
    setTimeout(() => setCopiedIndex(null), 1600);
  };

  const handleManualSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeEngagement) return;
    setError(null);
    setSavingManual(true);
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
      setSavingManual(false);
    }
  };

  const scopedFindings = useMemo(() => {
    const base = activeEngagement
      ? findings.filter((f) => f.engagementId === activeEngagement.id)
      : findings;
    if (severityFilter === 'All') return base;
    return base.filter((f) => f.severity === severityFilter);
  }, [findings, activeEngagement, severityFilter]);

  const resultCounts = useMemo(() => {
    const map: Record<SeverityLevel, number> = {
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
      Info: 0,
    };
    if (analysis) {
      for (const f of analysis.findings) {
        map[f.severity] = (map[f.severity] || 0) + 1;
      }
    }
    return map;
  }, [analysis]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">AI Vuln Analyzer</h1>
          <p className="text-sm text-slate-400 mt-1">
            Triage Nmap, Nikto, HTTP traffic, or source code into structured findings mapped to
            OWASP Top 10 and MITRE ATT&amp;CK.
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

      {/* Input Workspace */}
      <form
        onSubmit={handleAnalyze}
        className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-4"
      >
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
          <div className="flex-1 max-w-sm">
            <label className="block text-xs font-medium text-slate-300 mb-1.5">
              Analysis Mode
            </label>
            <select
              value={mode}
              onChange={(e) => setMode(e.target.value as AiAnalysisMode)}
              className="w-full rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-sm text-slate-100 focus:border-emerald-500"
            >
              {ANALYSIS_MODES.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setInput(SAMPLE_INPUTS[mode]);
                setUploadedFileName(null);
                setTruncatedNotice(false);
                setError(null);
              }}
              className="rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs font-mono text-emerald-400 hover:border-emerald-500/40 whitespace-nowrap cursor-pointer"
            >
              Load Sample Output
            </button>

            <input
              ref={fileInputRef}
              type="file"
              accept=".txt,.xml,.json,text/plain,text/xml,application/json"
              onChange={handleFileChange}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs font-medium text-slate-200 hover:border-slate-500 whitespace-nowrap cursor-pointer"
            >
              <Upload className="h-3.5 w-3.5 text-slate-400" />
              Upload .txt / .xml / .json
            </button>
          </div>
        </div>

        {/* Dropzone + Raw Input Textarea */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={handleDrop}
          className={`relative rounded-md transition-colors ${
            dragActive ? 'ring-2 ring-emerald-500/60 bg-emerald-500/5' : ''
          }`}
        >
          {uploadedFileName && (
            <div className="flex items-center justify-between gap-2 px-3 py-2 mb-2 rounded border border-slate-700 bg-[#0a0e17] text-xs font-mono">
              <div className="flex items-center gap-2 text-emerald-400 min-w-0">
                <FileText className="h-3.5 w-3.5 shrink-0" />
                <span className="truncate">{uploadedFileName}</span>
                {truncatedNotice && (
                  <span className="text-amber-400 shrink-0">(trimmed to 60,000 chars)</span>
                )}
              </div>
              <button
                type="button"
                onClick={() => {
                  setUploadedFileName(null);
                  setTruncatedNotice(false);
                }}
                className="text-slate-400 hover:text-slate-100 cursor-pointer"
                aria-label="Clear uploaded file name"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          <textarea
            value={input}
            onChange={(e) => {
              setInput(e.target.value);
              if (e.target.value.length <= MAX_INPUT_CHARS) setTruncatedNotice(false);
            }}
            rows={10}
            maxLength={MAX_INPUT_CHARS}
            placeholder="Paste raw Nmap scan output, Nikto results, HTTP request/response, or source code—or drag and drop a .txt, .xml, or .json log file here..."
            className="w-full rounded-md border border-slate-700 bg-[#0a0e17] p-3.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-emerald-500 leading-relaxed"
          />
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="font-mono text-[11px] text-slate-500 tabular-nums">
            {input.length.toLocaleString()} / {MAX_INPUT_CHARS.toLocaleString()} chars · Max upload 200 KB
          </div>
          <button
            type="submit"
            disabled={analyzing}
            className="inline-flex items-center justify-center gap-2 rounded-md bg-emerald-500 px-5 py-2.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {analyzing ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Analyzing with Gemini...
              </>
            ) : (
              <>
                <Sparkles className="h-4 w-4" />
                Analyze Artifact
              </>
            )}
          </button>
        </div>
      </form>

      {/* Interactive Findings Results */}
      {analysis && (
        <section className="space-y-4">
          <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-emerald-400">
                <span>Triage Complete</span>
                <span className="text-slate-600">·</span>
                <span className="text-slate-300">{mode}</span>
                <span className="text-slate-600">·</span>
                <span className="text-slate-200 tabular-nums">
                  {analysis.findings.length} finding(s)
                </span>
              </div>
              <p className="text-sm text-slate-300 leading-relaxed max-w-3xl">
                {analysis.summary}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs font-mono shrink-0">
              {SEVERITY_ORDER.filter((s) => resultCounts[s] > 0).map((sev) => (
                <span key={sev} className={`tabular-nums ${SEVERITY_TEXT[sev]}`}>
                  {sev}: {resultCounts[sev]}
                </span>
              ))}
            </div>
          </div>

          {analysis.findings.length === 0 ? (
            <div className="rounded-lg border border-slate-800 bg-[#0f1623] py-10 text-center text-sm text-slate-400">
              No actionable vulnerabilities were identified in the submitted artifact.
            </div>
          ) : (
            <div className="space-y-3">
              {analysis.findings.map((item, idx) => {
                const isExpanded = Boolean(expandedCards[idx]);
                const isLogged = Boolean(loggedIndices[idx]);
                const isLogging = loggingIndex === idx;

                return (
                  <article
                    key={`${item.title}-${idx}`}
                    className="rounded-lg border border-slate-800 bg-[#0f1623] overflow-hidden"
                  >
                    {/* Card Header */}
                    <div className="px-5 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                      <button
                        type="button"
                        onClick={() => toggleCard(idx)}
                        className="flex items-start gap-3 text-left flex-1 min-w-0 cursor-pointer"
                        aria-expanded={isExpanded}
                      >
                        {isExpanded ? (
                          <ChevronDown className="h-4 w-4 text-slate-400 shrink-0 mt-1" />
                        ) : (
                          <ChevronRight className="h-4 w-4 text-slate-400 shrink-0 mt-1" />
                        )}
                        <div className="min-w-0 space-y-1.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`inline-flex items-center px-2 py-0.5 text-[11px] font-mono font-semibold rounded border ${SEVERITY_BADGE[item.severity]}`}
                            >
                              {item.severity}
                            </span>
                            <h3 className="text-sm sm:text-base font-semibold text-slate-100">
                              {item.title}
                            </h3>
                          </div>
                          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs font-mono text-slate-400">
                            <span className="tabular-nums text-slate-200">
                              CVSS {item.cvssScore.toFixed(1)}
                            </span>
                            {item.frameworkMapping && (
                              <>
                                <span className="text-slate-600">·</span>
                                <span className="text-emerald-400/90">{item.frameworkMapping}</span>
                              </>
                            )}
                            {item.cweId && (
                              <>
                                <span className="text-slate-600">·</span>
                                <span>{item.cweId}</span>
                              </>
                            )}
                            {item.affectedAsset && (
                              <>
                                <span className="text-slate-600">·</span>
                                <span className="truncate max-w-xs">{item.affectedAsset}</span>
                              </>
                            )}
                          </div>
                        </div>
                      </button>

                      <button
                        type="button"
                        onClick={() => handleLogFinding(item, idx)}
                        disabled={!activeEngagement || isLogged || isLogging}
                        title={
                          !activeEngagement
                            ? 'Select an engagement first'
                            : isLogged
                              ? 'Already saved to Firestore'
                              : `Save to ${activeEngagement.projectName}`
                        }
                        className={`inline-flex items-center justify-center gap-1.5 rounded-md px-3.5 py-2 text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer self-start lg:self-center ${
                          isLogged
                            ? 'border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 cursor-default'
                            : 'border border-emerald-500/40 bg-emerald-500/10 text-emerald-400 hover:bg-emerald-500/20 disabled:opacity-45 disabled:cursor-not-allowed'
                        }`}
                      >
                        {isLogging ? (
                          <>
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            Logging...
                          </>
                        ) : isLogged ? (
                          <>
                            <Check className="h-3.5 w-3.5" />
                            Logged
                          </>
                        ) : (
                          <>
                            <BookmarkPlus className="h-3.5 w-3.5" />
                            Log as Finding
                          </>
                        )}
                      </button>
                    </div>

                    {/* Expanded Details */}
                    {isExpanded && (
                      <div className="px-5 pb-5 pt-4 border-t border-slate-800/80 space-y-5 pl-5 sm:pl-12">
                        <div>
                          <h4 className="text-xs font-semibold text-slate-300 mb-1.5">
                            Technical Description
                          </h4>
                          <p className="text-xs text-slate-300 leading-relaxed whitespace-pre-line">
                            {item.technicalDescription}
                          </p>
                        </div>

                        <div>
                          <h4 className="text-xs font-semibold text-slate-300 mb-1.5">
                            Proof-of-Concept / Verification Steps
                          </h4>
                          <ol className="list-decimal list-inside space-y-1.5 text-xs text-slate-300 leading-relaxed">
                            {item.verificationSteps.map((step, sIdx) => (
                              <li key={sIdx}>{step}</li>
                            ))}
                          </ol>
                        </div>

                        <div>
                          <h4 className="text-xs font-semibold text-slate-300 mb-1.5">
                            Remediation Guidance
                          </h4>
                          <p className="text-xs text-slate-300 leading-relaxed">
                            {item.remediation}
                          </p>
                        </div>

                        {item.secureExample && (
                          <div>
                            <div className="flex items-center justify-between mb-1.5">
                              <h4 className="text-xs font-semibold text-slate-300">
                                Hardened Configuration / Code Example
                              </h4>
                              <button
                                type="button"
                                onClick={() => handleCopyExample(idx, item.secureExample)}
                                className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-400 hover:text-emerald-300 cursor-pointer"
                              >
                                {copiedIndex === idx ? (
                                  <Check className="h-3 w-3" />
                                ) : (
                                  <Copy className="h-3 w-3" />
                                )}
                                {copiedIndex === idx ? 'Copied' : 'Copy'}
                              </button>
                            </div>
                            <pre className="rounded-md border border-slate-800 bg-[#0a0e17] p-3.5 font-mono text-[11px] text-emerald-300/95 overflow-x-auto leading-relaxed">
                              {item.secureExample}
                            </pre>
                          </div>
                        )}
                      </div>
                    )}
                  </article>
                );
              })}
            </div>
          )}
        </section>
      )}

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
              disabled={savingManual}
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

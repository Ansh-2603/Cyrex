import React, { useMemo, useState } from 'react';
import {
  ArrowLeftRight,
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  GitCompare,
  Loader2,
  Plus,
  Send,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import {
  AnalyzerPrefill,
  Engagement,
  RepeaterHeaderRow,
  RepeaterHistoryEntry,
  RepeaterMethod,
  RepeaterResponse,
  extractDomainFromScope,
} from '../../types';

interface HttpRepeaterViewProps {
  activeEngagement: Engagement | null;
  onSendToAnalyzer: (prefill: AnalyzerPrefill) => void;
}

const HTTP_METHODS: RepeaterMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];

const METHOD_COLOR: Record<RepeaterMethod, string> = {
  GET: 'text-emerald-400',
  POST: 'text-amber-400',
  PUT: 'text-sky-400',
  PATCH: 'text-violet-400',
  DELETE: 'text-red-400',
  OPTIONS: 'text-slate-300',
};

const METHOD_BADGE: Record<RepeaterMethod, string> = {
  GET: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  POST: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
  PUT: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
  PATCH: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
  DELETE: 'bg-red-500/15 text-red-400 border-red-500/30',
  OPTIONS: 'bg-slate-700/40 text-slate-300 border-slate-600/50',
};

function statusBadgeClasses(status: number): string {
  if (status >= 200 && status < 300) {
    return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
  }
  if (status >= 300 && status < 400) {
    return 'bg-sky-500/15 text-sky-300 border-sky-500/40';
  }
  if (status >= 400 && status < 500) {
    return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
  }
  return 'bg-red-500/15 text-red-300 border-red-500/40';
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function makeRowId(): string {
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
}

function buildRawHttpExchange(
  method: RepeaterMethod,
  url: string,
  headers: RepeaterHeaderRow[],
  body: string,
  response: RepeaterResponse,
): string {
  let host = url;
  let path = '/';
  try {
    const parsed = new URL(url.startsWith('http') ? url : `https://${url}`);
    host = parsed.host;
    path = `${parsed.pathname || '/'}${parsed.search || ''}`;
  } catch {
    // fallback to raw URL
  }

  const reqLines = [`${method} ${path} HTTP/1.1`, `Host: ${host}`];
  for (const h of headers) {
    if (h.enabled && h.key.trim()) {
      reqLines.push(`${h.key.trim()}: ${h.value.trim()}`);
    }
  }
  const hasBody = body.trim().length > 0 && method !== 'GET' && method !== 'OPTIONS';
  const reqSection = hasBody
    ? `${reqLines.join('\n')}\n\n${body.trim()}`
    : reqLines.join('\n');

  const resBodyPreview = response.body.slice(0, 12000);
  const resSection = `${response.rawHeaders}\n\n${resBodyPreview}${response.body.length > 12000 ? '\n\n[...response body truncated for AI triage...]' : ''}`;

  return `=== HTTP REQUEST ===\n${reqSection}\n\n=== HTTP RESPONSE (${response.latencyMs} ms, ${response.sizeBytes} bytes, IP ${response.resolvedIp}) ===\n${resSection}`;
}

export const HttpRepeaterView: React.FC<HttpRepeaterViewProps> = ({
  activeEngagement,
  onSendToAnalyzer,
}) => {
  const defaultDomain = activeEngagement ? extractDomainFromScope(activeEngagement.targetScope) : '';

  const [method, setMethod] = useState<RepeaterMethod>('GET');
  const [url, setUrl] = useState<string>(defaultDomain ? `https://${defaultDomain}/` : 'https://example.com/');
  const [headers, setHeaders] = useState<RepeaterHeaderRow[]>([
    { id: makeRowId(), key: 'Accept', value: 'application/json, text/html;q=0.9, */*;q=0.8', enabled: true },
    { id: makeRowId(), key: 'User-Agent', value: 'Cyrex-HTTP-Repeater/1.0', enabled: true },
  ]);
  const [body, setBody] = useState<string>('');
  const [reqTab, setReqTab] = useState<'headers' | 'body'>('headers');

  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [response, setResponse] = useState<RepeaterResponse | null>(null);
  const [resTab, setResTab] = useState<'body' | 'headers'>('body');
  const [rawMode, setRawMode] = useState(false);
  const [copied, setCopied] = useState(false);
  const [jsonFormatError, setJsonFormatError] = useState<string | null>(null);

  // Session-only history drawer
  const [history, setHistory] = useState<RepeaterHistoryEntry[]>([]);
  const [drawerOpen, setDrawerOpen] = useState(true);
  const [compareEntry, setCompareEntry] = useState<RepeaterHistoryEntry | null>(null);
  const [activeHistoryId, setActiveHistoryId] = useState<string | null>(null);

  const enabledHeaderCount = useMemo(
    () => headers.filter((h) => h.enabled && h.key.trim()).length,
    [headers],
  );

  const handleAddHeader = () => {
    setHeaders((prev) => [...prev, { id: makeRowId(), key: '', value: '', enabled: true }]);
  };

  const handleUpdateHeader = (
    id: string,
    patch: Partial<Pick<RepeaterHeaderRow, 'key' | 'value' | 'enabled'>>,
  ) => {
    setHeaders((prev) => prev.map((row) => (row.id === id ? { ...row, ...patch } : row)));
  };

  const handleRemoveHeader = (id: string) => {
    setHeaders((prev) => prev.filter((row) => row.id !== id));
  };

  const handleFormatBodyJson = () => {
    setJsonFormatError(null);
    if (!body.trim()) return;
    try {
      setBody(JSON.stringify(JSON.parse(body), null, 2));
    } catch {
      setJsonFormatError('Request body is not valid JSON.');
    }
  };

  const applyPreset = (preset: 'example' | 'httpbin-get' | 'httpbin-post') => {
    setError(null);
    setJsonFormatError(null);
    if (preset === 'example') {
      setMethod('GET');
      setUrl('https://example.com/');
      setBody('');
      setReqTab('headers');
    } else if (preset === 'httpbin-get') {
      setMethod('GET');
      setUrl('https://httpbin.org/get?probe=cyrex');
      setBody('');
      setReqTab('headers');
    } else {
      setMethod('POST');
      setUrl('https://httpbin.org/post');
      setBody(JSON.stringify({ check: 'authorized-qa', source: 'cyrex-repeater' }, null, 2));
      setHeaders((prev) => {
        const hasCt = prev.some((h) => h.key.toLowerCase() === 'content-type');
        if (hasCt) {
          return prev.map((h) =>
            h.key.toLowerCase() === 'content-type'
              ? { ...h, value: 'application/json', enabled: true }
              : h,
          );
        }
        return [...prev, { id: makeRowId(), key: 'Content-Type', value: 'application/json', enabled: true }];
      });
      setReqTab('body');
    }
  };

  const handleSend = async (e?: React.FormEvent) => {
    e?.preventDefault();
    const targetUrl = url.trim();
    if (!targetUrl) {
      setError('Enter a target URL (e.g. https://example.com/).');
      return;
    }

    setSending(true);
    setError(null);
    try {
      const payloadHeaders = headers
        .filter((h) => h.enabled && h.key.trim())
        .map((h) => ({ key: h.key.trim(), value: h.value }));

      const res = await fetch('/api/repeater/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          method,
          url: targetUrl,
          headers: payloadHeaders,
          body: method !== 'GET' && method !== 'OPTIONS' ? body : undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `Request failed with HTTP ${res.status}.`);
      }

      const typedRes = data as RepeaterResponse;
      setResponse(typedRes);
      setRawMode(false);
      setResTab('body');

      const entryId = makeRowId();
      const entry: RepeaterHistoryEntry = {
        id: entryId,
        method,
        url: typedRes.targetUrl || targetUrl,
        headers: headers.map((h) => ({ ...h })),
        body,
        response: typedRes,
        sentAt: new Date().toLocaleTimeString('en-US', {
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
          hour12: false,
        }),
      };
      setActiveHistoryId(entryId);
      setHistory((prev) => [entry, ...prev].slice(0, 30));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to send HTTP request.');
    } finally {
      setSending(false);
    }
  };

  const handleLoadHistory = (entry: RepeaterHistoryEntry) => {
    setMethod(entry.method);
    setUrl(entry.url);
    setHeaders(entry.headers.map((h) => ({ ...h })));
    setBody(entry.body);
    setResponse(entry.response);
    setActiveHistoryId(entry.id);
    setError(null);
  };

  const handleCopyResponse = async () => {
    if (!response) return;
    const text = resTab === 'headers' ? response.rawHeaders : rawMode ? response.rawBody : response.body;
    await navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  const handlePipeToAnalyzer = () => {
    if (!response) return;
    let hostSlug = 'endpoint';
    try {
      hostSlug = new URL(response.targetUrl).hostname.replace(/[^a-z0-9.-]/gi, '-');
    } catch {
      // ignore
    }
    onSendToAnalyzer({
      mode: 'Web App / HTTP Analysis',
      input: buildRawHttpExchange(method, response.targetUrl || url, headers, body, response),
      fileName: `repeater-${method.toLowerCase()}-${hostSlug}.txt`,
      nonce: Date.now(),
    });
  };

  const headerEntries = useMemo(
    () => (response ? Object.entries(response.headers) : []),
    [response],
  );

  // Header diff when comparing a history item against the active response
  const compareHeaderDiff = useMemo(() => {
    if (!compareEntry || !response) return [];
    const keys = new Set([
      ...Object.keys(compareEntry.response.headers),
      ...Object.keys(response.headers),
    ]);
    const diffs: Array<{ key: string; before: string; after: string }> = [];
    for (const k of Array.from(keys).sort()) {
      const before = compareEntry.response.headers[k] ?? '(missing)';
      const after = response.headers[k] ?? '(missing)';
      if (before !== after) {
        diffs.push({ key: k, before, after });
      }
    }
    return diffs;
  }, [compareEntry, response]);

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">HTTP Repeater</h1>
          <p className="text-sm text-slate-400 mt-1">
            Craft, send, and inspect manual HTTP requests against authorized public endpoints, then pipe exchanges to the AI Vuln Analyzer.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-emerald-400/90 border border-emerald-500/25 bg-emerald-500/5 px-2.5 py-1 rounded">
            <ShieldCheck className="h-3.5 w-3.5" />
            SSRF Protected · 10s Timeout
          </span>
        </div>
      </div>

      {/* Quick Presets */}
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="text-slate-500">Presets:</span>
        <button
          type="button"
          onClick={() => applyPreset('example')}
          className="font-mono text-[11px] rounded border border-slate-800 bg-[#0f1623] px-2.5 py-1 text-slate-300 hover:border-emerald-500/50 hover:text-emerald-300 cursor-pointer"
        >
          GET example.com
        </button>
        <button
          type="button"
          onClick={() => applyPreset('httpbin-get')}
          className="font-mono text-[11px] rounded border border-slate-800 bg-[#0f1623] px-2.5 py-1 text-slate-300 hover:border-emerald-500/50 hover:text-emerald-300 cursor-pointer"
        >
          GET httpbin.org/get
        </button>
        <button
          type="button"
          onClick={() => applyPreset('httpbin-post')}
          className="font-mono text-[11px] rounded border border-slate-800 bg-[#0f1623] px-2.5 py-1 text-slate-300 hover:border-amber-500/50 hover:text-amber-300 cursor-pointer"
        >
          POST httpbin.org/post
        </button>
      </div>

      {error && (
        <div className="rounded-md border border-red-500/35 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {error}
        </div>
      )}

      {/* Split-Pane Request / Response Workbench */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 items-stretch">
        {/* LEFT PANE — Request Builder */}
        <section className="rounded-lg border border-slate-800 bg-[#0f1623] flex flex-col min-h-[460px]">
          <form
            onSubmit={handleSend}
            className="p-3.5 border-b border-slate-800 flex flex-col sm:flex-row gap-2"
          >
            <select
              value={method}
              onChange={(e) => setMethod(e.target.value as RepeaterMethod)}
              aria-label="HTTP Method"
              className={`rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs font-mono font-bold shrink-0 cursor-pointer ${METHOD_COLOR[method]}`}
            >
              {HTTP_METHODS.map((m) => (
                <option key={m} value={m} className="bg-[#0a0e17] text-slate-100">
                  {m}
                </option>
              ))}
            </select>

            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://api.example.com/v1/health"
              aria-label="Target URL"
              className="flex-1 min-w-0 rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:border-emerald-500"
            />

            <button
              type="submit"
              disabled={sending}
              className="inline-flex items-center justify-center gap-1.5 rounded-md bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50 shrink-0 cursor-pointer"
            >
              {sending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
              {sending ? 'Sending' : 'Send'}
            </button>
          </form>

          {/* Request Tabs */}
          <div className="px-3.5 border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => setReqTab('headers')}
                className={`px-3 py-2.5 text-xs font-medium border-b-2 transition-colors cursor-pointer ${
                  reqTab === 'headers'
                    ? 'border-emerald-500 text-emerald-400'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                Headers
                <span className="font-mono ml-1.5 text-[11px] text-slate-500 tabular-nums">
                  ({enabledHeaderCount})
                </span>
              </button>
              <button
                type="button"
                onClick={() => setReqTab('body')}
                className={`px-3 py-2.5 text-xs font-medium border-b-2 transition-colors cursor-pointer ${
                  reqTab === 'body'
                    ? 'border-emerald-500 text-emerald-400'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                Body
                {body.trim() && (
                  <span className="font-mono ml-1.5 text-[10px] text-amber-400">•</span>
                )}
              </button>
            </div>

            {reqTab === 'headers' ? (
              <button
                type="button"
                onClick={handleAddHeader}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-400 hover:text-emerald-300 cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" />
                Add Header
              </button>
            ) : (
              <button
                type="button"
                onClick={handleFormatBodyJson}
                className="text-[11px] font-medium text-slate-400 hover:text-emerald-400 cursor-pointer"
              >
                Format JSON
              </button>
            )}
          </div>

          {/* Request Pane Content */}
          <div className="flex-1 p-3.5 overflow-y-auto">
            {reqTab === 'headers' ? (
              <div className="space-y-2">
                {headers.length === 0 ? (
                  <div className="py-10 text-center text-xs text-slate-500">
                    No custom headers added. Click &ldquo;Add Header&rdquo; to include Authorization, Content-Type, or custom tokens.
                  </div>
                ) : (
                  headers.map((row) => (
                    <div key={row.id} className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={row.enabled}
                        onChange={(e) =>
                          handleUpdateHeader(row.id, { enabled: e.target.checked })
                        }
                        aria-label={`Enable header ${row.key || 'row'}`}
                        className="accent-emerald-500 shrink-0"
                      />
                      <input
                        type="text"
                        value={row.key}
                        onChange={(e) => handleUpdateHeader(row.id, { key: e.target.value })}
                        placeholder="Header-Name"
                        className={`w-[38%] rounded border border-slate-700 bg-[#0a0e17] px-2.5 py-1.5 text-xs font-mono focus:border-emerald-500 ${
                          row.enabled ? 'text-slate-100' : 'text-slate-500'
                        }`}
                      />
                      <input
                        type="text"
                        value={row.value}
                        onChange={(e) => handleUpdateHeader(row.id, { value: e.target.value })}
                        placeholder="value"
                        className={`flex-1 min-w-0 rounded border border-slate-700 bg-[#0a0e17] px-2.5 py-1.5 text-xs font-mono focus:border-emerald-500 ${
                          row.enabled ? 'text-slate-200' : 'text-slate-500'
                        }`}
                      />
                      <button
                        type="button"
                        onClick={() => handleRemoveHeader(row.id)}
                        className="p-1.5 text-slate-500 hover:text-red-400 cursor-pointer shrink-0"
                        aria-label="Remove header row"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            ) : (
              <div className="h-full flex flex-col gap-2">
                {(method === 'GET' || method === 'OPTIONS') && (
                  <div className="rounded border border-amber-500/25 bg-amber-500/5 px-3 py-2 text-[11px] text-amber-300">
                    {method} requests are sent without a request body. Switch to POST, PUT, PATCH, or DELETE to send a payload.
                  </div>
                )}
                {jsonFormatError && (
                  <div className="text-[11px] text-red-400">{jsonFormatError}</div>
                )}
                <textarea
                  value={body}
                  onChange={(e) => {
                    setBody(e.target.value);
                    if (jsonFormatError) setJsonFormatError(null);
                  }}
                  placeholder={'{\n  "example": "raw JSON or plain text body"\n}'}
                  spellCheck={false}
                  className="flex-1 min-h-[290px] w-full rounded-md border border-slate-700 bg-[#0a0e17] p-3 text-xs font-mono text-slate-100 leading-relaxed focus:border-emerald-500 resize-none"
                />
              </div>
            )}
          </div>
        </section>

        {/* RIGHT PANE — Response Viewer */}
        <section className="rounded-lg border border-slate-800 bg-[#0f1623] flex flex-col min-h-[460px]">
          {/* Response Status Bar */}
          <div className="p-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2.5">
            {response ? (
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span
                  className={`font-mono font-bold px-2.5 py-1 rounded border tabular-nums ${statusBadgeClasses(response.status)}`}
                >
                  {response.status} {response.statusText}
                </span>
                <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-300 tabular-nums">
                  <Clock className="h-3 w-3 text-emerald-400" />
                  {response.latencyMs} ms
                </span>
                <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                  {formatBytes(response.sizeBytes)}
                </span>
                <span className="font-mono text-[11px] text-slate-500">
                  IP {response.resolvedIp}
                </span>
              </div>
            ) : (
              <span className="text-xs text-slate-500 font-medium">Response</span>
            )}

            <button
              type="button"
              onClick={handlePipeToAnalyzer}
              disabled={!response}
              className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-35 disabled:cursor-not-allowed cursor-pointer"
            >
              <Sparkles className="h-3.5 w-3.5" />
              Send to AI Vuln Analyzer
            </button>
          </div>

          {/* Response Tabs */}
          <div className="px-3.5 border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => setResTab('body')}
                className={`px-3 py-2.5 text-xs font-medium border-b-2 transition-colors cursor-pointer ${
                  resTab === 'body'
                    ? 'border-emerald-500 text-emerald-400'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                Pretty Body
              </button>
              <button
                type="button"
                onClick={() => setResTab('headers')}
                className={`px-3 py-2.5 text-xs font-medium border-b-2 transition-colors cursor-pointer ${
                  resTab === 'headers'
                    ? 'border-emerald-500 text-emerald-400'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                Raw Headers
                {response && (
                  <span className="font-mono ml-1.5 text-[11px] text-slate-500 tabular-nums">
                    ({headerEntries.length})
                  </span>
                )}
              </button>
            </div>

            {response && (
              <div className="flex items-center gap-2.5">
                {resTab === 'body' && response.isJson && (
                  <button
                    type="button"
                    onClick={() => setRawMode((prev) => !prev)}
                    className="font-mono text-[11px] text-slate-400 hover:text-slate-200 cursor-pointer"
                  >
                    {rawMode ? 'Pretty' : 'Raw'}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => void handleCopyResponse()}
                  className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-emerald-400 cursor-pointer"
                >
                  {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  {copied ? 'Copied' : 'Copy'}
                </button>
              </div>
            )}
          </div>

          {/* Response Content */}
          <div className="flex-1 p-3.5 overflow-auto max-h-[420px]">
            {sending ? (
              <div className="h-full min-h-[280px] flex flex-col items-center justify-center gap-2 text-xs text-slate-400">
                <Loader2 className="h-5 w-5 animate-spin text-emerald-400" />
                Waiting for remote host response...
              </div>
            ) : !response ? (
              <div className="h-full min-h-[280px] flex flex-col items-center justify-center gap-2 text-center px-4">
                <ArrowLeftRight className="h-7 w-7 text-slate-700" />
                <p className="text-xs font-medium text-slate-300">No response captured yet</p>
                <p className="text-[11px] text-slate-500 max-w-xs">
                  Configure a request on the left and click Send. Redirects are returned directly without auto-following for SSRF safety.
                </p>
              </div>
            ) : resTab === 'body' ? (
              <div className="space-y-2.5">
                {response.redirectLocation && (
                  <div className="rounded border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-[11px] text-sky-200 font-mono break-all">
                    Redirect not followed (Location: {response.redirectLocation})
                  </div>
                )}
                {response.truncated && (
                  <div className="rounded border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-300">
                    Response truncated at 512 KB for memory safety.
                  </div>
                )}
                <pre className="rounded-md border border-slate-800 bg-[#0a0e17] p-3 text-xs font-mono text-slate-200 leading-relaxed whitespace-pre-wrap break-words overflow-x-auto">
                  {(rawMode ? response.rawBody : response.body) || '(Empty response body)'}
                </pre>
              </div>
            ) : (
              <div className="space-y-3">
                <pre className="rounded-md border border-slate-800 bg-[#0a0e17] p-3 text-xs font-mono text-emerald-300/95 leading-relaxed whitespace-pre-wrap break-all">
                  {response.rawHeaders}
                </pre>
                <div className="rounded-md border border-slate-800 overflow-hidden">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="bg-[#0a0e17] border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500">
                        <th className="px-3 py-2 font-semibold">Header</th>
                        <th className="px-3 py-2 font-semibold">Value</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {headerEntries.map(([k, v]) => (
                        <tr key={k} className="align-top">
                          <td className="px-3 py-2 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                            {k}
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-slate-400 break-all">
                            {v}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Comparison Strip (shown when a history entry is selected for Compare) */}
      {compareEntry && response && (
        <section className="rounded-lg border border-amber-500/35 bg-[#0f1623] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-amber-300">
              <GitCompare className="h-4 w-4" />
              Comparing Baseline vs Active Response
            </div>
            <button
              type="button"
              onClick={() => setCompareEntry(null)}
              className="p-1 text-slate-400 hover:text-slate-100 cursor-pointer"
              aria-label="Close comparison"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono">
            <div className="rounded border border-slate-800 bg-[#0a0e17] p-3">
              <div className="text-[10px] font-sans uppercase text-slate-500">Status Code</div>
              <div className="mt-1 tabular-nums">
                <span className="text-slate-400">{compareEntry.response.status}</span>
                <span className="mx-2 text-slate-600">-&gt;</span>
                <span className="text-slate-100 font-semibold">{response.status}</span>
              </div>
            </div>
            <div className="rounded border border-slate-800 bg-[#0a0e17] p-3">
              <div className="text-[10px] font-sans uppercase text-slate-500">Latency</div>
              <div className="mt-1 tabular-nums">
                <span className="text-slate-400">{compareEntry.response.latencyMs} ms</span>
                <span className="mx-2 text-slate-600">-&gt;</span>
                <span className="text-slate-100 font-semibold">{response.latencyMs} ms</span>
                <span className="ml-2 text-[11px] text-emerald-400">
                  ({response.latencyMs - compareEntry.response.latencyMs >= 0 ? '+' : ''}
                  {response.latencyMs - compareEntry.response.latencyMs} ms)
                </span>
              </div>
            </div>
            <div className="rounded border border-slate-800 bg-[#0a0e17] p-3">
              <div className="text-[10px] font-sans uppercase text-slate-500">Response Size</div>
              <div className="mt-1 tabular-nums">
                <span className="text-slate-400">{formatBytes(compareEntry.response.sizeBytes)}</span>
                <span className="mx-2 text-slate-600">-&gt;</span>
                <span className="text-slate-100 font-semibold">{formatBytes(response.sizeBytes)}</span>
              </div>
            </div>
          </div>
          {compareHeaderDiff.length > 0 && (
            <div className="text-[11px] space-y-1">
              <div className="text-slate-400 font-medium">
                Changed Headers ({compareHeaderDiff.length}):
              </div>
              <div className="max-h-32 overflow-y-auto rounded border border-slate-800 bg-[#0a0e17] divide-y divide-slate-800/70">
                {compareHeaderDiff.map((diff) => (
                  <div key={diff.key} className="px-3 py-1.5 font-mono flex flex-col sm:flex-row sm:gap-2">
                    <span className="text-amber-300 shrink-0">{diff.key}:</span>
                    <span className="text-slate-500 line-through truncate">{diff.before}</span>
                    <span className="text-emerald-300 truncate">{diff.after}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      )}

      {/* BOTTOM DRAWER — Session Request History */}
      <section className="rounded-lg border border-slate-800 bg-[#0f1623] overflow-hidden">
        <div className="px-4 py-2.5 border-b border-slate-800/80 flex items-center justify-between gap-2">
          <button
            type="button"
            onClick={() => setDrawerOpen((prev) => !prev)}
            className="flex items-center gap-2 text-xs font-semibold text-slate-200 hover:text-emerald-400 cursor-pointer"
          >
            {drawerOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronUp className="h-4 w-4" />}
            Session Request History
            <span className="font-mono text-[11px] text-slate-500 tabular-nums">
              ({history.length})
            </span>
          </button>

          {history.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setHistory([]);
                setCompareEntry(null);
                setActiveHistoryId(null);
              }}
              className="text-[11px] text-slate-500 hover:text-red-400 cursor-pointer"
            >
              Clear History
            </button>
          )}
        </div>

        {drawerOpen && (
          <div className="max-h-60 overflow-y-auto">
            {history.length === 0 ? (
              <div className="py-6 text-center text-xs text-slate-500">
                Requests sent in this session appear here so you can replay or compare responses.
              </div>
            ) : (
              <ul className="divide-y divide-slate-800/70">
                {history.map((entry) => {
                  const isActive = entry.id === activeHistoryId;
                  return (
                    <li
                      key={entry.id}
                      className={`px-4 py-2.5 flex flex-wrap sm:flex-nowrap items-center justify-between gap-3 text-xs transition-colors ${
                        isActive ? 'bg-emerald-500/8' : 'hover:bg-slate-800/40'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => handleLoadHistory(entry)}
                        className="flex items-center gap-2.5 min-w-0 flex-1 text-left cursor-pointer"
                        title="Click to load and replay request"
                      >
                        <span
                          className={`font-mono text-[10px] font-bold px-2 py-0.5 rounded border shrink-0 ${METHOD_BADGE[entry.method]}`}
                        >
                          {entry.method}
                        </span>
                        <span className="font-mono text-slate-200 truncate">{entry.url}</span>
                      </button>

                      <div className="flex items-center gap-3 shrink-0 font-mono text-[11px] tabular-nums">
                        <span
                          className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${statusBadgeClasses(entry.response.status)}`}
                        >
                          {entry.response.status}
                        </span>
                        <span className="text-slate-400 w-14 text-right">
                          {entry.response.latencyMs} ms
                        </span>
                        <span className="text-slate-500 w-16 text-right hidden sm:inline">
                          {formatBytes(entry.response.sizeBytes)}
                        </span>
                        <span className="text-slate-500 hidden md:inline">{entry.sentAt}</span>
                        {response && entry.id !== activeHistoryId && (
                          <button
                            type="button"
                            onClick={() => setCompareEntry(entry)}
                            className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-0.5 text-[10px] font-sans text-slate-300 hover:border-amber-500/50 hover:text-amber-300 cursor-pointer"
                            title="Compare against active response"
                          >
                            <GitCompare className="h-3 w-3" />
                            Compare
                          </button>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        )}
      </section>
    </div>
  );
};

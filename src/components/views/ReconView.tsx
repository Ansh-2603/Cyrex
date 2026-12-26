import React, { useEffect, useState } from 'react';
import {
  Radar,
  ShieldCheck,
  ShieldAlert,
  Save,
  Trash2,
  Plus,
  Loader2,
  Globe,
  Lock,
} from 'lucide-react';
import {
  Engagement,
  ReconApiResponse,
  ReconScan,
  ScanType,
  extractDomainFromScope,
  formatRelativeTime,
} from '../../types';
import { createFinding, deleteReconScan, saveReconScan } from '../../lib/firestore';

interface ReconViewProps {
  activeEngagement: Engagement | null;
  reconScans: ReconScan[];
  onQuickCreateEngagement: () => void;
}

const SCAN_TYPES: ScanType[] = [
  'DNS & Headers',
  'Subdomain Intel',
  'TLS & Cert Check',
  'WHOIS & Tech',
];

export const ReconView: React.FC<ReconViewProps> = ({
  activeEngagement,
  reconScans,
  onQuickCreateEngagement,
}) => {
  const [target, setTarget] = useState('');
  const [scanType, setScanType] = useState<ScanType>('DNS & Headers');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ReconApiResponse | null>(null);
  const [savingScan, setSavingScan] = useState(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!target && activeEngagement?.targetScope) {
      const domain = extractDomainFromScope(activeEngagement.targetScope);
      if (domain) setTarget(domain);
    }
  }, [activeEngagement, target]);

  const handleRunScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSavedNotice(null);
    if (!target.trim()) {
      setError('Enter a valid public domain name (e.g., example.com).');
      return;
    }

    setRunning(true);
    try {
      const res = await fetch('/api/recon/inspect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target.trim(), scanType }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Recon check failed.');
      }
      setResult(data as ReconApiResponse);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to execute passive recon check.');
    } finally {
      setRunning(false);
    }
  };

  const handleSaveScan = async () => {
    if (!result || !activeEngagement) return;
    setSavingScan(true);
    setError(null);
    try {
      await saveReconScan({
        engagementId: activeEngagement.id,
        target: result.target,
        scanType: result.scanType,
        status: result.status,
        summary: result.summary,
        resultCount: result.resultCount,
        highlights: result.highlights,
      });
      setSavedNotice(`Saved to ${activeEngagement.projectName}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save scan result.');
    } finally {
      setSavingScan(false);
    }
  };

  const handleLogMissingHeader = async (headerLabel: string, importance: string) => {
    if (!result || !activeEngagement) return;
    setError(null);
    try {
      const severity = importance === 'High' ? 'Medium' : 'Low';
      const cvss = importance === 'High' ? 5.3 : 3.7;
      await createFinding({
        engagementId: activeEngagement.id,
        title: `Missing ${headerLabel} Response Header`,
        severity,
        cvssScore: cvss,
        cweId: 'CWE-693',
        affectedAsset: result.target,
        description: `Passive HTTPS header inspection on ${result.target} did not return the ${headerLabel} response header.`,
        remediation: `Configure the web server or edge proxy to emit an appropriate ${headerLabel} header on all HTTPS responses.`,
        status: 'Open',
        source: 'Recon',
      });
      setSavedNotice(`Logged "${headerLabel}" finding under ${activeEngagement.projectName}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to log finding.');
    }
  };

  const scopedScans = activeEngagement
    ? reconScans.filter((s) => s.engagementId === activeEngagement.id)
    : reconScans;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">Recon & OSINT</h1>
          <p className="text-sm text-slate-400 mt-1">
            Passive DNS, TLS certificate, HTTP security header, and public subdomain discovery.
          </p>
        </div>
        {!activeEngagement && (
          <button
            type="button"
            onClick={onQuickCreateEngagement}
            className="inline-flex items-center gap-2 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-xs font-medium text-emerald-400 hover:bg-emerald-500/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            Create Engagement to Save Scans
          </button>
        )}
      </div>

      {/* Scan Control Panel */}
      <form
        onSubmit={handleRunScan}
        className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-4"
      >
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-6">
            <label className="block text-xs font-medium text-slate-400 mb-1.5">
              Authorized Target Domain
            </label>
            <div className="relative">
              <Globe className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="example.com"
                className="w-full rounded-md border border-slate-700 bg-[#0a0e17] pl-9 pr-3 py-2 font-mono text-sm text-emerald-300 placeholder:text-slate-500 focus:border-emerald-500"
              />
            </div>
          </div>

          <div className="md:col-span-3">
            <label className="block text-xs font-medium text-slate-400 mb-1.5">
              Check Profile
            </label>
            <select
              value={scanType}
              onChange={(e) => setScanType(e.target.value as ScanType)}
              className="w-full rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-sm text-slate-100 focus:border-emerald-500"
            >
              {SCAN_TYPES.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-3 flex items-end">
            <button
              type="submit"
              disabled={running}
              className="w-full inline-flex items-center justify-center gap-2 rounded-md bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-60 transition-colors cursor-pointer"
            >
              {running ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Scanning...
                </>
              ) : (
                <>
                  <Radar className="h-4 w-4" />
                  Run Check
                </>
              )}
            </button>
          </div>
        </div>

        <p className="text-[11px] text-slate-500">
          Passive checks resolve public DNS records, inspect port 443 TLS certificates, and send a
          single HTTPS HEAD request. Private, internal, and loopback IP ranges are blocked.
        </p>

        {error && (
          <div className="rounded border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-300">
            {error}
          </div>
        )}
        {savedNotice && (
          <div className="rounded border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-300">
            {savedNotice}
          </div>
        )}
      </form>

      {/* Live Results */}
      {result && (
        <section className="rounded-lg border border-slate-800 bg-[#0f1623] overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2.5">
                <h2 className="font-mono text-base font-semibold text-slate-50">{result.target}</h2>
                <span className="text-xs text-slate-400">· {result.scanType}</span>
              </div>
              <p className="text-xs text-slate-400 mt-1">{result.summary}</p>
            </div>
            <button
              type="button"
              onClick={handleSaveScan}
              disabled={!activeEngagement || savingScan}
              title={
                activeEngagement
                  ? `Save to ${activeEngagement.projectName}`
                  : 'Select an engagement first'
              }
              className="inline-flex items-center gap-2 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-xs font-medium text-emerald-400 hover:bg-emerald-500/20 disabled:opacity-45 disabled:cursor-not-allowed whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Save className="h-3.5 w-3.5" />
              {savingScan ? 'Saving...' : 'Save to Engagement'}
            </button>
          </div>

          <div className="p-5 space-y-6">
            {/* DNS Records */}
            <div>
              <h3 className="text-xs font-semibold text-slate-300 mb-3">DNS Records</h3>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {[
                  { label: 'A (IPv4)', values: result.dnsRecords.a },
                  { label: 'AAAA (IPv6)', values: result.dnsRecords.aaaa },
                  { label: 'NS', values: result.dnsRecords.ns },
                  { label: 'MX', values: result.dnsRecords.mx },
                  { label: 'CNAME', values: result.dnsRecords.cname },
                  { label: 'TXT', values: result.dnsRecords.txt },
                ].map((group) => (
                  <div
                    key={group.label}
                    className="border-t border-slate-800/90 pt-2.5"
                  >
                    <div className="text-[11px] font-medium text-slate-500 mb-1.5">
                      {group.label} ({group.values.length})
                    </div>
                    {group.values.length === 0 ? (
                      <div className="font-mono text-xs text-slate-600">None returned</div>
                    ) : (
                      <ul className="space-y-1">
                        {group.values.slice(0, 6).map((v, idx) => (
                          <li
                            key={`${group.label}-${idx}`}
                            className="font-mono text-xs text-slate-200 break-all"
                          >
                            {v}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                ))}
              </div>
            </div>

            {/* TLS Certificate */}
            {result.tls && (
              <div className="pt-4 border-t border-slate-800">
                <div className="flex items-center gap-2 mb-3">
                  <Lock className="h-4 w-4 text-emerald-400" />
                  <h3 className="text-xs font-semibold text-slate-300">TLS Certificate</h3>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
                  <div>
                    <div className="text-slate-500 mb-0.5">Protocol & Trust</div>
                    <div className="font-mono text-slate-100">
                      {result.tls.protocol || 'Unknown'} ·{' '}
                      <span className={result.tls.authorized ? 'text-emerald-400' : 'text-amber-400'}>
                        {result.tls.authorized ? 'Trusted Chain' : 'Untrusted'}
                      </span>
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 mb-0.5">Subject CN</div>
                    <div className="font-mono text-slate-100 break-all">{result.tls.subject}</div>
                  </div>
                  <div>
                    <div className="text-slate-500 mb-0.5">Issuer</div>
                    <div className="font-mono text-slate-100 break-all">{result.tls.issuer}</div>
                  </div>
                  <div>
                    <div className="text-slate-500 mb-0.5">Expiration</div>
                    <div className="font-mono text-slate-100 tabular-nums">
                      {result.tls.daysRemaining !== null
                        ? `${result.tls.daysRemaining} days left`
                        : result.tls.validTo}
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* Security Headers */}
            {result.headers && (
              <div className="pt-4 border-t border-slate-800">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                  <h3 className="text-xs font-semibold text-slate-300">
                    HTTP Security Headers
                    {result.headers.statusCode ? ` (HTTP ${result.headers.statusCode})` : ''}
                  </h3>
                  <div className="font-mono text-[11px] text-slate-400 flex flex-wrap gap-3">
                    {result.headers.serverBanner && (
                      <span>Server: {result.headers.serverBanner}</span>
                    )}
                    {result.headers.poweredBy && (
                      <span>X-Powered-By: {result.headers.poweredBy}</span>
                    )}
                  </div>
                </div>

                {result.headers.fetchError ? (
                  <p className="text-xs text-amber-400">{result.headers.fetchError}</p>
                ) : (
                  <ul className="divide-y divide-slate-800/80">
                    {result.headers.checks.map((check) => (
                      <li
                        key={check.label}
                        className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            {check.present ? (
                              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
                            ) : (
                              <ShieldAlert className="h-3.5 w-3.5 text-amber-400 shrink-0" />
                            )}
                            <span className="font-mono text-slate-200">{check.label}</span>
                            <span className="text-[11px] text-slate-500">
                              · {check.present ? 'Present' : 'Missing'}
                            </span>
                          </div>
                          {check.value && (
                            <p className="font-mono text-[11px] text-slate-400 mt-1 pl-5 break-all">
                              {check.value}
                            </p>
                          )}
                        </div>
                        {!check.present && activeEngagement && (
                          <button
                            type="button"
                            onClick={() => handleLogMissingHeader(check.label, check.importance)}
                            className="self-start sm:self-center text-[11px] font-medium text-amber-400 hover:text-amber-300 border border-amber-500/30 rounded px-2.5 py-1 whitespace-nowrap shrink-0 cursor-pointer"
                          >
                            Log Finding
                          </button>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            {/* Subdomains */}
            {result.subdomains.length > 0 && (
              <div className="pt-4 border-t border-slate-800">
                <h3 className="text-xs font-semibold text-slate-300 mb-3">
                  Discovered Common Subdomains ({result.subdomains.length})
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                  {result.subdomains.map((sub) => (
                    <div
                      key={sub.host}
                      className="flex items-center justify-between gap-2 py-2 border-b border-slate-800/70 text-xs font-mono"
                    >
                      <span className="text-emerald-400 truncate">{sub.host}</span>
                      <span className="text-slate-400 shrink-0">{sub.ips[0]}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Tech Hints */}
            {result.techHints.length > 0 && (
              <div className="pt-4 border-t border-slate-800">
                <h3 className="text-xs font-semibold text-slate-300 mb-2">Posture & Stack Hints</h3>
                <ul className="space-y-1 text-xs font-mono text-slate-300">
                  {result.techHints.map((hint, idx) => (
                    <li key={idx}>· {hint}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </section>
      )}

      {/* Saved Scans History */}
      <section className="rounded-lg border border-slate-800 bg-[#0f1623] overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Saved Recon History</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              {activeEngagement
                ? `Showing scans for ${activeEngagement.projectName}`
                : 'Showing scans across all engagements'}
            </p>
          </div>
          <span className="font-mono text-xs text-slate-400 tabular-nums">
            {scopedScans.length} saved
          </span>
        </div>

        {scopedScans.length === 0 ? (
          <div className="py-12 px-6 text-center text-xs text-slate-500">
            No saved recon scans for this view yet. Run a passive check above and click Save to Engagement.
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {scopedScans.map((scan) => (
              <div
                key={scan.id}
                className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-start justify-between gap-3"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-mono font-medium text-emerald-400">{scan.target}</span>
                    <span className="text-slate-500">·</span>
                    <span className="text-slate-300">{scan.scanType}</span>
                    <span className="text-slate-500">·</span>
                    <span className="font-mono text-slate-400 tabular-nums">
                      {scan.resultCount} records
                    </span>
                    <span className="text-slate-500">·</span>
                    <span className="font-mono text-slate-500 tabular-nums">
                      {formatRelativeTime(scan.createdAt)}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 mt-1">{scan.summary}</p>
                  {scan.highlights.length > 0 && (
                    <div className="flex flex-wrap gap-x-4 gap-y-1 mt-1.5 font-mono text-[11px] text-slate-500">
                      {scan.highlights.slice(0, 4).map((h, i) => (
                        <span key={i}>· {h}</span>
                      ))}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => deleteReconScan(scan.id)}
                  className="p-1.5 text-slate-500 hover:text-red-400 shrink-0 self-end sm:self-start cursor-pointer"
                  title="Delete saved scan"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};

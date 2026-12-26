import React, { useEffect, useState } from 'react';
import {
  Radar,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Save,
  Trash2,
  Plus,
  Loader2,
  Globe,
  Lock,
  Mail,
  Server,
} from 'lucide-react';
import {
  Engagement,
  ReconDnsResult,
  ReconHeadersResult,
  ReconScan,
  ReconSslResult,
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

type ResultTab = 'headers' | 'dns' | 'ssl';

const GRADE_STYLES: Record<ReconHeadersResult['grade'], string> = {
  'A+': 'text-emerald-400 border-emerald-500/40 bg-emerald-500/10',
  A: 'text-emerald-400 border-emerald-500/35 bg-emerald-500/10',
  B: 'text-emerald-300 border-emerald-500/25 bg-emerald-500/5',
  C: 'text-amber-400 border-amber-500/35 bg-amber-500/10',
  D: 'text-amber-400 border-amber-500/40 bg-amber-500/10',
  F: 'text-red-400 border-red-500/40 bg-red-500/10',
};

const EMAIL_STATUS_CLASS: Record<'Strong' | 'Moderate' | 'Weak' | 'Missing', string> = {
  Strong: 'text-emerald-400',
  Moderate: 'text-amber-400',
  Weak: 'text-red-400',
  Missing: 'text-red-400',
};

const SSL_STATUS_CLASS: Record<ReconSslResult['status'], string> = {
  Valid: 'text-emerald-400',
  'Expiring Soon': 'text-amber-400',
  Expired: 'text-red-400',
  Untrusted: 'text-red-400',
};

function formatCertDate(raw: string): string {
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return raw;
  return parsed.toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

export const ReconView: React.FC<ReconViewProps> = ({
  activeEngagement,
  reconScans,
  onQuickCreateEngagement,
}) => {
  const [target, setTarget] = useState('');
  const [selectedScans, setSelectedScans] = useState<Record<ResultTab, boolean>>({
    headers: true,
    dns: true,
    ssl: true,
  });
  const [activeResultTab, setActiveResultTab] = useState<ResultTab>('headers');

  const [running, setRunning] = useState(false);
  const [headersResult, setHeadersResult] = useState<ReconHeadersResult | null>(null);
  const [dnsResult, setDnsResult] = useState<ReconDnsResult | null>(null);
  const [sslResult, setSslResult] = useState<ReconSslResult | null>(null);
  const [scanErrors, setScanErrors] = useState<Partial<Record<ResultTab, string>>>({});
  const [globalError, setGlobalError] = useState<string | null>(null);

  const [savingScan, setSavingScan] = useState(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [lastScannedTarget, setLastScannedTarget] = useState<string | null>(null);

  useEffect(() => {
    if (!target && activeEngagement?.targetScope) {
      const domain = extractDomainFromScope(activeEngagement.targetScope);
      if (domain) setTarget(domain);
    }
  }, [activeEngagement, target]);

  const toggleScan = (key: ResultTab) => {
    setSelectedScans((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const hasAnyResult = Boolean(headersResult || dnsResult || sslResult || Object.keys(scanErrors).length > 0);
  const hasSavableResult = Boolean(headersResult || dnsResult || sslResult);

  const handleRunScans = async (e: React.FormEvent) => {
    e.preventDefault();
    setGlobalError(null);
    setSavedNotice(null);
    setScanErrors({});

    const cleanedTarget = target.trim();
    if (!cleanedTarget) {
      setGlobalError('Enter a target domain or URL (e.g., example.com or https://example.com).');
      return;
    }

    const enabledTabs = (['headers', 'dns', 'ssl'] as ResultTab[]).filter((k) => selectedScans[k]);
    if (enabledTabs.length === 0) {
      setGlobalError('Select at least one scan type to run.');
      return;
    }

    setRunning(true);
    setHeadersResult(null);
    setDnsResult(null);
    setSslResult(null);
    setLastScannedTarget(cleanedTarget);
    setActiveResultTab(enabledTabs[0]);

    const nextErrors: Partial<Record<ResultTab, string>> = {};

    const tasks = enabledTabs.map(async (tab) => {
      const endpoint = `/api/recon/${tab}`;
      try {
        const res = await fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ target: cleanedTarget }),
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.error || `${tab.toUpperCase()} scan failed.`);
        }
        if (tab === 'headers') setHeadersResult(data as ReconHeadersResult);
        if (tab === 'dns') setDnsResult(data as ReconDnsResult);
        if (tab === 'ssl') setSslResult(data as ReconSslResult);
      } catch (err) {
        nextErrors[tab] = err instanceof Error ? err.message : `Unable to complete ${tab} scan.`;
      }
    });

    await Promise.all(tasks);
    setScanErrors(nextErrors);
    setRunning(false);
  };

  const handleSaveToEngagement = async () => {
    if (!activeEngagement || !hasSavableResult) return;
    setSavingScan(true);
    setGlobalError(null);
    setSavedNotice(null);

    try {
      const domain =
        headersResult?.target || dnsResult?.target || sslResult?.target || lastScannedTarget || target.trim();

      const highlights: string[] = [];
      const summaryParts: string[] = [];
      let totalCount = 0;

      if (headersResult) {
        summaryParts.push(
          `HTTP Headers Grade ${headersResult.grade} (${headersResult.score}/100, ${headersResult.missingCount} missing)`,
        );
        highlights.push(`HTTP Grade: ${headersResult.grade} (${headersResult.score}/100) · HTTP ${headersResult.statusCode}`);
        if (headersResult.missingCount > 0) {
          highlights.push(`Missing ${headersResult.missingCount} security header(s)`);
        }
        if (headersResult.disclosures.server) {
          highlights.push(`Server banner: ${headersResult.disclosures.server}`);
        }
        if (headersResult.disclosures.poweredBy) {
          highlights.push(`X-Powered-By: ${headersResult.disclosures.poweredBy}`);
        }
        totalCount += headersResult.checks.length;
      }

      if (dnsResult) {
        summaryParts.push(`DNS: ${dnsResult.recordCount} records`);
        highlights.push(`DNS records: ${dnsResult.recordCount} (A:${dnsResult.records.a.length}, MX:${dnsResult.records.mx.length}, NS:${dnsResult.records.ns.length})`);
        highlights.push(`SPF: ${dnsResult.emailSecurity.spf.status}${dnsResult.emailSecurity.spf.policy ? ` (${dnsResult.emailSecurity.spf.policy})` : ''}`);
        highlights.push(`DMARC: ${dnsResult.emailSecurity.dmarc.status}${dnsResult.emailSecurity.dmarc.policy ? ` (p=${dnsResult.emailSecurity.dmarc.policy})` : ''}`);
        totalCount += dnsResult.recordCount;
      }

      if (sslResult) {
        const expText =
          sslResult.daysRemaining !== null ? `${sslResult.daysRemaining}d left` : sslResult.validTo;
        summaryParts.push(`SSL/TLS: ${sslResult.status} (${sslResult.protocol || 'unknown'}, ${expText})`);
        highlights.push(`TLS ${sslResult.protocol || 'unknown'} · ${sslResult.status} · ${expText}`);
        highlights.push(`Issuer: ${sslResult.issuer}`);
        totalCount += 1;
      }

      const scanType: ScanType =
        sslResult && !headersResult && !dnsResult ? 'TLS & Cert Check' : 'DNS & Headers';

      await saveReconScan({
        engagementId: activeEngagement.id,
        target: domain,
        scanType,
        status: 'Completed',
        summary: `Passive recon on ${domain}: ${summaryParts.join(' · ')}.`,
        resultCount: totalCount,
        highlights: highlights.slice(0, 15),
      });

      setSavedNotice(`Scan results saved under "${activeEngagement.projectName}".`);
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : 'Unable to save scan results to Firestore.');
    } finally {
      setSavingScan(false);
    }
  };

  const handleLogMissingHeader = async (label: string, importance: 'High' | 'Medium' | 'Low', recommendation: string) => {
    if (!headersResult || !activeEngagement) return;
    setGlobalError(null);
    try {
      const severity = importance === 'High' ? 'Medium' : 'Low';
      const cvssScore = importance === 'High' ? 5.3 : 3.7;
      await createFinding({
        engagementId: activeEngagement.id,
        title: `Missing ${label} Response Header`,
        severity,
        cvssScore,
        cweId: 'CWE-693',
        affectedAsset: headersResult.url,
        description: `Passive HTTP header analysis against ${headersResult.url} (Grade ${headersResult.grade}) did not detect the ${label} response header.`,
        remediation: recommendation,
        status: 'Open',
        source: 'Recon',
      });
      setSavedNotice(`Logged missing ${label} finding under "${activeEngagement.projectName}".`);
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : 'Unable to log finding.');
    }
  };

  const scopedScans = activeEngagement
    ? reconScans.filter((s) => s.engagementId === activeEngagement.id)
    : reconScans;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">Recon & OSINT</h1>
          <p className="text-sm text-slate-400 mt-1">
            Passive HTTP security header grading, native DNS & SPF/DMARC lookups, and TLS/SSL inspection.
          </p>
        </div>
        {!activeEngagement && (
          <button
            type="button"
            onClick={onQuickCreateEngagement}
            className="inline-flex items-center gap-2 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-xs font-medium text-emerald-400 hover:bg-emerald-500/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            Create Engagement to Save
          </button>
        )}
      </div>

      {/* Target Input Bar & Checkboxes */}
      <form
        onSubmit={handleRunScans}
        className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-4"
      >
        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1">
            <Globe className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="example.com or https://app.example.com"
              aria-label="Target domain or URL"
              className="w-full rounded-md border border-slate-700 bg-[#0a0e17] pl-9 pr-3 py-2.5 font-mono text-sm text-emerald-300 placeholder:text-slate-500 focus:border-emerald-500"
            />
          </div>
          <button
            type="submit"
            disabled={running}
            className="inline-flex items-center justify-center gap-2 rounded-md bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {running ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Running Scans...
              </>
            ) : (
              <>
                <Radar className="h-4 w-4" />
                Run Reconnaissance
              </>
            )}
          </button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4 pt-1 border-t border-slate-800/80">
          <fieldset className="flex flex-wrap items-center gap-x-6 gap-y-2">
            <legend className="sr-only">Select reconnaissance scans</legend>
            {[
              { id: 'headers' as ResultTab, label: 'HTTP Headers' },
              { id: 'dns' as ResultTab, label: 'DNS Records' },
              { id: 'ssl' as ResultTab, label: 'SSL/TLS' },
            ].map((item) => (
              <label
                key={item.id}
                className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none"
              >
                <input
                  type="checkbox"
                  checked={selectedScans[item.id]}
                  onChange={() => toggleScan(item.id)}
                  className="h-4 w-4 rounded border-slate-600 bg-[#0a0e17] accent-emerald-500 cursor-pointer"
                />
                <span>{item.label}</span>
              </label>
            ))}
          </fieldset>

          <span className="text-[11px] font-mono text-slate-500">
            Localhost, private IPs, and non-standard ports are blocked
          </span>
        </div>

        {globalError && (
          <div className="rounded border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-300">
            {globalError}
          </div>
        )}
        {savedNotice && (
          <div className="rounded border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-300">
            {savedNotice}
          </div>
        )}
      </form>

      {/* Tabbed Results Panel */}
      {hasAnyResult && (
        <section className="rounded-lg border border-slate-800 bg-[#0f1623] overflow-hidden">
          {/* Tabs + Save Button */}
          <div className="px-4 sm:px-5 py-3 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-1 p-1 rounded-md bg-[#0a0e17] border border-slate-800 overflow-x-auto">
              {[
                {
                  id: 'headers' as ResultTab,
                  label: 'HTTP Headers',
                  meta: headersResult ? headersResult.grade : scanErrors.headers ? 'Error' : null,
                },
                {
                  id: 'dns' as ResultTab,
                  label: 'DNS Records',
                  meta: dnsResult ? String(dnsResult.recordCount) : scanErrors.dns ? 'Error' : null,
                },
                {
                  id: 'ssl' as ResultTab,
                  label: 'SSL/TLS',
                  meta: sslResult ? sslResult.status : scanErrors.ssl ? 'Error' : null,
                },
              ].map((tab) => {
                const active = activeResultTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveResultTab(tab.id)}
                    className={`inline-flex items-center gap-2 px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'bg-emerald-500/15 text-emerald-400'
                        : 'text-slate-400 hover:text-slate-100'
                    }`}
                  >
                    <span>{tab.label}</span>
                    {tab.meta && (
                      <span
                        className={`font-mono text-[11px] tabular-nums ${
                          tab.meta === 'Error' ? 'text-red-400' : 'text-slate-300'
                        }`}
                      >
                        {tab.meta}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>

            <button
              type="button"
              onClick={handleSaveToEngagement}
              disabled={!activeEngagement || !hasSavableResult || savingScan}
              title={
                activeEngagement
                  ? `Save scan results to ${activeEngagement.projectName}`
                  : 'Select an engagement to save results'
              }
              className="inline-flex items-center justify-center gap-2 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-xs font-medium text-emerald-400 hover:bg-emerald-500/20 disabled:opacity-45 disabled:cursor-not-allowed whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Save className="h-3.5 w-3.5" />
              {savingScan ? 'Saving...' : 'Save to Engagement'}
            </button>
          </div>

          <div className="p-5 sm:p-6">
            {/* HTTP HEADERS TAB */}
            {activeResultTab === 'headers' && (
              <>
                {scanErrors.headers ? (
                  <div className="rounded border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300">
                    {scanErrors.headers}
                  </div>
                ) : !headersResult ? (
                  <p className="text-xs text-slate-500 py-8 text-center">
                    HTTP Headers scan was not selected for this run.
                  </p>
                ) : (
                  <div className="space-y-6">
                    {/* Summary Header with Grade */}
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-5 border-b border-slate-800/80">
                      <div className="flex items-center gap-4">
                        <div
                          className={`h-16 w-16 rounded-lg border flex flex-col items-center justify-center shrink-0 ${GRADE_STYLES[headersResult.grade]}`}
                        >
                          <span className="font-mono text-2xl font-bold leading-none">
                            {headersResult.grade}
                          </span>
                          <span className="font-mono text-[10px] mt-1 tabular-nums opacity-85">
                            {headersResult.score}/100
                          </span>
                        </div>
                        <div className="min-w-0">
                          <div className="font-mono text-sm font-semibold text-slate-100 truncate">
                            {headersResult.url}
                          </div>
                          <div className="text-xs text-slate-400 font-mono mt-1 flex flex-wrap gap-x-3 gap-y-1 tabular-nums">
                            <span>HTTP {headersResult.statusCode}</span>
                            <span>·</span>
                            <span>IP {headersResult.resolvedIp}</span>
                            <span>·</span>
                            <span>{headersResult.missingCount} missing</span>
                          </div>
                          {headersResult.redirectLocation && (
                            <p className="font-mono text-[11px] text-amber-400/90 mt-1 truncate">
                              Redirect Location: {headersResult.redirectLocation}
                            </p>
                          )}
                        </div>
                      </div>

                      <div className="text-xs font-mono text-slate-400 space-y-1 shrink-0">
                        <div className="flex items-center gap-2">
                          <Server className="h-3.5 w-3.5 text-slate-500" />
                          <span>Server: {headersResult.disclosures.server || 'Suppressed'}</span>
                        </div>
                        <div className="pl-5">
                          X-Powered-By: {headersResult.disclosures.poweredBy || 'Suppressed'}
                        </div>
                      </div>
                    </div>

                    {/* Header Checks Table */}
                    <div className="divide-y divide-slate-800/80">
                      {headersResult.checks.map((check) => (
                        <div
                          key={check.key}
                          className="py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                        >
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2 text-xs">
                              {check.present ? (
                                <ShieldCheck className="h-4 w-4 text-emerald-400 shrink-0" />
                              ) : (
                                <ShieldAlert className="h-4 w-4 text-amber-400 shrink-0" />
                              )}
                              <span className="font-mono font-medium text-slate-100">
                                {check.label}
                              </span>
                              <span className="text-slate-600">·</span>
                              <span className={check.present ? 'text-emerald-400' : 'text-amber-400'}>
                                {check.present ? 'Present' : 'Missing'}
                              </span>
                              <span className="text-slate-600">·</span>
                              <span className="text-slate-500">{check.importance} priority</span>
                            </div>
                            {check.value ? (
                              <p className="font-mono text-[11px] text-slate-300 mt-1.5 pl-6 break-all">
                                {check.value}
                              </p>
                            ) : (
                              <p className="text-xs text-slate-400 mt-1 pl-6">
                                {check.recommendation}
                              </p>
                            )}
                          </div>

                          {!check.present && activeEngagement && (
                            <button
                              type="button"
                              onClick={() =>
                                handleLogMissingHeader(
                                  check.label,
                                  check.importance,
                                  check.recommendation,
                                )
                              }
                              className="self-start sm:self-center text-[11px] font-medium text-amber-400 hover:text-amber-300 border border-amber-500/30 rounded px-2.5 py-1 whitespace-nowrap shrink-0 cursor-pointer"
                            >
                              Log Finding
                            </button>
                          )}
                        </div>
                      ))}
                    </div>

                    {/* Warnings */}
                    {headersResult.warnings.length > 0 && (
                      <div className="pt-4 border-t border-slate-800/80 space-y-2">
                        <div className="flex items-center gap-2 text-xs font-semibold text-amber-400">
                          <AlertTriangle className="h-3.5 w-3.5" />
                          Warnings & Disclosures ({headersResult.warnings.length})
                        </div>
                        <ul className="space-y-1.5 text-xs text-slate-300">
                          {headersResult.warnings.map((w, i) => (
                            <li key={i} className="leading-relaxed">
                              · {w}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </>
            )}

            {/* DNS RECORDS TAB */}
            {activeResultTab === 'dns' && (
              <>
                {scanErrors.dns ? (
                  <div className="rounded border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300">
                    {scanErrors.dns}
                  </div>
                ) : !dnsResult ? (
                  <p className="text-xs text-slate-500 py-8 text-center">
                    DNS Records scan was not selected for this run.
                  </p>
                ) : (
                  <div className="space-y-6">
                    {/* SPF & DMARC Email Security Inspection */}
                    <div className="space-y-3 pb-5 border-b border-slate-800/80">
                      <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                        <Mail className="h-4 w-4 text-emerald-400" />
                        Email Security Posture (SPF & DMARC)
                      </div>

                      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                        <div className="border-t border-slate-800 pt-3 space-y-1.5">
                          <div className="flex items-center justify-between text-xs">
                            <span className="font-mono font-semibold text-slate-100">SPF Record</span>
                            <span
                              className={`font-mono font-medium ${EMAIL_STATUS_CLASS[dnsResult.emailSecurity.spf.status]}`}
                            >
                              {dnsResult.emailSecurity.spf.status}
                              {dnsResult.emailSecurity.spf.policy
                                ? ` · ${dnsResult.emailSecurity.spf.policy}`
                                : ''}
                            </span>
                          </div>
                          <p className="text-xs text-slate-400 leading-relaxed">
                            {dnsResult.emailSecurity.spf.assessment}
                          </p>
                          {dnsResult.emailSecurity.spf.record && (
                            <pre className="font-mono text-[11px] text-emerald-300/90 bg-[#0a0e17] border border-slate-800 rounded p-2.5 overflow-x-auto">
                              {dnsResult.emailSecurity.spf.record}
                            </pre>
                          )}
                        </div>

                        <div className="border-t border-slate-800 pt-3 space-y-1.5">
                          <div className="flex items-center justify-between text-xs">
                            <span className="font-mono font-semibold text-slate-100">
                              DMARC (_dmarc.{dnsResult.target})
                            </span>
                            <span
                              className={`font-mono font-medium ${EMAIL_STATUS_CLASS[dnsResult.emailSecurity.dmarc.status]}`}
                            >
                              {dnsResult.emailSecurity.dmarc.status}
                              {dnsResult.emailSecurity.dmarc.policy
                                ? ` · p=${dnsResult.emailSecurity.dmarc.policy}`
                                : ''}
                            </span>
                          </div>
                          <p className="text-xs text-slate-400 leading-relaxed">
                            {dnsResult.emailSecurity.dmarc.assessment}
                          </p>
                          {dnsResult.emailSecurity.dmarc.record && (
                            <pre className="font-mono text-[11px] text-emerald-300/90 bg-[#0a0e17] border border-slate-800 rounded p-2.5 overflow-x-auto">
                              {dnsResult.emailSecurity.dmarc.record}
                            </pre>
                          )}
                        </div>
                      </div>
                    </div>

                    {/* Native DNS Record Grid */}
                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
                      {[
                        { label: 'A (IPv4)', values: dnsResult.records.a },
                        { label: 'AAAA (IPv6)', values: dnsResult.records.aaaa },
                        {
                          label: 'MX',
                          values: dnsResult.records.mx.map((m) => `${m.priority}  ${m.exchange}`),
                        },
                        { label: 'NS', values: dnsResult.records.ns },
                        { label: 'CNAME', values: dnsResult.records.cname },
                        { label: 'TXT', values: dnsResult.records.txt },
                      ].map((group) => (
                        <div key={group.label} className="border-t border-slate-800 pt-3">
                          <div className="flex items-center justify-between text-[11px] font-medium text-slate-400 mb-2">
                            <span>{group.label}</span>
                            <span className="font-mono tabular-nums">{group.values.length}</span>
                          </div>
                          {group.values.length === 0 ? (
                            <p className="font-mono text-xs text-slate-600">No records found</p>
                          ) : (
                            <ul className="space-y-1.5 max-h-52 overflow-y-auto pr-1">
                              {group.values.map((val, idx) => (
                                <li
                                  key={`${group.label}-${idx}`}
                                  className="font-mono text-xs text-slate-200 break-all"
                                >
                                  {val}
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )}

            {/* SSL/TLS TAB */}
            {activeResultTab === 'ssl' && (
              <>
                {scanErrors.ssl ? (
                  <div className="rounded border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300">
                    {scanErrors.ssl}
                  </div>
                ) : !sslResult ? (
                  <p className="text-xs text-slate-500 py-8 text-center">
                    SSL/TLS scan was not selected for this run.
                  </p>
                ) : (
                  <div className="space-y-6">
                    {/* Top Countdown & Status */}
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-5 border-b border-slate-800/80">
                      <div className="flex items-center gap-3">
                        <Lock className={`h-5 w-5 ${SSL_STATUS_CLASS[sslResult.status]}`} />
                        <div>
                          <div className="flex items-center gap-2 text-sm font-semibold">
                            <span className="font-mono text-slate-100">{sslResult.target}</span>
                            <span className="text-slate-600">·</span>
                            <span className={SSL_STATUS_CLASS[sslResult.status]}>
                              {sslResult.status}
                            </span>
                          </div>
                          <div className="font-mono text-xs text-slate-400 mt-0.5">
                            {sslResult.protocol || 'Unknown protocol'}
                            {sslResult.cipher ? ` · ${sslResult.cipher}` : ''}
                          </div>
                        </div>
                      </div>

                      <div className="text-left sm:text-right">
                        <div
                          className={`font-mono text-3xl font-semibold tabular-nums leading-none ${SSL_STATUS_CLASS[sslResult.status]}`}
                        >
                          {sslResult.daysRemaining !== null
                            ? sslResult.daysRemaining < 0
                              ? `${sslResult.daysRemaining}d`
                              : `${sslResult.daysRemaining}d`
                            : 'N/A'}
                        </div>
                        <div className="text-[11px] text-slate-400 mt-1">
                          {sslResult.daysRemaining !== null && sslResult.daysRemaining < 0
                            ? 'Expired'
                            : 'Until expiration'}
                        </div>
                      </div>
                    </div>

                    {/* Certificate Metadata Grid */}
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-5 text-xs">
                      <div className="border-t border-slate-800 pt-3">
                        <div className="text-slate-500 mb-1">Issuer</div>
                        <div className="font-mono text-slate-100 break-words">
                          {sslResult.issuer}
                        </div>
                        {sslResult.issuerOrg && sslResult.issuerOrg !== sslResult.issuer && (
                          <div className="text-slate-400 mt-0.5">{sslResult.issuerOrg}</div>
                        )}
                      </div>

                      <div className="border-t border-slate-800 pt-3">
                        <div className="text-slate-500 mb-1">Subject</div>
                        <div className="font-mono text-slate-100 break-words">
                          {sslResult.subject}
                        </div>
                        {sslResult.subjectOrg && (
                          <div className="text-slate-400 mt-0.5">{sslResult.subjectOrg}</div>
                        )}
                      </div>

                      <div className="border-t border-slate-800 pt-3">
                        <div className="text-slate-500 mb-1">Chain Verification</div>
                        <div
                          className={`font-mono font-medium ${
                            sslResult.authorized ? 'text-emerald-400' : 'text-red-400'
                          }`}
                        >
                          {sslResult.authorized ? 'Trusted Chain' : 'Untrusted Chain'}
                        </div>
                        {sslResult.authorizationError && (
                          <div className="font-mono text-[11px] text-red-300 mt-0.5 break-all">
                            {sslResult.authorizationError}
                          </div>
                        )}
                      </div>

                      <div className="border-t border-slate-800 pt-3">
                        <div className="text-slate-500 mb-1">Valid From</div>
                        <div className="font-mono text-slate-200 tabular-nums">
                          {formatCertDate(sslResult.validFrom)}
                        </div>
                      </div>

                      <div className="border-t border-slate-800 pt-3">
                        <div className="text-slate-500 mb-1">Valid Until</div>
                        <div className="font-mono text-slate-200 tabular-nums">
                          {formatCertDate(sslResult.validTo)}
                        </div>
                      </div>

                      <div className="border-t border-slate-800 pt-3">
                        <div className="text-slate-500 mb-1">Resolved IP</div>
                        <div className="font-mono text-slate-200 tabular-nums">
                          {sslResult.resolvedIp}
                        </div>
                      </div>
                    </div>

                    {sslResult.fingerprint256 && (
                      <div className="border-t border-slate-800 pt-3 text-xs">
                        <div className="text-slate-500 mb-1">SHA-256 Fingerprint</div>
                        <div className="font-mono text-[11px] text-slate-300 break-all">
                          {sslResult.fingerprint256}
                        </div>
                      </div>
                    )}

                    {sslResult.altNames.length > 0 && (
                      <div className="border-t border-slate-800 pt-3 text-xs">
                        <div className="text-slate-500 mb-1.5">
                          Subject Alternative Names ({sslResult.altNames.length})
                        </div>
                        <div className="font-mono text-[11px] text-emerald-300/90 leading-relaxed break-words">
                          {sslResult.altNames.join(' · ')}
                        </div>
                      </div>
                    )}

                    {sslResult.warnings.length > 0 && (
                      <div className="pt-4 border-t border-slate-800/80 space-y-1.5">
                        <div className="flex items-center gap-2 text-xs font-semibold text-amber-400">
                          <AlertTriangle className="h-3.5 w-3.5" />
                          TLS Warnings
                        </div>
                        <ul className="space-y-1 text-xs text-slate-300">
                          {sslResult.warnings.map((w, idx) => (
                            <li key={idx}>· {w}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        </section>
      )}

      {/* Saved Recon History */}
      <section className="rounded-lg border border-slate-800 bg-[#0f1623] overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Saved Recon History</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              {activeEngagement
                ? `Showing scans saved under ${activeEngagement.projectName}`
                : 'Showing scans across all engagements'}
            </p>
          </div>
          <span className="font-mono text-xs text-slate-400 tabular-nums">
            {scopedScans.length} saved
          </span>
        </div>

        {scopedScans.length === 0 ? (
          <div className="py-12 px-6 text-center text-xs text-slate-500">
            No saved recon scans yet. Run selected checks above and click Save to Engagement.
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
                    <span className="text-slate-600">·</span>
                    <span className="text-slate-300">{scan.scanType}</span>
                    <span className="text-slate-600">·</span>
                    <span className="font-mono text-slate-400 tabular-nums">
                      {scan.resultCount} items
                    </span>
                    <span className="text-slate-600">·</span>
                    <span className="font-mono text-slate-500 tabular-nums">
                      {formatRelativeTime(scan.createdAt)}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 mt-1">{scan.summary}</p>
                  {scan.highlights.length > 0 && (
                    <div className="flex flex-wrap gap-x-4 gap-y-1 mt-1.5 font-mono text-[11px] text-slate-500">
                      {scan.highlights.slice(0, 6).map((h, i) => (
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

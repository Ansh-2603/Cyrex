import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronUp,
  ExternalLink,
  Flame,
  Link2,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import {
  CisaKevEntry,
  CveIntelItem,
  CveSearchResponse,
  Engagement,
  Finding,
  KevFeedResponse,
  SeverityLevel,
} from '../../types';
import { createFinding } from '../../lib/firestore';

interface ThreatIntelViewProps {
  activeEngagement: Engagement | null;
  findings: Finding[];
  onQuickCreateEngagement: () => void;
}

type IntelTab = 'search' | 'kev';

const QUICK_QUERIES = ['CVE-2024-3094', 'CVE-2021-44228', 'openssl', 'nginx'];

const SEVERITY_STYLES: Record<SeverityLevel, string> = {
  Critical: 'bg-red-500/15 text-red-300 border-red-500/40',
  High: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  Low: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  Info: 'bg-slate-700/40 text-slate-300 border-slate-600/60',
};

function isSafeExternalUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function formatDate(iso: string | null | undefined): string {
  if (!iso) return 'N/A';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso.slice(0, 10);
  return parsed.toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

export const ThreatIntelView: React.FC<ThreatIntelViewProps> = ({
  activeEngagement,
  findings,
  onQuickCreateEngagement,
}) => {
  const [tab, setTab] = useState<IntelTab>('search');
  const [queryInput, setQueryInput] = useState('');
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [searchResponse, setSearchResponse] = useState<CveSearchResponse | null>(null);
  const [expandedRefs, setExpandedRefs] = useState<Record<string, boolean>>({});

  const [kevData, setKevData] = useState<KevFeedResponse | null>(null);
  const [kevLoading, setKevLoading] = useState(false);
  const [kevError, setKevError] = useState<string | null>(null);
  const [kevFilter, setKevFilter] = useState('');
  const [ransomwareOnly, setRansomwareOnly] = useState(false);

  const [linkingId, setLinkingId] = useState<string | null>(null);
  const [justLinkedIds, setJustLinkedIds] = useState<Record<string, boolean>>({});
  const [notice, setNotice] = useState<string | null>(null);
  const [linkError, setLinkError] = useState<string | null>(null);

  const linkedCveSet = useMemo(() => {
    const set = new Set<string>();
    if (!activeEngagement) return set;
    for (const f of findings) {
      if (f.engagementId !== activeEngagement.id) continue;
      const haystack = `${f.title} ${f.cweId} ${f.description}`;
      const matches = haystack.match(/CVE-\d{4}-\d{4,}/gi);
      if (matches) {
        for (const m of matches) set.add(m.toUpperCase());
      }
    }
    return set;
  }, [activeEngagement, findings]);

  const loadKevFeed = useCallback(
    async (opts?: { refresh?: boolean; query?: string; ransomware?: boolean }) => {
      setKevLoading(true);
      setKevError(null);
      try {
        const params = new URLSearchParams();
        params.set('limit', '60');
        if (opts?.refresh) params.set('refresh', 'true');
        if (opts?.query) params.set('query', opts.query);
        if (opts?.ransomware) params.set('ransomware', 'true');
        const res = await fetch(`/api/intel/kev?${params.toString()}`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Could not load CISA KEV feed.');
        setKevData(data as KevFeedResponse);
      } catch (err) {
        setKevError(err instanceof Error ? err.message : 'Unable to reach CISA KEV feed.');
      } finally {
        setKevLoading(false);
      }
    },
    [],
  );

  // Warm the CISA KEV catalog on mount so KEV status is immediately visible
  useEffect(() => {
    void loadKevFeed();
  }, [loadKevFeed]);

  const handleSearch = async (overrideQuery?: string) => {
    const q = (overrideQuery ?? queryInput).trim();
    if (q.length < 2) {
      setSearchError('Enter a CVE ID (e.g. CVE-2024-3094) or at least 2 characters.');
      return;
    }
    if (overrideQuery !== undefined) {
      setQueryInput(overrideQuery);
    }
    setTab('search');
    setSearching(true);
    setSearchError(null);
    setNotice(null);
    setLinkError(null);
    try {
      const res = await fetch(`/api/intel/cve?query=${encodeURIComponent(q)}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'CVE lookup failed.');
      setSearchResponse(data as CveSearchResponse);
    } catch (err) {
      setSearchError(err instanceof Error ? err.message : 'Unable to query NIST NVD.');
    } finally {
      setSearching(false);
    }
  };

  const handleKevFilterSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void loadKevFeed({ query: kevFilter.trim(), ransomware: ransomwareOnly });
  };

  const handleLinkCve = async (item: CveIntelItem) => {
    if (!activeEngagement) {
      onQuickCreateEngagement();
      return;
    }
    setLinkingId(item.id);
    setLinkError(null);
    setNotice(null);
    try {
      const primaryCwe = item.cweIds[0] || item.kev?.cwes?.[0] || '';
      const cweLabel = primaryCwe ? `${item.id} (${primaryCwe})` : item.id;
      const summaryLine = item.kev
        ? `${item.id} — ${item.kev.vulnerabilityName}`
        : `${item.id} — ${item.description.slice(0, 110)}`;
      const title = summaryLine.length > 158 ? `${summaryLine.slice(0, 155)}...` : summaryLine;

      const descParts = [
        item.description,
        item.cvssVector ? `CVSS v${item.cvssVersion || '3.1'} Vector: ${item.cvssVector}` : '',
        item.kev
          ? `CISA KEV Alert: Actively exploited in the wild (Added ${item.kev.dateAdded}, Due ${item.kev.dueDate}). Ransomware campaign use: ${item.kev.knownRansomwareCampaignUse}.`
          : '',
        item.references.length > 0
          ? `References:\n${item.references.slice(0, 4).map((r) => `- ${r.url}`).join('\n')}`
          : '',
      ].filter(Boolean);

      const remediation = item.kev?.requiredAction
        ? `${item.kev.requiredAction} (CISA remediation due: ${item.kev.dueDate || 'ASAP'}).`
        : 'Review vendor advisories and apply the latest security patch or compensating controls for affected versions within scope.';

      await createFinding({
        engagementId: activeEngagement.id,
        title,
        severity: item.severity,
        cvssScore: item.cvssScore ?? 0,
        cweId: cweLabel.slice(0, 32),
        affectedAsset: activeEngagement.targetScope.slice(0, 250),
        description: descParts.join('\n\n').slice(0, 4000),
        remediation: remediation.slice(0, 4000),
        status: 'Open',
        source: 'Manual',
      });
      setJustLinkedIds((prev) => ({ ...prev, [item.id]: true }));
      setNotice(`Linked ${item.id} to "${activeEngagement.projectName}".`);
    } catch (err) {
      setLinkError(err instanceof Error ? err.message : 'Failed to link CVE to engagement.');
    } finally {
      setLinkingId(null);
    }
  };

  const handleLinkKevEntry = async (entry: CisaKevEntry) => {
    if (!activeEngagement) {
      onQuickCreateEngagement();
      return;
    }
    setLinkingId(entry.cveID);
    setLinkError(null);
    setNotice(null);
    try {
      const primaryCwe = entry.cwes[0] || '';
      const cweLabel = primaryCwe ? `${entry.cveID} (${primaryCwe})` : entry.cveID;
      const title = `${entry.cveID} — ${entry.vulnerabilityName}`.slice(0, 158);
      const description = [
        entry.shortDescription,
        `Affected Product: ${entry.vendorProject} ${entry.product}`,
        `CISA KEV Alert: Actively exploited in the wild (Added ${entry.dateAdded}, Remediation Due ${entry.dueDate}). Ransomware campaign use: ${entry.knownRansomwareCampaignUse}.`,
        entry.notes ? `Notes: ${entry.notes}` : '',
      ]
        .filter(Boolean)
        .join('\n\n')
        .slice(0, 4000);

      await createFinding({
        engagementId: activeEngagement.id,
        title,
        severity: 'High',
        cvssScore: 7.5,
        cweId: cweLabel.slice(0, 32),
        affectedAsset: activeEngagement.targetScope.slice(0, 250),
        description,
        remediation: entry.requiredAction.slice(0, 4000),
        status: 'Open',
        source: 'Manual',
      });
      setJustLinkedIds((prev) => ({ ...prev, [entry.cveID]: true }));
      setNotice(`Linked ${entry.cveID} (CISA KEV) to "${activeEngagement.projectName}".`);
    } catch (err) {
      setLinkError(err instanceof Error ? err.message : 'Failed to link KEV entry to engagement.');
    } finally {
      setLinkingId(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
            CVE &amp; Threat Intel
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Query live NIST NVD v2.0 advisories cross-referenced with CISA&apos;s Known Exploited Vulnerabilities catalog.
          </p>
        </div>

        {/* CISA KEV Sync Status */}
        <div className="flex flex-wrap items-center gap-2.5 text-xs">
          <div className="rounded-md border border-slate-800 bg-[#0f1623] px-3 py-1.5 flex items-center gap-2">
            <Flame className="h-3.5 w-3.5 text-red-400 shrink-0" />
            <span className="text-slate-400">CISA KEV:</span>
            <span className="font-mono text-slate-100 tabular-nums">
              {kevData ? `${kevData.totalCount.toLocaleString()} entries` : kevLoading ? 'Syncing...' : 'Unavailable'}
            </span>
          </div>
          <button
            type="button"
            onClick={() =>
              void loadKevFeed({
                refresh: true,
                query: kevFilter.trim() || undefined,
                ransomware: ransomwareOnly,
              })
            }
            disabled={kevLoading}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#0f1623] px-2.5 py-1.5 text-xs text-slate-200 hover:border-slate-500 disabled:opacity-50 cursor-pointer"
            title="Refresh CISA KEV catalog"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${kevLoading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* No Active Engagement Hint */}
      {!activeEngagement && (
        <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs text-amber-200">
          <span>
            No active engagement selected. Select or create an engagement to link CVEs directly as findings.
          </span>
          <button
            type="button"
            onClick={onQuickCreateEngagement}
            className="inline-flex items-center gap-1.5 rounded-md bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            New Engagement
          </button>
        </div>
      )}

      {notice && (
        <div className="rounded-md border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300">
          {notice}
        </div>
      )}
      {linkError && (
        <div className="rounded-md border border-red-500/35 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {linkError}
        </div>
      )}

      {/* Search Bar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void handleSearch();
        }}
        className="rounded-lg border border-slate-800 bg-[#0f1623] p-4 space-y-3"
      >
        <div className="flex flex-col sm:flex-row gap-2.5">
          <div className="relative flex-1">
            <Search className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="Search by CVE ID (e.g. CVE-2024-3094) or keyword (e.g. nginx, openssl)..."
              className="w-full rounded-md border border-slate-700 bg-[#0a0e17] pl-9 pr-3 py-2.5 text-sm font-mono text-slate-100 placeholder:font-sans placeholder:text-slate-500 focus:border-emerald-500"
            />
          </div>
          <button
            type="submit"
            disabled={searching}
            className="inline-flex items-center justify-center gap-2 rounded-md bg-emerald-500 px-5 py-2.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50 shrink-0 cursor-pointer"
          >
            {searching ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Search className="h-4 w-4" />
            )}
            {searching ? 'Querying NVD...' : 'Search NVD'}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-slate-500">Quick queries:</span>
          {QUICK_QUERIES.map((sample) => (
            <button
              key={sample}
              type="button"
              onClick={() => void handleSearch(sample)}
              className="font-mono text-[11px] rounded border border-slate-700/80 bg-[#0a0e17] px-2 py-1 text-slate-300 hover:border-emerald-500/50 hover:text-emerald-300 transition-colors cursor-pointer"
            >
              {sample}
            </button>
          ))}
        </div>
      </form>

      {/* Tabs */}
      <div className="flex items-center gap-1 border-b border-slate-800">
        <button
          type="button"
          onClick={() => setTab('search')}
          className={`px-4 py-2.5 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
            tab === 'search'
              ? 'border-emerald-500 text-emerald-400'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          NVD Lookup Results
          {searchResponse && (
            <span className="font-mono ml-2 text-[11px] text-slate-400 tabular-nums">
              ({searchResponse.results.length})
            </span>
          )}
        </button>
        <button
          type="button"
          onClick={() => setTab('kev')}
          className={`px-4 py-2.5 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
            tab === 'kev'
              ? 'border-red-500 text-red-400'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          CISA KEV Feed
          {kevData && (
            <span className="font-mono ml-2 text-[11px] text-slate-400 tabular-nums">
              ({kevData.totalCount.toLocaleString()})
            </span>
          )}
        </button>
      </div>

      {/* Tab 1: NVD Lookup Results */}
      {tab === 'search' && (
        <div className="space-y-4">
          {searchError && (
            <div className="rounded-md border border-red-500/35 bg-red-500/10 px-4 py-3 text-xs text-red-300">
              {searchError}
            </div>
          )}

          {searchResponse && (
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
              <span>
                Showing <span className="font-mono text-slate-200">{searchResponse.results.length}</span>{' '}
                of <span className="font-mono text-slate-200 tabular-nums">{searchResponse.totalResults.toLocaleString()}</span>{' '}
                matches for <span className="font-mono text-emerald-400">{searchResponse.query}</span>
              </span>
              <span className="font-mono text-[11px] text-slate-500">
                {searchResponse.cached ? 'Served from 15m cache' : 'Live NIST NVD v2.0'}
                {searchResponse.kevCatalogSynced ? ' · CISA KEV cross-referenced' : ''}
              </span>
            </div>
          )}

          {!searchResponse && !searching && !searchError && (
            <div className="rounded-lg border border-slate-800 bg-[#0f1623] py-16 px-4 text-center space-y-2">
              <ShieldAlert className="h-7 w-7 text-slate-600 mx-auto" />
              <p className="text-sm font-medium text-slate-200">
                Search NIST NVD v2.0 for vulnerability intelligence
              </p>
              <p className="text-xs text-slate-500 max-w-md mx-auto">
                Enter an exact CVE ID or software keyword above. Results are cached for 15 minutes and flagged automatically if listed in CISA&apos;s Known Exploited Vulnerabilities catalog.
              </p>
            </div>
          )}

          {searching && (
            <div className="rounded-lg border border-slate-800 bg-[#0f1623] py-14 flex flex-col items-center gap-3 text-xs text-slate-400">
              <Loader2 className="h-5 w-5 animate-spin text-emerald-400" />
              Querying NIST NVD v2.0 and cross-referencing CISA KEV...
            </div>
          )}

          {searchResponse && !searching && searchResponse.results.length === 0 && (
            <div className="rounded-lg border border-slate-800 bg-[#0f1623] py-12 text-center text-xs text-slate-400">
              No CVE records matched &ldquo;{searchResponse.query}&rdquo;.
            </div>
          )}

          {searchResponse && !searching && searchResponse.results.length > 0 && (
            <div className="space-y-4">
              {searchResponse.results.map((item) => {
                const isLinked = linkedCveSet.has(item.id) || Boolean(justLinkedIds[item.id]);
                const refsOpen = Boolean(expandedRefs[item.id]);
                return (
                  <article
                    key={item.id}
                    className={`rounded-lg border bg-[#0f1623] p-5 space-y-3 ${
                      item.kev ? 'border-red-500/45' : 'border-slate-800'
                    }`}
                  >
                    {/* Top row */}
                    <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                      <div className="space-y-1.5 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-base font-bold text-slate-50">
                            {item.id}
                          </span>

                          {/* CVSS Score Pill */}
                          <span
                            className={`font-mono text-[11px] font-semibold px-2 py-0.5 rounded border tabular-nums ${SEVERITY_STYLES[item.severity]}`}
                          >
                            {item.severity}
                            {item.cvssScore !== null
                              ? ` · CVSS ${item.cvssScore.toFixed(1)}${item.cvssVersion ? ` (v${item.cvssVersion})` : ''}`
                              : ''}
                          </span>

                          {/* Bright Red CISA KEV Badge */}
                          {item.kev && (
                            <span className="inline-flex items-center gap-1 font-mono text-[11px] font-bold px-2.5 py-0.5 rounded bg-red-600 text-white shadow-sm">
                              <Flame className="h-3 w-3 shrink-0" />
                              Actively Exploited (CISA KEV)
                            </span>
                          )}
                        </div>

                        <div className="font-mono text-[11px] text-slate-500 flex flex-wrap gap-x-2 gap-y-0.5">
                          <span>Published: {formatDate(item.published)}</span>
                          {item.cweIds.length > 0 && <span>· {item.cweIds.join(', ')}</span>}
                          {item.cvssVector && (
                            <span className="text-slate-600 truncate max-w-[360px]">
                              · {item.cvssVector}
                            </span>
                          )}
                        </div>
                      </div>

                      <button
                        type="button"
                        onClick={() => void handleLinkCve(item)}
                        disabled={linkingId === item.id || isLinked}
                        className={`inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-2 text-xs font-semibold shrink-0 transition-colors cursor-pointer disabled:cursor-default ${
                          isLinked
                            ? 'border border-emerald-500/40 bg-emerald-500/10 text-emerald-400'
                            : 'bg-emerald-500 text-slate-950 hover:bg-emerald-400 disabled:opacity-60'
                        }`}
                      >
                        {linkingId === item.id ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : isLinked ? (
                          <Check className="h-3.5 w-3.5" />
                        ) : (
                          <Link2 className="h-3.5 w-3.5" />
                        )}
                        {isLinked
                          ? 'Linked to Engagement'
                          : activeEngagement
                            ? 'Link to Active Engagement'
                            : 'Select Engagement to Link'}
                      </button>
                    </div>

                    {/* Description */}
                    <p className="text-xs text-slate-300 leading-relaxed">{item.description}</p>

                    {/* CISA KEV Details Box */}
                    {item.kev && (
                      <div className="rounded-md border border-red-500/35 bg-red-950/30 p-3.5 space-y-1.5 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-red-200 font-semibold">
                          <span>
                            {item.kev.vendorProject} {item.kev.product} — {item.kev.vulnerabilityName}
                          </span>
                          <span className="font-mono text-[11px] text-red-300">
                            Added: {item.kev.dateAdded} · Due: {item.kev.dueDate}
                          </span>
                        </div>
                        <p className="text-red-100/90 leading-relaxed">
                          <span className="font-semibold">Required Action:</span>{' '}
                          {item.kev.requiredAction}
                        </p>
                        {item.kev.knownRansomwareCampaignUse.toLowerCase() === 'known' && (
                          <div className="font-mono text-[11px] text-red-300 font-semibold">
                            Known to be used in ransomware campaigns.
                          </div>
                        )}
                      </div>
                    )}

                    {/* References Toggle */}
                    {item.references.length > 0 && (
                      <div className="pt-1 border-t border-slate-800/80">
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedRefs((prev) => ({ ...prev, [item.id]: !prev[item.id] }))
                          }
                          className="inline-flex items-center gap-1.5 text-[11px] font-medium text-slate-400 hover:text-emerald-400 cursor-pointer"
                        >
                          {refsOpen ? (
                            <ChevronUp className="h-3.5 w-3.5" />
                          ) : (
                            <ChevronDown className="h-3.5 w-3.5" />
                          )}
                          {refsOpen ? 'Hide' : 'Show'} References ({item.references.length})
                        </button>
                        {refsOpen && (
                          <ul className="mt-2 space-y-1.5">
                            {item.references
                              .filter((ref) => isSafeExternalUrl(ref.url))
                              .map((ref) => (
                                <li
                                  key={ref.url}
                                  className="flex items-center gap-2 text-[11px] min-w-0"
                                >
                                  <ExternalLink className="h-3 w-3 text-slate-500 shrink-0" />
                                  <a
                                    href={ref.url}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="font-mono text-emerald-400 hover:underline truncate"
                                  >
                                    {ref.url}
                                  </a>
                                  {ref.tags.length > 0 && (
                                    <span className="hidden sm:inline text-slate-500 shrink-0">
                                      ({ref.tags.slice(0, 2).join(', ')})
                                    </span>
                                  )}
                                </li>
                              ))}
                          </ul>
                        )}
                      </div>
                    )}
                  </article>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Tab 2: CISA KEV Feed */}
      {tab === 'kev' && (
        <div className="space-y-4">
          <form
            onSubmit={handleKevFilterSubmit}
            className="flex flex-col sm:flex-row sm:items-center gap-2.5"
          >
            <input
              type="text"
              value={kevFilter}
              onChange={(e) => setKevFilter(e.target.value)}
              placeholder="Filter by CVE ID, vendor, or product..."
              className="flex-1 rounded-md border border-slate-700 bg-[#0f1623] px-3 py-2 text-xs font-mono text-slate-100 placeholder:font-sans placeholder:text-slate-500 focus:border-emerald-500"
            />
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 px-2 cursor-pointer shrink-0">
              <input
                type="checkbox"
                checked={ransomwareOnly}
                onChange={(e) => {
                  const next = e.target.checked;
                  setRansomwareOnly(next);
                  void loadKevFeed({ query: kevFilter.trim() || undefined, ransomware: next });
                }}
                className="accent-red-500"
              />
              Ransomware only
            </label>
            <button
              type="submit"
              disabled={kevLoading}
              className="rounded-md border border-slate-700 bg-[#0f1623] px-4 py-2 text-xs font-medium text-slate-200 hover:border-slate-500 cursor-pointer shrink-0"
            >
              Filter
            </button>
          </form>

          {kevError && (
            <div className="rounded-md border border-red-500/35 bg-red-500/10 px-4 py-3 text-xs text-red-300">
              {kevError}
            </div>
          )}

          {kevData && (
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
              <span>
                Showing <span className="font-mono text-slate-200">{kevData.vulnerabilities.length}</span>{' '}
                of <span className="font-mono text-slate-200 tabular-nums">{kevData.matchedCount.toLocaleString()}</span>{' '}
                matching entries
              </span>
              <span className="font-mono text-[11px] text-slate-500">
                Catalog v{kevData.catalogVersion}
                {kevData.dateReleased ? ` · Released ${formatDate(kevData.dateReleased)}` : ''}
                {kevData.stale ? ' · stale cache' : kevData.cached ? ' · cached' : ' · live'}
              </span>
            </div>
          )}

          {kevLoading && !kevData && (
            <div className="rounded-lg border border-slate-800 bg-[#0f1623] py-14 flex flex-col items-center gap-3 text-xs text-slate-400">
              <Loader2 className="h-5 w-5 animate-spin text-red-400" />
              Fetching CISA Known Exploited Vulnerabilities catalog...
            </div>
          )}

          {kevData && (
            <div className="space-y-3">
              {kevData.vulnerabilities.map((entry) => {
                const isLinked =
                  linkedCveSet.has(entry.cveID) || Boolean(justLinkedIds[entry.cveID]);
                return (
                  <article
                    key={entry.cveID}
                    className="rounded-lg border border-slate-800 bg-[#0f1623] p-4 space-y-2.5"
                  >
                    <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() => void handleSearch(entry.cveID)}
                            className="font-mono text-sm font-bold text-slate-50 hover:text-emerald-400 cursor-pointer"
                            title="Open full NVD details for this CVE"
                          >
                            {entry.cveID}
                          </button>
                          <span className="inline-flex items-center gap-1 font-mono text-[10px] font-bold px-2 py-0.5 rounded bg-red-600 text-white">
                            <Flame className="h-2.5 w-2.5" />
                            Actively Exploited (CISA KEV)
                          </span>
                          {entry.knownRansomwareCampaignUse.toLowerCase() === 'known' && (
                            <span className="font-mono text-[10px] font-semibold px-2 py-0.5 rounded border border-amber-500/40 bg-amber-500/10 text-amber-300">
                              Ransomware
                            </span>
                          )}
                        </div>
                        <div className="text-xs font-medium text-slate-200">
                          {entry.vendorProject} {entry.product} — {entry.vulnerabilityName}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500">
                          Added {entry.dateAdded} · Due {entry.dueDate}
                          {entry.cwes.length > 0 ? ` · ${entry.cwes.join(', ')}` : ''}
                        </div>
                      </div>

                      <button
                        type="button"
                        onClick={() => void handleLinkKevEntry(entry)}
                        disabled={linkingId === entry.cveID || isLinked}
                        className={`inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold shrink-0 cursor-pointer disabled:cursor-default ${
                          isLinked
                            ? 'border border-emerald-500/40 bg-emerald-500/10 text-emerald-400'
                            : 'border border-slate-700 bg-[#0a0e17] text-slate-200 hover:border-emerald-500/50 hover:text-emerald-300'
                        }`}
                      >
                        {linkingId === entry.cveID ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : isLinked ? (
                          <Check className="h-3.5 w-3.5" />
                        ) : (
                          <Link2 className="h-3.5 w-3.5" />
                        )}
                        {isLinked ? 'Linked' : 'Link to Engagement'}
                      </button>
                    </div>

                    <p className="text-xs text-slate-300 leading-relaxed">
                      {entry.shortDescription}
                    </p>
                    <p className="text-[11px] text-slate-400">
                      <span className="font-semibold text-slate-300">Required Action:</span>{' '}
                      {entry.requiredAction}
                    </p>
                  </article>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

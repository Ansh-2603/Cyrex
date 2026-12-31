import React, { useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Cell,
} from 'recharts';
import {
  Plus,
  ArrowRight,
  Radar,
  Sparkles,
  Briefcase,
  AlertTriangle,
  Database,
  LayoutGrid,
  Network,
} from 'lucide-react';
import {
  ActivityLog,
  Engagement,
  Finding,
  NavTab,
  ReconScan,
  formatRelativeTime,
} from '../../types';
import { loadSampleEngagement } from '../../lib/firestore';
import { AttackSurfaceMap } from '../AttackSurfaceMap';

interface DashboardViewProps {
  engagements: Engagement[];
  findings: Finding[];
  reconScans: ReconScan[];
  activityLogs: ActivityLog[];
  activeEngagement: Engagement | null;
  loading: boolean;
  onNavigate: (tab: NavTab) => void;
  onQuickCreateEngagement: () => void;
  onSelectEngagement: (id: string) => void;
}

const SEVERITY_CONFIG = [
  { key: 'Critical', color: '#ef4444' },
  { key: 'High', color: '#f59e0b' },
  { key: 'Medium', color: '#eab308' },
  { key: 'Low', color: '#10b981' },
  { key: 'Info', color: '#64748b' },
] as const;

export const DashboardView: React.FC<DashboardViewProps> = ({
  engagements,
  findings,
  reconScans,
  activityLogs,
  activeEngagement,
  loading,
  onNavigate,
  onQuickCreateEngagement,
  onSelectEngagement,
}) => {
  const [dashboardTab, setDashboardTab] = useState<'overview' | 'map'>('overview');
  const [seeding, setSeeding] = useState(false);
  const [seedError, setSeedError] = useState<string | null>(null);

  const metrics = useMemo(() => {
    const activeEngagements = engagements.filter((e) => e.status === 'Active').length;
    const totalFindings = findings.length;
    const critHigh = findings.filter(
      (f) => f.severity === 'Critical' || f.severity === 'High',
    ).length;
    const scansRun = reconScans.length;
    return { activeEngagements, totalFindings, critHigh, scansRun };
  }, [engagements, findings, reconScans]);

  const severityData = useMemo(() => {
    return SEVERITY_CONFIG.map(({ key, color }) => ({
      severity: key,
      count: findings.filter((f) => f.severity === key).length,
      color,
    }));
  }, [findings]);

  const handleLoadSample = async () => {
    setSeedError(null);
    setSeeding(true);
    try {
      const id = await loadSampleEngagement();
      onSelectEngagement(id);
    } catch (err) {
      setSeedError(err instanceof Error ? err.message : 'Could not load sample engagement.');
    } finally {
      setSeeding(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="h-8 w-56 bg-slate-800/60 rounded animate-pulse" />
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="h-28 rounded-lg border border-slate-800 bg-[#0f1623] animate-pulse" />
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 h-80 rounded-lg border border-slate-800 bg-[#0f1623] animate-pulse" />
          <div className="lg:col-span-5 h-80 rounded-lg border border-slate-800 bg-[#0f1623] animate-pulse" />
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">Dashboard</h1>
          <p className="text-sm text-slate-400 mt-1">
            {activeEngagement
              ? `Workspace overview · Active scope: ${activeEngagement.targetScope}`
              : 'Overview of authorized engagements, discovered vulnerabilities, and reconnaissance activity.'}
          </p>
        </div>
        <div className="flex items-center gap-2.5 shrink-0">
          {engagements.length === 0 && (
            <button
              type="button"
              onClick={handleLoadSample}
              disabled={seeding}
              className="inline-flex items-center gap-2 rounded-md border border-slate-700 bg-[#0f1623] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-slate-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60"
            >
              <Database className="h-3.5 w-3.5 text-amber-400" />
              {seeding ? 'Loading Sample...' : 'Load Sample Engagement'}
            </button>
          )}
          <button
            type="button"
            onClick={onQuickCreateEngagement}
            className="inline-flex items-center gap-2 rounded-md bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            New Engagement
          </button>
        </div>
      </div>

      {seedError && (
        <div className="rounded border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {seedError}
        </div>
      )}

      {/* Dashboard View Tabs */}
      <div className="flex items-center gap-1 border-b border-slate-800">
        <button
          type="button"
          onClick={() => setDashboardTab('overview')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
            dashboardTab === 'overview'
              ? 'border-emerald-500 text-emerald-400'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <LayoutGrid className="h-3.5 w-3.5" />
          Overview
        </button>
        <button
          type="button"
          onClick={() => setDashboardTab('map')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
            dashboardTab === 'map'
              ? 'border-emerald-500 text-emerald-400'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Network className="h-3.5 w-3.5" />
          Attack Surface Map
          {activeEngagement && (
            <span className="font-mono text-[11px] text-slate-500 tabular-nums">
              (
              {reconScans.filter((s) => s.engagementId === activeEngagement.id).length +
                findings.filter((f) => f.engagementId === activeEngagement.id).length}
              )
            </span>
          )}
        </button>
      </div>

      {dashboardTab === 'map' ? (
        <AttackSurfaceMap
          engagement={activeEngagement}
          reconScans={reconScans}
          findings={findings}
          onNavigate={onNavigate}
          onQuickCreateEngagement={onQuickCreateEngagement}
        />
      ) : (
        <>
      {/* 4 KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Active Engagements</span>
            <Briefcase className="h-4 w-4 text-emerald-400/80" />
          </div>
          <div className="mt-4 flex items-baseline justify-between gap-2">
            <span className="font-mono text-3xl font-semibold text-slate-50 tabular-nums">
              {metrics.activeEngagements}
            </span>
            <span className="font-mono text-xs text-slate-400 tabular-nums">
              {engagements.length} total
            </span>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Total Findings</span>
            <Sparkles className="h-4 w-4 text-slate-400" />
          </div>
          <div className="mt-4 flex items-baseline justify-between gap-2">
            <span className="font-mono text-3xl font-semibold text-slate-50 tabular-nums">
              {metrics.totalFindings}
            </span>
            <span className="font-mono text-xs text-emerald-400 tabular-nums">
              {findings.filter((f) => f.status === 'Remediated').length} remediated
            </span>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Critical / High</span>
            <AlertTriangle className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-4 flex items-baseline justify-between gap-2">
            <span className="font-mono text-3xl font-semibold text-amber-400 tabular-nums">
              {metrics.critHigh}
            </span>
            <span className="font-mono text-xs text-red-400 tabular-nums">
              {findings.filter((f) => f.severity === 'Critical').length} critical
            </span>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Recon Scans Run</span>
            <Radar className="h-4 w-4 text-emerald-400/80" />
          </div>
          <div className="mt-4 flex items-baseline justify-between gap-2">
            <span className="font-mono text-3xl font-semibold text-slate-50 tabular-nums">
              {metrics.scansRun}
            </span>
            <span className="font-mono text-xs text-slate-400 tabular-nums">
              saved checks
            </span>
          </div>
        </div>
      </div>

      {/* Main Split: Severity Distribution Chart + Recent Activity Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Severity Distribution Bar Chart */}
        <section className="lg:col-span-7 rounded-lg border border-slate-800 bg-[#0f1623] p-6 flex flex-col">
          <div className="flex items-start justify-between gap-4 mb-6">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Severity Distribution</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Breakdown of logged findings across all authorized engagements
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('analyzer')}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 hover:text-emerald-300 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Open Analyzer
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="flex-1 min-h-[260px] w-full">
            {findings.length === 0 ? (
              <div className="h-full min-h-[260px] flex flex-col items-center justify-center text-center border border-dashed border-slate-800 rounded-md px-6">
                <p className="text-sm font-medium text-slate-300">No findings recorded yet</p>
                <p className="text-xs text-slate-500 mt-1 max-w-sm">
                  Analyze code or HTTP traffic in the AI Vuln Analyzer, run a header check, or load
                  a sample engagement to populate the distribution chart.
                </p>
              </div>
            ) : (
              <ResponsiveContainer width="100%" height={260}>
                <BarChart data={severityData} margin={{ top: 8, right: 12, left: -18, bottom: 4 }}>
                  <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="severity"
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 12, fontFamily: 'JetBrains Mono' }}
                    axisLine={{ stroke: '#1e293b' }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 12, fontFamily: 'JetBrains Mono' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: 'rgba(148, 163, 184, 0.06)' }}
                    contentStyle={{
                      backgroundColor: '#0a0e17',
                      border: '1px solid #1e293b',
                      borderRadius: '6px',
                      fontFamily: 'JetBrains Mono',
                      fontSize: '12px',
                      color: '#f1f5f9',
                    }}
                    formatter={(value) => [Number(value ?? 0), 'Findings']}
                  />
                  <Bar dataKey="count" radius={[4, 4, 0, 0]} maxBarSize={54}>
                    {severityData.map((entry) => (
                      <Cell key={entry.severity} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>

          <div className="mt-4 pt-4 border-t border-slate-800/80 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs font-mono text-slate-400">
            {severityData.map((item) => (
              <div key={item.severity} className="flex items-center gap-2 tabular-nums">
                <span
                  className="inline-block h-2.5 w-2.5 rounded-sm shrink-0"
                  style={{ backgroundColor: item.color }}
                />
                <span>{item.severity}</span>
                <span className="text-slate-200">{item.count}</span>
              </div>
            ))}
          </div>
        </section>

        {/* Recent Activity Feed */}
        <section className="lg:col-span-5 rounded-lg border border-slate-800 bg-[#0f1623] p-6 flex flex-col">
          <div className="flex items-start justify-between gap-4 mb-4">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Recent Activity</h2>
              <p className="text-xs text-slate-400 mt-0.5">Live event log synced from Firestore</p>
            </div>
            <span className="font-mono text-[11px] text-slate-500 tabular-nums whitespace-nowrap">
              {activityLogs.length} events
            </span>
          </div>

          {activityLogs.length === 0 ? (
            <div className="flex-1 min-h-[240px] flex flex-col items-center justify-center text-center border border-dashed border-slate-800 rounded-md px-6">
              <p className="text-sm font-medium text-slate-300">No activity yet</p>
              <p className="text-xs text-slate-500 mt-1">
                Actions such as creating engagements, saving recon scans, and logging findings will
                appear here.
              </p>
            </div>
          ) : (
            <ul className="divide-y divide-slate-800/80 overflow-y-auto max-h-[340px] -mx-2 px-2">
              {activityLogs.map((log) => (
                <li key={log.id} className="py-3 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-xs text-slate-200 font-medium">
                      <span className="truncate">{log.action}</span>
                    </div>
                    {log.detail && (
                      <p className="font-mono text-[11px] text-slate-400 truncate mt-0.5">
                        {log.detail}
                      </p>
                    )}
                    <div className="flex items-center gap-2 text-[11px] text-slate-500 mt-1">
                      <span className="capitalize">{log.category}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">
                        {formatRelativeTime(log.createdAt)}
                      </span>
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      {/* Quick Action Row */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-1">
        <button
          type="button"
          onClick={() => onNavigate('recon')}
          className="text-left rounded-lg border border-slate-800 bg-[#0f1623] hover:border-emerald-500/40 p-5 transition-colors group cursor-pointer"
        >
          <div className="flex items-center justify-between mb-2">
            <span className="text-sm font-semibold text-slate-100">Recon & OSINT</span>
            <ArrowRight className="h-4 w-4 text-slate-500 group-hover:text-emerald-400 transition-colors" />
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Inspect public DNS records, TLS certificates, HTTP security headers, and subdomains.
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('analyzer')}
          className="text-left rounded-lg border border-slate-800 bg-[#0f1623] hover:border-emerald-500/40 p-5 transition-colors group cursor-pointer"
        >
          <div className="flex items-center justify-between mb-2">
            <span className="text-sm font-semibold text-slate-100">AI Vuln Analyzer</span>
            <ArrowRight className="h-4 w-4 text-slate-500 group-hover:text-emerald-400 transition-colors" />
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Paste source snippets, configs, or HTTP traffic for structured CWE and CVSS review.
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('reports')}
          className="text-left rounded-lg border border-slate-800 bg-[#0f1623] hover:border-emerald-500/40 p-5 transition-colors group cursor-pointer"
        >
          <div className="flex items-center justify-between mb-2">
            <span className="text-sm font-semibold text-slate-100">Reports</span>
            <ArrowRight className="h-4 w-4 text-slate-500 group-hover:text-emerald-400 transition-colors" />
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Generate executive summaries and export Markdown or print-ready assessment reports.
          </p>
        </button>
      </div>
        </>
      )}
    </div>
  );
};

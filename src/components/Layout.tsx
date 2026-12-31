import React, { useEffect, useRef, useState } from 'react';
import { User } from 'firebase/auth';
import {
  LayoutDashboard,
  Briefcase,
  Radar,
  Sparkles,
  Wrench,
  FileText,
  PanelLeftClose,
  PanelLeftOpen,
  ShieldCheck,
  ShieldAlert,
  ArrowLeftRight,
  ChevronDown,
  LogOut,
  Menu,
  X,
  Check,
  Plus,
} from 'lucide-react';
import { Engagement, NavTab } from '../types';
import { CyrexMark } from './AuthGate';

interface LayoutProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  user: User;
  onSignOut: () => void;
  engagements: Engagement[];
  activeEngagement: Engagement | null;
  onSelectEngagement: (id: string) => void;
  onQuickCreateEngagement: () => void;
  children: React.ReactNode;
}

const NAV_ITEMS: Array<{
  id: NavTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'engagements', label: 'Engagements', icon: Briefcase },
  { id: 'recon', label: 'Recon & OSINT', icon: Radar },
  { id: 'repeater', label: 'HTTP Repeater', icon: ArrowLeftRight },
  { id: 'analyzer', label: 'AI Vuln Analyzer', icon: Sparkles },
  { id: 'payloads', label: 'Payload Toolkit', icon: Wrench },
  { id: 'intel', label: 'CVE & Threat Intel', icon: ShieldAlert },
  { id: 'reports', label: 'Reports', icon: FileText },
];

export const Layout: React.FC<LayoutProps> = ({
  activeTab,
  onSelectTab,
  user,
  onSignOut,
  engagements,
  activeEngagement,
  onSelectEngagement,
  onQuickCreateEngagement,
  children,
}) => {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [scopeMenuOpen, setScopeMenuOpen] = useState(false);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const scopeRef = useRef<HTMLDivElement>(null);
  const profileRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (scopeRef.current && !scopeRef.current.contains(event.target as Node)) {
        setScopeMenuOpen(false);
      }
      if (profileRef.current && !profileRef.current.contains(event.target as Node)) {
        setProfileMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const handleNavClick = (tab: NavTab) => {
    onSelectTab(tab);
    setMobileOpen(false);
  };

  const userInitial = (user.displayName || user.email || 'U').slice(0, 1).toUpperCase();

  return (
    <div className="min-h-screen bg-[#0a0e17] text-slate-100 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/70 lg:hidden"
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Left Collapsible Sidebar */}
      <aside
        className={`no-print fixed inset-y-0 left-0 z-50 flex flex-col border-r border-slate-800/90 bg-[#0d1320] transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
          mobileOpen ? 'translate-x-0 w-64' : '-translate-x-full'
        } ${collapsed ? 'lg:w-[68px]' : 'lg:w-[244px]'}`}
      >
        {/* Brand */}
        <div className="h-14 border-b border-slate-800/90 px-4 flex items-center justify-between shrink-0">
          <button
            type="button"
            onClick={() => handleNavClick('dashboard')}
            className="flex items-center gap-2.5 min-w-0 cursor-pointer"
          >
            <CyrexMark className="h-6 w-6 shrink-0" />
            {!collapsed && (
              <span className="text-base font-semibold tracking-tight text-slate-50 whitespace-nowrap truncate">
                Cyrex
              </span>
            )}
          </button>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="lg:hidden p-1.5 text-slate-400 hover:text-slate-100 cursor-pointer"
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 py-4 px-2.5 space-y-1 overflow-y-auto" aria-label="Main navigation">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
            const active = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => handleNavClick(id)}
                title={collapsed ? label : undefined}
                className={`w-full flex items-center gap-3 rounded-md px-2.5 py-2.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? 'bg-emerald-500/12 text-emerald-400'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50'
                } ${collapsed ? 'justify-center px-0' : ''}`}
              >
                <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-emerald-400' : 'text-slate-400'}`} />
                {!collapsed && <span className="truncate">{label}</span>}
              </button>
            );
          })}
        </nav>

        {/* Collapse Button (Desktop) */}
        <div className="hidden lg:flex border-t border-slate-800/90 p-2.5 shrink-0">
          <button
            type="button"
            onClick={() => setCollapsed((prev) => !prev)}
            className={`w-full flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 transition-colors cursor-pointer ${
              collapsed ? 'justify-center px-0' : ''
            }`}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? (
              <PanelLeftOpen className="h-4 w-4 shrink-0" />
            ) : (
              <>
                <PanelLeftClose className="h-4 w-4 shrink-0" />
                <span className="whitespace-nowrap">Collapse Sidebar</span>
              </>
            )}
          </button>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Header Bar */}
        <header className="no-print sticky top-0 z-30 h-14 border-b border-slate-800/90 bg-[#0a0e17]/95 backdrop-blur px-4 lg:px-6 flex items-center justify-between gap-4">
          {/* Left: Mobile Trigger + Active Engagement Scope Selector */}
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 -ml-2 text-slate-400 hover:text-slate-100 cursor-pointer"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>

            <div className="relative min-w-0" ref={scopeRef}>
              <button
                type="button"
                onClick={() => setScopeMenuOpen((prev) => !prev)}
                className="flex items-center gap-2.5 rounded-md border border-slate-800 bg-[#0f1623] hover:border-slate-700 px-3 py-1.5 text-left transition-colors max-w-[260px] sm:max-w-[420px] cursor-pointer"
              >
                <div className="min-w-0 flex items-center gap-2">
                  <span className="text-xs text-slate-500 whitespace-nowrap hidden sm:inline">
                    Scope:
                  </span>
                  {activeEngagement ? (
                    <span className="text-xs font-medium text-slate-100 truncate whitespace-nowrap">
                      {activeEngagement.projectName}
                    </span>
                  ) : (
                    <span className="text-xs text-slate-400 truncate whitespace-nowrap">
                      No engagement selected
                    </span>
                  )}
                  {activeEngagement && (
                    <span className="hidden md:inline font-mono text-[11px] text-emerald-400/90 truncate max-w-[180px]">
                      {activeEngagement.targetScope}
                    </span>
                  )}
                </div>
                <ChevronDown className="h-3.5 w-3.5 text-slate-400 shrink-0" />
              </button>

              {scopeMenuOpen && (
                <div className="absolute left-0 mt-1.5 w-80 max-w-[90vw] rounded-lg border border-slate-800 bg-[#0f1623] shadow-xl py-1.5 z-50">
                  <div className="px-3 py-1.5 text-[11px] font-medium text-slate-500 border-b border-slate-800/80">
                    Authorized Engagement Scopes
                  </div>
                  <div className="max-h-64 overflow-y-auto py-1">
                    {engagements.length === 0 ? (
                      <div className="px-3 py-4 text-xs text-slate-400 text-center">
                        No engagements created yet.
                      </div>
                    ) : (
                      engagements.map((eng) => {
                        const isSelected = activeEngagement?.id === eng.id;
                        return (
                          <button
                            key={eng.id}
                            type="button"
                            onClick={() => {
                              onSelectEngagement(eng.id);
                              setScopeMenuOpen(false);
                            }}
                            className={`w-full px-3 py-2 text-left flex items-start justify-between gap-2 transition-colors cursor-pointer ${
                              isSelected
                                ? 'bg-emerald-500/10 text-slate-100'
                                : 'text-slate-300 hover:bg-slate-800/60'
                            }`}
                          >
                            <div className="min-w-0">
                              <div className="text-xs font-medium truncate">
                                {eng.projectName}
                              </div>
                              <div className="font-mono text-[11px] text-slate-400 truncate mt-0.5">
                                {eng.targetScope}
                              </div>
                            </div>
                            {isSelected && (
                              <Check className="h-3.5 w-3.5 text-emerald-400 shrink-0 mt-0.5" />
                            )}
                          </button>
                        );
                      })
                    )}
                  </div>
                  <div className="border-t border-slate-800/80 pt-1 px-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        setScopeMenuOpen(false);
                        onQuickCreateEngagement();
                      }}
                      className="w-full flex items-center gap-2 rounded px-2.5 py-2 text-xs font-medium text-emerald-400 hover:bg-emerald-500/10 transition-colors cursor-pointer"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      New Engagement
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Right: Subtle Authorized Testing Only badge + User Profile */}
          <div className="flex items-center gap-3 shrink-0">
            <span className="hidden sm:inline-flex items-center gap-1.5 text-[11px] font-mono text-amber-400/90 border border-amber-500/25 bg-amber-500/5 px-2.5 py-1 rounded whitespace-nowrap shrink-0">
              <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
              Authorized Testing Only
            </span>

            <div className="relative" ref={profileRef}>
              <button
                type="button"
                onClick={() => setProfileMenuOpen((prev) => !prev)}
                className="flex items-center gap-2 rounded-md px-1.5 py-1 hover:bg-slate-800/60 transition-colors cursor-pointer"
                aria-label="User profile menu"
              >
                {user.photoURL ? (
                  <img
                    src={user.photoURL}
                    alt={user.displayName || 'Researcher'}
                    referrerPolicy="no-referrer"
                    className="h-7 w-7 rounded-full border border-slate-700 object-cover"
                  />
                ) : (
                  <div className="h-7 w-7 rounded-full bg-emerald-500/20 border border-emerald-500/40 flex items-center justify-center text-xs font-semibold text-emerald-300">
                    {userInitial}
                  </div>
                )}
                <span className="hidden md:inline text-xs font-medium text-slate-200 max-w-[140px] truncate whitespace-nowrap">
                  {user.displayName || user.email?.split('@')[0] || 'Researcher'}
                </span>
              </button>

              {profileMenuOpen && (
                <div className="absolute right-0 mt-1.5 w-60 rounded-lg border border-slate-800 bg-[#0f1623] shadow-xl py-1.5 z-50">
                  <div className="px-3.5 py-2 border-b border-slate-800/80">
                    <div className="text-xs font-medium text-slate-100 truncate">
                      {user.displayName || 'Security Researcher'}
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 truncate mt-0.5">
                      {user.email}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setProfileMenuOpen(false);
                      onSignOut();
                    }}
                    className="w-full flex items-center gap-2 px-3.5 py-2 text-xs text-slate-300 hover:bg-slate-800/60 hover:text-red-300 transition-colors cursor-pointer"
                  >
                    <LogOut className="h-3.5 w-3.5" />
                    Sign Out
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Workspace Content */}
        <main className="print-main flex-1 w-full max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 py-6">
          {children}
        </main>
      </div>
    </div>
  );
};

import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Loader2,
  Send,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import { Engagement, Finding, ReconScan } from '../types';
import { MarkdownRenderer } from './MarkdownRenderer';

interface AiCopilotDrawerProps {
  activeEngagement: Engagement | null;
  findings: Finding[];
  reconScans: ReconScan[];
}

interface CopilotMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
}

const QUICK_ACTIONS = [
  'Suggest next recon steps for this target',
  'Generate remediation code patches for High/Critical findings',
  'Map current findings to MITRE ATT&CK tactics',
  'Draft a client-ready fix verification checklist',
] as const;

function makeId(): string {
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
}

export const AiCopilotDrawer: React.FC<AiCopilotDrawerProps> = ({
  activeEngagement,
  findings,
  reconScans,
}) => {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState('');
  const [messages, setMessages] = useState<CopilotMessage[]>([]);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const bottomRef = useRef<HTMLDivElement>(null);

  const scopedFindings = useMemo(
    () => (activeEngagement ? findings.filter((f) => f.engagementId === activeEngagement.id) : []),
    [activeEngagement, findings],
  );

  const scopedScans = useMemo(
    () => (activeEngagement ? reconScans.filter((s) => s.engagementId === activeEngagement.id) : []),
    [activeEngagement, reconScans],
  );

  useEffect(() => {
    if (open) {
      bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  }, [messages, sending, open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open]);

  const sendMessage = async (rawText: string) => {
    const prompt = rawText.trim();
    if (!prompt || sending) return;

    const userMsg: CopilotMessage = { id: makeId(), role: 'user', content: prompt };
    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setInput('');
    setError(null);
    setSending(true);

    const contextPayload = activeEngagement
      ? {
          projectName: activeEngagement.projectName,
          clientName: activeEngagement.clientName,
          targetScope: activeEngagement.targetScope,
          rulesOfEngagement: activeEngagement.rulesOfEngagement,
          status: activeEngagement.status,
          findings: scopedFindings.slice(0, 40).map((f) => ({
            title: f.title,
            severity: f.severity,
            cvssScore: f.cvssScore,
            cweId: f.cweId || undefined,
            affectedAsset: f.affectedAsset || undefined,
            status: f.status,
            remediation: f.remediation ? f.remediation.slice(0, 500) : undefined,
          })),
          reconScans: scopedScans.slice(0, 20).map((s) => ({
            target: s.target,
            scanType: s.scanType,
            status: s.status,
            summary: s.summary.slice(0, 450),
            highlights: s.highlights.slice(0, 6).map((h) => h.slice(0, 220)),
          })),
        }
      : null;

    try {
      const res = await fetch('/api/ai/copilot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          messages: nextHistory.slice(-14).map((m) => ({
            role: m.role,
            content: m.content,
          })),
          context: contextPayload,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Copilot request failed.');
      }
      setMessages((prev) => [
        ...prev,
        { id: makeId(), role: 'assistant', content: data.reply as string },
      ]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach Cyrex AI Copilot.');
    } finally {
      setSending(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void sendMessage(input);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      void sendMessage(input);
    }
  };

  return (
    <>
      {/* Floating Bottom-Right Trigger Button */}
      {!open && (
        <button
          type="button"
          onClick={() => setOpen(true)}
          aria-label="Open Cyrex AI Copilot"
          className="no-print fixed bottom-5 right-5 z-40 inline-flex items-center gap-2 rounded-full border border-emerald-500/50 bg-[#0f1623] px-4 py-2.5 text-xs font-semibold text-emerald-300 shadow-[0_8px_28px_rgba(0,0,0,0.55)] hover:border-emerald-400 hover:bg-[#131d2f] transition-colors cursor-pointer"
        >
          <Sparkles className="h-4 w-4 text-emerald-400" />
          <span>Cyrex AI Copilot</span>
        </button>
      )}

      {/* Subtle Mobile Backdrop */}
      {open && (
        <div
          className="no-print fixed inset-0 z-40 bg-black/50 lg:hidden"
          onClick={() => setOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Collapsible Right-Side Copilot Drawer */}
      <aside
        aria-label="Cyrex AI Copilot"
        className={`no-print fixed inset-y-0 right-0 z-50 w-full sm:w-[440px] max-w-full border-l border-slate-800 bg-[#0b101b] shadow-2xl flex flex-col transition-transform duration-200 ${
          open ? 'translate-x-0' : 'translate-x-full pointer-events-none'
        }`}
      >
        {/* Drawer Header */}
        <div className="px-4 py-3.5 border-b border-slate-800 bg-[#0f1623] flex items-start justify-between gap-3 shrink-0">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-emerald-400 shrink-0" />
              <h2 className="text-sm font-semibold text-slate-50 truncate">
                Cyrex AI Copilot
              </h2>
            </div>
            <div className="font-mono text-[10px] text-slate-400 mt-1 truncate">
              {activeEngagement
                ? `Context: ${activeEngagement.targetScope} · ${scopedFindings.length} findings · ${scopedScans.length} scans`
                : 'No active engagement selected'}
            </div>
          </div>

          <div className="flex items-center gap-1 shrink-0">
            {messages.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setMessages([]);
                  setError(null);
                }}
                title="Clear conversation"
                aria-label="Clear conversation"
                className="p-1.5 rounded text-slate-400 hover:text-red-400 hover:bg-slate-800/70 cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            )}
            <button
              type="button"
              onClick={() => setOpen(false)}
              title="Close Copilot"
              aria-label="Close Copilot"
              className="p-1.5 rounded text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 cursor-pointer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Message Feed */}
        <div className="flex-1 overflow-y-auto p-4 space-y-4">
          {messages.length === 0 ? (
            <div className="py-10 px-3 text-center space-y-2.5">
              <div className="mx-auto h-10 w-10 rounded-full border border-emerald-500/30 bg-emerald-500/10 flex items-center justify-center">
                <Sparkles className="h-5 w-5 text-emerald-400" />
              </div>
              <p className="text-sm font-medium text-slate-200">
                Engagement-Aware Security Assistant
              </p>
              <p className="text-xs text-slate-400 leading-relaxed max-w-xs mx-auto">
                Every prompt automatically attaches your active Target Scope, latest Recon results, and logged Findings. Use a quick-action chip below or ask anything.
              </p>
            </div>
          ) : (
            messages.map((msg) => (
              <div
                key={msg.id}
                className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
              >
                {msg.role === 'user' ? (
                  <div className="max-w-[85%] rounded-lg bg-emerald-500/15 border border-emerald-500/30 px-3.5 py-2.5 text-xs text-slate-100 leading-relaxed whitespace-pre-wrap">
                    {msg.content}
                  </div>
                ) : (
                  <div className="w-full rounded-lg border border-slate-800 bg-[#0f1623] px-3.5 py-3">
                    <MarkdownRenderer content={msg.content} />
                  </div>
                )}
              </div>
            ))
          )}

          {sending && (
            <div className="rounded-lg border border-slate-800 bg-[#0f1623] px-3.5 py-3 inline-flex items-center gap-2 text-xs text-slate-400">
              <Loader2 className="h-3.5 w-3.5 animate-spin text-emerald-400" />
              Analyzing engagement context...
            </div>
          )}

          {error && (
            <div className="rounded-md border border-red-500/35 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {error}
            </div>
          )}

          <div ref={bottomRef} />
        </div>

        {/* Quick-Action Chips + Composer */}
        <div className="border-t border-slate-800 bg-[#0f1623] p-3 space-y-2.5 shrink-0">
          <div className="flex flex-wrap gap-1.5">
            {QUICK_ACTIONS.map((prompt) => (
              <button
                key={prompt}
                type="button"
                disabled={sending}
                onClick={() => void sendMessage(prompt)}
                className="text-left rounded border border-slate-700/80 bg-[#0a0e17] px-2.5 py-1.5 text-[11px] text-slate-300 hover:border-emerald-500/50 hover:text-emerald-300 disabled:opacity-45 transition-colors cursor-pointer"
              >
                {prompt}
              </button>
            ))}
          </div>

          <form onSubmit={handleSubmit} className="flex items-end gap-2">
            <textarea
              rows={2}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder="Ask Copilot about scope, recon, patches, or ATT&CK..."
              className="flex-1 rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 resize-none"
            />
            <button
              type="submit"
              disabled={sending || !input.trim()}
              aria-label="Send message"
              className="h-[52px] w-10 rounded-md bg-emerald-500 text-slate-950 hover:bg-emerald-400 disabled:opacity-40 flex items-center justify-center shrink-0 cursor-pointer"
            >
              {sending ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Send className="h-4 w-4" />
              )}
            </button>
          </form>
        </div>
      </aside>
    </>
  );
};

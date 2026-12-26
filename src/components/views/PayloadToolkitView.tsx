import React, { useMemo, useState } from 'react';
import { Copy, Check, Plus, Trash2, Search } from 'lucide-react';
import { PayloadCategory, SavedPayload } from '../../types';
import { deleteCustomPayload, saveCustomPayload } from '../../lib/firestore';

interface PayloadToolkitViewProps {
  savedPayloads: SavedPayload[];
}

interface ProbeItem {
  id: string;
  name: string;
  category: PayloadCategory;
  payload: string;
  notes: string;
}

const REFERENCE_PROBES: ProbeItem[] = [
  {
    id: 'ref-xss-1',
    name: 'HTML Context Canary Probe',
    category: 'XSS',
    payload: 'cyrex"<>test',
    notes: 'Checks whether angle brackets and double quotes are HTML-entity encoded on reflection.',
  },
  {
    id: 'ref-xss-2',
    name: 'Attribute Escape Check',
    category: 'XSS',
    payload: '" data-cyrex="1',
    notes: 'Non-executing probe to test attribute boundary escaping in templates.',
  },
  {
    id: 'ref-sqli-1',
    name: 'Single Quote Syntax Boundary',
    category: 'SQLi',
    payload: "' OR '1'='1' -- ",
    notes: 'Classic authorized authentication/filter boundary check for unparameterized SQL queries.',
  },
  {
    id: 'ref-sqli-2',
    name: 'Numeric Arithmetic Evaluation',
    category: 'SQLi',
    payload: '100-1',
    notes: 'Verifies whether numeric query parameters are evaluated inside SQL rather than bound.',
  },
  {
    id: 'ref-ssrf-1',
    name: 'Cloud Metadata Endpoint Audit String',
    category: 'SSRF',
    payload: 'http://169.254.169.254/latest/meta-data/',
    notes: 'Reference URL used strictly in authorized allowlist/egress validation tests.',
  },
  {
    id: 'ref-path-1',
    name: 'Normalized Traversal Canary',
    category: 'Path Traversal',
    payload: '../../nonexistent_cyrex_check',
    notes: 'Safe check to confirm path normalization and directory confinement error handling.',
  },
  {
    id: 'ref-cmd-1',
    name: 'Command Separator Echo Check',
    category: 'Command Injection',
    payload: '; echo cyrex_canary',
    notes: 'Non-destructive check to confirm shell metacharacters are rejected or escaped.',
  },
  {
    id: 'ref-auth-1',
    name: 'JWT Algorithm None Header Sample',
    category: 'Auth Bypass',
    payload: '{"alg":"none","typ":"JWT"}',
    notes: 'Reference header to confirm JWT verifiers strictly reject unsigned tokens.',
  },
];

const CATEGORIES: Array<PayloadCategory | 'All'> = [
  'All',
  'XSS',
  'SQLi',
  'SSRF',
  'Path Traversal',
  'Command Injection',
  'Auth Bypass',
  'Custom',
];

function htmlEncode(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toHex(str: string): string {
  return Array.from(new TextEncoder().encode(str))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(' ');
}

function decodeJwtPayload(token: string): string {
  const parts = token.trim().split('.');
  if (parts.length < 2) return 'Enter a valid JWT containing header.payload.signature segments.';
  try {
    const decodePart = (seg: string) => {
      const normalized = seg.replace(/-/g, '+').replace(/_/g, '/');
      const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), '=');
      return JSON.stringify(JSON.parse(atob(padded)), null, 2);
    };
    return `HEADER:\n${decodePart(parts[0])}\n\nPAYLOAD:\n${decodePart(parts[1])}`;
  } catch {
    return 'Unable to decode JWT segments. Ensure valid Base64URL JSON.';
  }
}

export const PayloadToolkitView: React.FC<PayloadToolkitViewProps> = ({ savedPayloads }) => {
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<PayloadCategory | 'All'>('All');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Encoder workbench
  const [codecInput, setCodecInput] = useState('cyrex"<>test');
  const [codecMode, setCodecMode] = useState<
    'base64-enc' | 'base64-dec' | 'url-enc' | 'url-dec' | 'html-enc' | 'hex' | 'jwt-dec'
  >('url-enc');

  // Custom probe form
  const [showAdd, setShowAdd] = useState(false);
  const [name, setName] = useState('');
  const [customCat, setCustomCat] = useState<PayloadCategory>('Custom');
  const [payloadText, setPayloadText] = useState('');
  const [notes, setNotes] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const codecOutput = useMemo(() => {
    try {
      switch (codecMode) {
        case 'base64-enc':
          return btoa(unescape(encodeURIComponent(codecInput)));
        case 'base64-dec':
          return decodeURIComponent(escape(atob(codecInput.trim())));
        case 'url-enc':
          return encodeURIComponent(codecInput);
        case 'url-dec':
          return decodeURIComponent(codecInput);
        case 'html-enc':
          return htmlEncode(codecInput);
        case 'hex':
          return toHex(codecInput);
        case 'jwt-dec':
          return decodeJwtPayload(codecInput);
      }
    } catch {
      return 'Invalid input for selected encoding/decoding mode.';
    }
  }, [codecInput, codecMode]);

  const combined = useMemo(() => {
    const userItems: Array<ProbeItem & { isCustom: boolean }> = savedPayloads.map((p) => ({
      id: p.id,
      name: p.name,
      category: p.category,
      payload: p.payload,
      notes: p.notes,
      isCustom: true,
    }));
    const refItems = REFERENCE_PROBES.map((p) => ({ ...p, isCustom: false }));
    const q = search.trim().toLowerCase();
    return [...userItems, ...refItems].filter((item) => {
      if (category !== 'All' && item.category !== category) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.payload.toLowerCase().includes(q) ||
        item.notes.toLowerCase().includes(q)
      );
    });
  }, [savedPayloads, search, category]);

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  const handleSaveCustom = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setSaving(true);
    try {
      await saveCustomPayload({ name, category: customCat, payload: payloadText, notes });
      setName('');
      setPayloadText('');
      setNotes('');
      setShowAdd(false);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to save custom probe.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">Payload Toolkit</h1>
          <p className="text-sm text-slate-400 mt-1">
            Non-destructive verification probes, interactive encoder/decoder, and JWT inspector.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowAdd((prev) => !prev)}
          className="inline-flex items-center gap-2 rounded-md bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Plus className="h-3.5 w-3.5" />
          {showAdd ? 'Cancel' : 'Save Custom Probe'}
        </button>
      </div>

      {/* Encoder / Decoder Workbench */}
      <section className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-slate-100">Encoder / Decoder & JWT Inspector</h2>
          <div className="flex flex-wrap gap-1 p-1 rounded border border-slate-800 bg-[#0a0e17]">
            {[
              { id: 'url-enc', label: 'URL Enc' },
              { id: 'url-dec', label: 'URL Dec' },
              { id: 'base64-enc', label: 'B64 Enc' },
              { id: 'base64-dec', label: 'B64 Dec' },
              { id: 'html-enc', label: 'HTML Enc' },
              { id: 'hex', label: 'Hex' },
              { id: 'jwt-dec', label: 'JWT Inspect' },
            ].map((mode) => (
              <button
                key={mode.id}
                type="button"
                onClick={() => setCodecMode(mode.id as typeof codecMode)}
                className={`px-2.5 py-1 text-[11px] font-mono rounded whitespace-nowrap cursor-pointer ${
                  codecMode === mode.id
                    ? 'bg-emerald-500/15 text-emerald-400'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {mode.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-[11px] text-slate-400 mb-1.5">Input</label>
            <textarea
              rows={4}
              value={codecInput}
              onChange={(e) => setCodecInput(e.target.value)}
              className="w-full rounded-md border border-slate-700 bg-[#0a0e17] p-3 font-mono text-xs text-slate-200 focus:border-emerald-500"
            />
          </div>
          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label className="text-[11px] text-slate-400">Output</label>
              <button
                type="button"
                onClick={() => handleCopy('codec-out', codecOutput)}
                className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-400 hover:text-emerald-300 cursor-pointer"
              >
                {copiedId === 'codec-out' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                {copiedId === 'codec-out' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="w-full h-[98px] overflow-auto rounded-md border border-slate-800 bg-[#0a0e17] p-3 font-mono text-xs text-emerald-300 whitespace-pre-wrap break-all">
              {codecOutput}
            </pre>
          </div>
        </div>
      </section>

      {/* Add Custom Probe Form */}
      {showAdd && (
        <form
          onSubmit={handleSaveCustom}
          className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-3"
        >
          <h3 className="text-sm font-semibold text-slate-100">Add Custom Verification Probe</h3>
          {formError && (
            <div className="rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {formError}
            </div>
          )}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Probe name"
              className="sm:col-span-2 rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs text-slate-100"
            />
            <select
              value={customCat}
              onChange={(e) => setCustomCat(e.target.value as PayloadCategory)}
              className="rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs text-slate-100"
            >
              {CATEGORIES.filter((c) => c !== 'All').map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </div>
          <input
            type="text"
            required
            value={payloadText}
            onChange={(e) => setPayloadText(e.target.value)}
            placeholder="Verification string or header..."
            className="w-full rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 font-mono text-xs text-emerald-300"
          />
          <input
            type="text"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Usage notes for authorized testing"
            className="w-full rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs text-slate-200"
          />
          <div className="flex justify-end gap-2">
            <button
              type="submit"
              disabled={saving}
              className="rounded-md bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
            >
              {saving ? 'Saving...' : 'Save to Firestore'}
            </button>
          </div>
        </form>
      )}

      {/* Search & Filter */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-sm">
          <Search className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter probes..."
            className="w-full rounded-md border border-slate-800 bg-[#0f1623] pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500"
          />
        </div>
        <div className="flex items-center gap-1 p-1 rounded border border-slate-800 bg-[#0f1623] overflow-x-auto">
          {CATEGORIES.map((c) => (
            <button
              key={c}
              type="button"
              onClick={() => setCategory(c)}
              className={`px-2.5 py-1 text-[11px] font-medium rounded whitespace-nowrap shrink-0 cursor-pointer ${
                category === c
                  ? 'bg-emerald-500/15 text-emerald-400'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              {c}
            </button>
          ))}
        </div>
      </div>

      {/* Probe Library */}
      <div className="rounded-lg border border-slate-800 bg-[#0f1623] divide-y divide-slate-800/80">
        {combined.length === 0 ? (
          <div className="py-10 text-center text-xs text-slate-500">
            No verification probes match your filter.
          </div>
        ) : (
          combined.map((item) => (
            <div key={item.id} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-medium text-slate-100">{item.name}</span>
                  <span className="text-slate-600">·</span>
                  <span className="text-amber-400/90 font-mono text-[11px]">{item.category}</span>
                  {item.isCustom && (
                    <>
                      <span className="text-slate-600">·</span>
                      <span className="text-emerald-400 text-[11px]">Saved</span>
                    </>
                  )}
                </div>
                <pre className="font-mono text-xs text-emerald-300 bg-[#0a0e17] border border-slate-800 rounded px-3 py-1.5 overflow-x-auto">
                  {item.payload}
                </pre>
                {item.notes && <p className="text-[11px] text-slate-400">{item.notes}</p>}
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() => {
                    setCodecInput(item.payload);
                    handleCopy(item.id, item.payload);
                  }}
                  className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-500/50 cursor-pointer"
                >
                  {copiedId === item.id ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copiedId === item.id ? 'Copied' : 'Copy'}
                </button>
                {item.isCustom && (
                  <button
                    type="button"
                    onClick={() => deleteCustomPayload(item.id)}
                    className="p-1.5 text-slate-500 hover:text-red-400 cursor-pointer"
                    title="Delete custom probe"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
};

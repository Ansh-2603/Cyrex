import React, { useEffect, useMemo, useState } from 'react';
import {
  Copy,
  Check,
  Plus,
  Trash2,
  Search,
  AlertTriangle,
  ShieldCheck,
  Clock,
  ArrowLeftRight,
  KeyRound,
  Hash,
  BookOpen,
} from 'lucide-react';
import { PayloadCategory, SavedPayload } from '../../types';
import { deleteCustomPayload, saveCustomPayload } from '../../lib/firestore';
import {
  EncodingFormat,
  convertFromPlaintext,
  convertToPlaintext,
  generateAllHashes,
  identifyHashFormat,
  inspectJwt,
} from '../../lib/toolkit';

interface PayloadToolkitViewProps {
  savedPayloads: SavedPayload[];
}

type ToolkitTab = 'codec' | 'jwt' | 'hash' | 'cheatsheet';
type CheatCategory = 'All' | 'Nmap' | 'Gobuster / FFUF' | 'Egress & Shell Audit' | 'OWASP Checklist' | 'Saved Custom';

interface CheatEntry {
  id: string;
  title: string;
  category: Exclude<CheatCategory, 'All' | 'Saved Custom'>;
  command: string;
  description: string;
}

const CHEAT_SHEET_ENTRIES: CheatEntry[] = [
  // Nmap
  {
    id: 'nmap-sv',
    title: 'Service & Version Discovery (TCP)',
    category: 'Nmap',
    command: 'nmap -sV -sC -Pn -oA recon_tcp <TARGET_HOST>',
    description: 'Enumerates service banners and runs default safe NSE scripts on authorized targets.',
  },
  {
    id: 'nmap-top',
    title: 'Quick Top 1000 Ports Audit',
    category: 'Nmap',
    command: 'nmap --top-ports 1000 -T3 --open <TARGET_HOST>',
    description: 'Fast baseline check displaying only open TCP ports at polite scan timing.',
  },
  {
    id: 'nmap-tls',
    title: 'TLS Ciphers & Certificate Check',
    category: 'Nmap',
    command: 'nmap -p 443 --script ssl-cert,ssl-enum-ciphers <TARGET_HOST>',
    description: 'Lists certificate metadata, expiration, and supported TLS protocols/ciphers.',
  },
  {
    id: 'nmap-xml',
    title: 'Export XML for AI Vuln Analyzer',
    category: 'Nmap',
    command: 'nmap -sV --version-light -oX scan_results.xml <TARGET_HOST>',
    description: 'Generates clean XML output ready to upload directly into the AI Vuln Analyzer.',
  },
  // Gobuster / FFUF
  {
    id: 'gobuster-dir',
    title: 'Gobuster Directory Discovery',
    category: 'Gobuster / FFUF',
    command: 'gobuster dir -u https://<TARGET_HOST> -w <WORDLIST_PATH> -t 20 -s 200,204,301,302,403',
    description: 'Discovers hidden paths and endpoints on authorized web apps with moderate threads.',
  },
  {
    id: 'gobuster-dns',
    title: 'Gobuster Subdomain Enumeration',
    category: 'Gobuster / FFUF',
    command: 'gobuster dns -d <TARGET_DOMAIN> -w <SUBDOMAIN_WORDLIST> -t 15',
    description: 'Resolves public subdomains within an authorized root domain scope.',
  },
  {
    id: 'ffuf-dir',
    title: 'FFUF Content Discovery',
    category: 'Gobuster / FFUF',
    command: 'ffuf -u https://<TARGET_HOST>/FUZZ -w <WORDLIST_PATH> -mc 200,204,301,302,403 -rate 25',
    description: 'Rate-limited endpoint discovery filtering on standard HTTP response codes.',
  },
  {
    id: 'ffuf-vhost',
    title: 'FFUF Virtual Host Check',
    category: 'Gobuster / FFUF',
    command: 'ffuf -u https://<TARGET_HOST> -H "Host: FUZZ.<TARGET_DOMAIN>" -w <VHOST_WORDLIST> -fs <BASELINE_SIZE>',
    description: 'Checks for misconfigured virtual hosts by filtering baseline response size.',
  },
  // Egress & Shell Audit (defensive verification & reference anatomy)
  {
    id: 'egress-check',
    title: 'Authorized Outbound Egress Check',
    category: 'Egress & Shell Audit',
    command: 'nc -vz -w 3 <AUDIT_LISTENER_HOST> <PORT>',
    description: 'Non-destructive check verifying whether firewall egress rules permit outbound TCP connections.',
  },
  {
    id: 'egress-sockets',
    title: 'Inspect Active Listening Sockets',
    category: 'Egress & Shell Audit',
    command: 'ss -tulpn',
    description: 'Lists listening TCP/UDP ports and owning processes to spot unauthorized bind listeners.',
  },
  {
    id: 'egress-procs',
    title: 'Audit Unexpected Shell Processes',
    category: 'Egress & Shell Audit',
    command: 'ps -eo pid,ppid,user,args --forest | grep -E "sh|bash|nc|socat|python"',
    description: 'Reviews process trees during blue-team/purple-team validation for spawned shells.',
  },
  {
    id: 'egress-anatomy',
    title: 'Reverse Shell Defense Reference (Conceptual)',
    category: 'Egress & Shell Audit',
    command: 'Mitigation: default-deny egress ACLs + restrict /dev/tcp & outbound raw sockets',
    description: 'Reverse callbacks initiate TCP outbound from compromised hosts to an external listener; monitor unexpected child shells from web workers and enforce strict egress allowlists.',
  },
  // OWASP Checklist
  {
    id: 'owasp-a01',
    title: 'A01: Broken Access Control (BOLA/IDOR)',
    category: 'OWASP Checklist',
    command: 'Verify server-side ownership checks on every resource ID across two test accounts',
    description: 'Swap object identifiers between low-privilege tenants to confirm HTTP 403/404 enforcement.',
  },
  {
    id: 'owasp-a02',
    title: 'A02: Cryptographic Failures',
    category: 'OWASP Checklist',
    command: 'Check TLS >= 1.2, HSTS, Secure/HttpOnly cookies, and strong password hashing (Argon2id/bcrypt)',
    description: 'Inspect responses and configs for weak ciphers, plaintext secrets, or deprecated MD5/SHA-1 hashes.',
  },
  {
    id: 'owasp-a03',
    title: 'A03: Injection Verification',
    category: 'OWASP Checklist',
    command: 'Verify parameterized queries, strict input validation, and output encoding with canary strings',
    description: 'Confirm special characters (quotes, angle brackets) are bound or safely escaped without execution.',
  },
  {
    id: 'owasp-a05',
    title: 'A05: Security Misconfiguration',
    category: 'OWASP Checklist',
    command: 'Audit CSP, X-Frame-Options, CORS origins, directory listing, and exposed /.env or debug routes',
    description: 'Ensure default credentials are rotated and server version banners are suppressed.',
  },
  {
    id: 'owasp-a07',
    title: 'A07: Auth & Session Management',
    category: 'OWASP Checklist',
    command: 'Test JWT alg:none rejection, expired token handling, CSRF protection, and login rate limits',
    description: 'Validate session invalidation on logout and short access-token expiration windows.',
  },
];

const SAMPLE_JWT_WEAK =
  'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMDQ4MiIsIm5hbWUiOiJUZXN0IFVzZXIiLCJyb2xlIjoiYWRtaW4iLCJpYXQiOjE3MzAwMDAwMDB9.';
const SAMPLE_JWT_EXPIRED =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0yMDI1LTAxIn0.eyJzdWIiOiI4ODQyMSIsImVtYWlsIjoidXNlckBleGFtcGxlLmNvbSIsInJvbGUiOiJyZXNlYXJjaGVyIiwiaWF0IjoxNzMwMDAwMDAwLCJleHAiOjE3MzAwMDM2MDB9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

const ENCODING_OPTIONS: Array<{ id: EncodingFormat; label: string }> = [
  { id: 'plaintext', label: 'Plaintext' },
  { id: 'base64', label: 'Base64' },
  { id: 'url', label: 'URL Encoding' },
  { id: 'hex', label: 'Hex' },
  { id: 'html', label: 'HTML Entities' },
  { id: 'unicode', label: 'Unicode' },
];

const CHEAT_CATEGORIES: CheatCategory[] = [
  'All',
  'Nmap',
  'Gobuster / FFUF',
  'Egress & Shell Audit',
  'OWASP Checklist',
  'Saved Custom',
];

const JWT_SEV_CLASS: Record<'Critical' | 'High' | 'Medium' | 'Info', string> = {
  Critical: 'text-red-400 border-red-500/35 bg-red-500/10',
  High: 'text-amber-400 border-amber-500/35 bg-amber-500/10',
  Medium: 'text-yellow-300 border-yellow-500/30 bg-yellow-500/10',
  Info: 'text-slate-300 border-slate-700 bg-slate-800/60',
};

export const PayloadToolkitView: React.FC<PayloadToolkitViewProps> = ({ savedPayloads }) => {
  const [activeTab, setActiveTab] = useState<ToolkitTab>('codec');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Tab 1: Encoder / Decoder
  const [codecInput, setCodecInput] = useState('{"scope":"api.example.com","role":"user"}');
  const [sourceFormat, setSourceFormat] = useState<EncodingFormat>('plaintext');

  // Tab 2: JWT Inspector
  const [jwtInput, setJwtInput] = useState('');

  // Tab 3: Hash Generator & Identifier
  const [hashInput, setHashInput] = useState('cyrex-authorized-test');
  const [uppercaseHashes, setUppercaseHashes] = useState(false);
  const [hashes, setHashes] = useState({ md5: '', sha1: '', sha256: '', sha512: '' });
  const [identifyInput, setIdentifyInput] = useState('5d41402abc4b2a76b9719d911017c592');

  // Tab 4: Cheat Sheet & Saved Custom
  const [cheatSearch, setCheatSearch] = useState('');
  const [cheatCategory, setCheatCategory] = useState<CheatCategory>('All');
  const [showAddCustom, setShowAddCustom] = useState(false);
  const [customName, setCustomName] = useState('');
  const [customCat, setCustomCat] = useState<PayloadCategory>('Custom');
  const [customPayload, setCustomPayload] = useState('');
  const [customNotes, setCustomNotes] = useState('');
  const [savingCustom, setSavingCustom] = useState(false);
  const [customError, setCustomError] = useState<string | null>(null);

  const handleCopy = (key: string, text: string) => {
    if (!text) return;
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  // Live encoding/decoding conversion
  const codecResult = useMemo(() => {
    try {
      const plaintext = convertToPlaintext(codecInput, sourceFormat);
      const encoded = convertFromPlaintext(plaintext);
      return { ok: true as const, plaintext, encoded, error: null };
    } catch (err) {
      return {
        ok: false as const,
        plaintext: '',
        encoded: { base64: '', url: '', hex: '', html: '', unicode: '' },
        error: err instanceof Error ? err.message : 'Unable to decode input for selected source format.',
      };
    }
  }, [codecInput, sourceFormat]);

  // Live JWT inspection
  const jwtResult = useMemo(() => inspectJwt(jwtInput), [jwtInput]);

  // Live hash generation (MD5 + Web Crypto SHA)
  useEffect(() => {
    let cancelled = false;
    void generateAllHashes(hashInput).then((res) => {
      if (!cancelled) setHashes(res);
    });
    return () => {
      cancelled = true;
    };
  }, [hashInput]);

  // Live hash identification
  const identified = useMemo(() => identifyHashFormat(identifyInput), [identifyInput]);

  // Cheat sheet filter
  const filteredCheat = useMemo(() => {
    const q = cheatSearch.trim().toLowerCase();
    const builtIn = CHEAT_SHEET_ENTRIES.map((e) => ({
      id: e.id,
      title: e.title,
      category: e.category as string,
      command: e.command,
      description: e.description,
      isCustom: false,
    }));
    const custom = savedPayloads.map((p) => ({
      id: p.id,
      title: p.name,
      category: 'Saved Custom',
      command: p.payload,
      description: p.notes || p.category,
      isCustom: true,
    }));

    return [...custom, ...builtIn].filter((item) => {
      if (cheatCategory !== 'All' && item.category !== cheatCategory) return false;
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.command.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q)
      );
    });
  }, [cheatSearch, cheatCategory, savedPayloads]);

  const handleSaveCustom = async (e: React.FormEvent) => {
    e.preventDefault();
    setCustomError(null);
    setSavingCustom(true);
    try {
      await saveCustomPayload({
        name: customName,
        category: customCat,
        payload: customPayload,
        notes: customNotes,
      });
      setCustomName('');
      setCustomPayload('');
      setCustomNotes('');
      setShowAddCustom(false);
    } catch (err) {
      setCustomError(err instanceof Error ? err.message : 'Unable to save custom entry.');
    } finally {
      setSavingCustom(false);
    }
  };

  const CopyBtn: React.FC<{ id: string; text: string; label?: string }> = ({
    id,
    text,
    label = 'Copy',
  }) => (
    <button
      type="button"
      onClick={() => handleCopy(id, text)}
      disabled={!text}
      className="inline-flex items-center gap-1 rounded border border-slate-700 hover:border-emerald-500/50 bg-[#0a0e17] px-2.5 py-1 text-[11px] font-mono text-slate-300 hover:text-emerald-400 disabled:opacity-40 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
    >
      {copiedKey === id ? (
        <Check className="h-3 w-3 text-emerald-400" />
      ) : (
        <Copy className="h-3 w-3" />
      )}
      {copiedKey === id ? 'Copied' : label}
    </button>
  );

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">Payload Toolkit</h1>
          <p className="text-sm text-slate-400 mt-1">
            Client-side utilities for encoding, JWT auditing, hashing, and authorized testing reference.
          </p>
        </div>
        <span className="font-mono text-[11px] text-slate-500 whitespace-nowrap">
          100% browser-local execution
        </span>
      </div>

      {/* Tab Bar */}
      <div className="flex items-center gap-1 p-1 rounded-lg border border-slate-800 bg-[#0f1623] overflow-x-auto">
        {[
          { id: 'codec' as ToolkitTab, label: 'Encoder / Decoder', icon: ArrowLeftRight },
          { id: 'jwt' as ToolkitTab, label: 'JWT Inspector', icon: KeyRound },
          { id: 'hash' as ToolkitTab, label: 'Hash Generator & Identifier', icon: Hash },
          { id: 'cheatsheet' as ToolkitTab, label: 'Testing Cheat Sheet', icon: BookOpen },
        ].map(({ id, label, icon: Icon }) => {
          const active = activeTab === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => setActiveTab(id)}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                active
                  ? 'bg-emerald-500/15 text-emerald-400'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              <Icon className="h-3.5 w-3.5 shrink-0" />
              {label}
            </button>
          );
        })}
      </div>

      {/* TAB 1: Encoder / Decoder */}
      {activeTab === 'codec' && (
        <section className="space-y-4">
          <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Input Format & Value</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Select the input format to convert live across all encodings simultaneously.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1 p-1 rounded border border-slate-800 bg-[#0a0e17]">
                {ENCODING_OPTIONS.map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setSourceFormat(opt.id)}
                    className={`px-2.5 py-1 text-[11px] font-mono rounded whitespace-nowrap cursor-pointer ${
                      sourceFormat === opt.id
                        ? 'bg-emerald-500/15 text-emerald-400'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>

            <textarea
              rows={4}
              value={codecInput}
              onChange={(e) => setCodecInput(e.target.value)}
              placeholder={`Enter ${sourceFormat} input to convert...`}
              className="w-full rounded-md border border-slate-700 bg-[#0a0e17] p-3 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500 leading-relaxed"
            />

            {codecResult.error && (
              <div className="rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                {codecResult.error}
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {[
              { id: 'plaintext', label: 'Plaintext', value: codecResult.plaintext },
              { id: 'base64', label: 'Base64 (UTF-8)', value: codecResult.encoded.base64 },
              { id: 'url', label: 'URL Encoding', value: codecResult.encoded.url },
              { id: 'hex', label: 'Hexadecimal', value: codecResult.encoded.hex },
              { id: 'html', label: 'HTML Entities', value: codecResult.encoded.html },
              { id: 'unicode', label: 'Unicode (\\uXXXX)', value: codecResult.encoded.unicode },
            ].map((row) => (
              <div
                key={row.id}
                className="rounded-lg border border-slate-800 bg-[#0f1623] p-4 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-slate-300">{row.label}</span>
                  <CopyBtn id={`codec-${row.id}`} text={row.value} />
                </div>
                <pre className="min-h-[60px] max-h-36 overflow-auto rounded border border-slate-800 bg-[#0a0e17] p-3 font-mono text-xs text-emerald-300 whitespace-pre-wrap break-all">
                  {row.value || '—'}
                </pre>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* TAB 2: JWT Inspector */}
      {activeTab === 'jwt' && (
        <section className="space-y-4">
          <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">JSON Web Token</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Decoded locally in your browser—never transmitted over the network.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setJwtInput(SAMPLE_JWT_WEAK)}
                  className="rounded border border-slate-700 bg-[#0a0e17] px-2.5 py-1 text-[11px] font-mono text-amber-400 hover:border-amber-500/40 cursor-pointer"
                >
                  Sample: alg: none
                </button>
                <button
                  type="button"
                  onClick={() => setJwtInput(SAMPLE_JWT_EXPIRED)}
                  className="rounded border border-slate-700 bg-[#0a0e17] px-2.5 py-1 text-[11px] font-mono text-emerald-400 hover:border-emerald-500/40 cursor-pointer"
                >
                  Sample: Expired HS256
                </button>
                {jwtInput && (
                  <button
                    type="button"
                    onClick={() => setJwtInput('')}
                    className="rounded border border-slate-700 px-2.5 py-1 text-[11px] text-slate-400 hover:text-slate-100 cursor-pointer"
                  >
                    Clear
                  </button>
                )}
              </div>
            </div>

            <textarea
              rows={3}
              value={jwtInput}
              onChange={(e) => setJwtInput(e.target.value)}
              placeholder="Paste a JWT (eyJhbGciOi...)"
              className="w-full rounded-md border border-slate-700 bg-[#0a0e17] p-3 font-mono text-xs text-emerald-300 placeholder:text-slate-600 focus:border-emerald-500 break-all"
            />

            {jwtResult.error && (
              <div className="rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                {jwtResult.error}
              </div>
            )}
          </div>

          {jwtResult.validStructure && (
            <>
              {/* Security Configuration Flags */}
              {jwtResult.findings.length > 0 && (
                <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-3">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                    <AlertTriangle className="h-4 w-4 text-amber-400" />
                    Configuration Flags ({jwtResult.findings.length})
                  </div>
                  <div className="space-y-2">
                    {jwtResult.findings.map((flag, idx) => (
                      <div
                        key={idx}
                        className={`rounded border px-3.5 py-2.5 text-xs ${JWT_SEV_CLASS[flag.severity]}`}
                      >
                        <div className="font-semibold">
                          {flag.severity} · {flag.title}
                        </div>
                        <p className="mt-1 opacity-90 leading-relaxed">{flag.detail}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Timestamps */}
              {jwtResult.timestamps.length > 0 && (
                <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-5">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-200 mb-3">
                    <Clock className="h-4 w-4 text-emerald-400" />
                    Token Timestamps
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                    {jwtResult.timestamps.map((ts) => (
                      <div key={ts.key} className="border-t border-slate-800 pt-2.5 text-xs">
                        <div className="flex items-center justify-between text-slate-400">
                          <span>
                            {ts.label} (<span className="font-mono">{ts.key}</span>)
                          </span>
                          <span
                            className={`font-mono font-medium ${
                              ts.state === 'expired'
                                ? 'text-red-400'
                                : ts.state === 'valid'
                                  ? 'text-emerald-400'
                                  : ts.state === 'future'
                                    ? 'text-amber-400'
                                    : 'text-slate-400'
                            }`}
                          >
                            {ts.relative}
                          </span>
                        </div>
                        <div className="font-mono text-slate-100 mt-1 tabular-nums">{ts.iso}</div>
                        <div className="font-mono text-[11px] text-slate-500 tabular-nums">
                          Unix: {ts.raw}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Decoded Header & Payload */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-4 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-200">
                      Header · <span className="font-mono text-amber-400">alg: {jwtResult.algorithm}</span>
                    </span>
                    <CopyBtn id="jwt-header" text={jwtResult.headerJson} />
                  </div>
                  <pre className="rounded border border-slate-800 bg-[#0a0e17] p-3 font-mono text-xs text-amber-300 overflow-x-auto leading-relaxed">
                    {jwtResult.headerJson}
                  </pre>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-4 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-200">Payload Claims</span>
                    <CopyBtn id="jwt-payload" text={jwtResult.payloadJson} />
                  </div>
                  <pre className="rounded border border-slate-800 bg-[#0a0e17] p-3 font-mono text-xs text-emerald-300 overflow-x-auto leading-relaxed">
                    {jwtResult.payloadJson}
                  </pre>
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <span className="text-slate-400 mr-2">Signature Segment:</span>
                  <span className="font-mono text-slate-200 break-all">
                    {jwtResult.signaturePreview}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-slate-500 shrink-0">
                  Not cryptographically verified (client-side decode only)
                </span>
              </div>
            </>
          )}
        </section>
      )}

      {/* TAB 3: Hash Generator & Identifier */}
      {activeTab === 'hash' && (
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Generator */}
          <div className="lg:col-span-7 rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-4">
            <div className="flex items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Hash Generator</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Instant MD5, SHA-1, SHA-256, and SHA-512 digests computed locally.
                </p>
              </div>
              <label className="inline-flex items-center gap-2 text-xs font-mono text-slate-300 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={uppercaseHashes}
                  onChange={(e) => setUppercaseHashes(e.target.checked)}
                  className="h-3.5 w-3.5 accent-emerald-500 cursor-pointer"
                />
                Uppercase
              </label>
            </div>

            <textarea
              rows={3}
              value={hashInput}
              onChange={(e) => setHashInput(e.target.value)}
              placeholder="Enter text to hash..."
              className="w-full rounded-md border border-slate-700 bg-[#0a0e17] p-3 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500"
            />

            <div className="divide-y divide-slate-800/80">
              {[
                { key: 'md5', label: 'MD5', bits: '128-bit', val: hashes.md5, warn: 'Legacy / weak' },
                { key: 'sha1', label: 'SHA-1', bits: '160-bit', val: hashes.sha1, warn: 'Legacy / weak' },
                { key: 'sha256', label: 'SHA-256', bits: '256-bit', val: hashes.sha256, warn: null },
                { key: 'sha512', label: 'SHA-512', bits: '512-bit', val: hashes.sha512, warn: null },
              ].map((h) => {
                const display = uppercaseHashes ? h.val.toUpperCase() : h.val;
                return (
                  <div key={h.key} className="py-3.5 space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 text-xs">
                        <span className="font-mono font-semibold text-slate-100">{h.label}</span>
                        <span className="font-mono text-[11px] text-slate-500">{h.bits}</span>
                        {h.warn && (
                          <span className="font-mono text-[11px] text-amber-400/90">
                            · {h.warn}
                          </span>
                        )}
                      </div>
                      <CopyBtn id={`hash-${h.key}`} text={display} />
                    </div>
                    <pre className="rounded border border-slate-800 bg-[#0a0e17] px-3 py-2 font-mono text-[11px] text-emerald-300 break-all whitespace-pre-wrap">
                      {display || '—'}
                    </pre>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Identifier */}
          <div className="lg:col-span-5 rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Hash Identifier</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Detects likely hash algorithms from string length, prefix, and character set.
              </p>
            </div>

            <textarea
              rows={3}
              value={identifyInput}
              onChange={(e) => setIdentifyInput(e.target.value)}
              placeholder="Paste a hash string (e.g., $2b$12$... or 64 hex chars)"
              className="w-full rounded-md border border-slate-700 bg-[#0a0e17] p-3 font-mono text-xs text-amber-300 placeholder:text-slate-600 focus:border-emerald-500 break-all"
            />

            <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 border-b border-slate-800 pb-3">
              <span className="tabular-nums">Length: {identified.length} chars</span>
              <span>Charset: {identified.charset}</span>
            </div>

            {identified.matches.length === 0 ? (
              <p className="text-xs text-slate-500 py-4 text-center">
                {identified.length === 0
                  ? 'Enter a hash above to analyze its format.'
                  : 'No standard hash pattern matched this exact length and character set.'}
              </p>
            ) : (
              <ul className="space-y-3">
                {identified.matches.map((m) => (
                  <li
                    key={m.name}
                    className="border-t border-slate-800/80 pt-3 first:border-t-0 first:pt-0 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-semibold text-slate-100">{m.name}</span>
                      <span className="font-mono text-[11px] flex items-center gap-2">
                        <span className="text-slate-400">{m.confidence}</span>
                        <span
                          className={
                            m.posture === 'Strong'
                              ? 'text-emerald-400'
                              : m.posture === 'Legacy'
                                ? 'text-amber-400'
                                : 'text-red-400'
                          }
                        >
                          {m.posture}
                        </span>
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">{m.note}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>
      )}

      {/* TAB 4: Authorized Testing Cheat Sheet */}
      {activeTab === 'cheatsheet' && (
        <section className="space-y-4">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={cheatSearch}
                onChange={(e) => setCheatSearch(e.target.value)}
                placeholder="Search commands, flags, or OWASP checks..."
                className="w-full rounded-md border border-slate-800 bg-[#0f1623] pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500"
              />
            </div>

            <button
              type="button"
              onClick={() => setShowAddCustom((prev) => !prev)}
              className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              {showAddCustom ? 'Cancel' : 'Save Custom Entry'}
            </button>
          </div>

          {/* Category Filter Tabs */}
          <div className="flex items-center gap-1 p-1 rounded border border-slate-800 bg-[#0f1623] overflow-x-auto">
            {CHEAT_CATEGORIES.map((c) => (
              <button
                key={c}
                type="button"
                onClick={() => setCheatCategory(c)}
                className={`px-2.5 py-1.5 text-[11px] font-medium rounded whitespace-nowrap shrink-0 cursor-pointer ${
                  cheatCategory === c
                    ? 'bg-emerald-500/15 text-emerald-400'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                {c}
              </button>
            ))}
          </div>

          {showAddCustom && (
            <form
              onSubmit={handleSaveCustom}
              className="rounded-lg border border-slate-800 bg-[#0f1623] p-5 space-y-3"
            >
              <h3 className="text-sm font-semibold text-slate-100">Save Custom Cheat Sheet Entry</h3>
              {customError && (
                <div className="rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                  {customError}
                </div>
              )}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <input
                  type="text"
                  required
                  value={customName}
                  onChange={(e) => setCustomName(e.target.value)}
                  placeholder="Entry title"
                  className="sm:col-span-2 rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs text-slate-100"
                />
                <select
                  value={customCat}
                  onChange={(e) => setCustomCat(e.target.value as PayloadCategory)}
                  className="rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs text-slate-100"
                >
                  <option value="Custom">Custom</option>
                  <option value="XSS">XSS</option>
                  <option value="SQLi">SQLi</option>
                  <option value="SSRF">SSRF</option>
                  <option value="Path Traversal">Path Traversal</option>
                  <option value="Auth Bypass">Auth Bypass</option>
                </select>
              </div>
              <input
                type="text"
                required
                value={customPayload}
                onChange={(e) => setCustomPayload(e.target.value)}
                placeholder="Authorized command or checklist snippet..."
                className="w-full rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 font-mono text-xs text-emerald-300"
              />
              <input
                type="text"
                value={customNotes}
                onChange={(e) => setCustomNotes(e.target.value)}
                placeholder="Description or usage guidance"
                className="w-full rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-xs text-slate-200"
              />
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={savingCustom}
                  className="rounded-md bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
                >
                  {savingCustom ? 'Saving...' : 'Save to Firestore'}
                </button>
              </div>
            </form>
          )}

          <div className="rounded-lg border border-slate-800 bg-[#0f1623] divide-y divide-slate-800/80">
            {filteredCheat.length === 0 ? (
              <div className="py-12 text-center text-xs text-slate-500">
                No reference entries match your search or category filter.
              </div>
            ) : (
              filteredCheat.map((entry) => (
                <div
                  key={entry.id}
                  className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-semibold text-slate-100">{entry.title}</span>
                      <span className="text-slate-600">·</span>
                      <span className="font-mono text-[11px] text-amber-400/90">
                        {entry.category}
                      </span>
                    </div>
                    <pre className="font-mono text-xs text-emerald-300 bg-[#0a0e17] border border-slate-800 rounded px-3 py-2 overflow-x-auto">
                      {entry.command}
                    </pre>
                    <p className="text-[11px] text-slate-400 leading-relaxed">{entry.description}</p>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    <CopyBtn id={`cheat-${entry.id}`} text={entry.command} />
                    {entry.isCustom && (
                      <button
                        type="button"
                        onClick={() => deleteCustomPayload(entry.id)}
                        className="p-1.5 text-slate-500 hover:text-red-400 cursor-pointer"
                        title="Delete custom entry"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="flex items-center gap-2 text-[11px] text-slate-500 pt-1">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400/80 shrink-0" />
            <span>
              Replace placeholders like <code>&lt;TARGET_HOST&gt;</code> only with assets covered by written authorization.
            </span>
          </div>
        </section>
      )}
    </div>
  );
};

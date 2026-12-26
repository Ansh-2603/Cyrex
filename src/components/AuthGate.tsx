import React, { useState } from 'react';
import { signInWithPopup } from 'firebase/auth';
import { ShieldCheck, Lock, Terminal, FileSearch, Sparkles } from 'lucide-react';
import { auth, googleProvider } from '../firebase';

export const CyrexMark: React.FC<{ className?: string }> = ({ className = 'h-7 w-7' }) => (
  <svg
    viewBox="0 0 32 32"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-hidden="true"
  >
    <path
      d="M16 2.5L27.5 8.5V16.8C27.5 23.1 22.6 27.6 16 29.8C9.4 27.6 4.5 23.1 4.5 16.8V8.5L16 2.5Z"
      stroke="#10b981"
      strokeWidth="2"
      fill="#10b981"
      fillOpacity="0.1"
    />
    <path
      d="M19.8 12.2C18.8 11.2 17.5 10.6 16 10.6C12.9 10.6 10.6 12.9 10.6 16C10.6 19.1 12.9 21.4 16 21.4C17.6 21.4 19 20.7 20 19.6"
      stroke="#10b981"
      strokeWidth="2.2"
      strokeLinecap="round"
    />
    <path d="M16.5 16H21.2" stroke="#f59e0b" strokeWidth="2.2" strokeLinecap="round" />
  </svg>
);

export const AuthGate: React.FC = () => {
  const [signingIn, setSigningIn] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSignIn = async () => {
    setError(null);
    setSigningIn(true);
    try {
      await signInWithPopup(auth, googleProvider);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to complete Google sign-in.';
      if (msg.includes('popup-closed-by-user')) {
        setError('Sign-in popup was closed before completing authentication.');
      } else if (msg.includes('popup-blocked')) {
        setError('Browser blocked the sign-in popup. Please allow popups for this site and try again.');
      } else {
        setError(msg);
      }
    } finally {
      setSigningIn(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0a0e17] text-slate-100 flex flex-col justify-between">
      <div className="h-14 border-b border-slate-800/80 px-6 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <CyrexMark className="h-6 w-6" />
          <span className="font-semibold tracking-tight text-slate-100 text-base">Cyrex</span>
        </div>
        <span className="inline-flex items-center gap-1.5 text-xs font-mono text-amber-400/90 border border-amber-500/30 bg-amber-500/5 px-2.5 py-1 rounded">
          <ShieldCheck className="h-3.5 w-3.5" />
          Authorized Testing Only
        </span>
      </div>

      <main className="flex-1 flex items-center justify-center px-6 py-12">
        <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
          <div className="lg:col-span-7 space-y-6">
            <h1 className="text-3xl sm:text-4xl font-semibold tracking-tight text-slate-50 leading-tight [text-wrap:balance]">
              Structured workbench for authorized penetration testing
            </h1>
            <p className="text-slate-400 text-base leading-relaxed max-w-xl">
              Manage scoped client engagements, run passive DNS and TLS reconnaissance, triage code
              with AI-assisted vulnerability review, and compile clean executive reports inside one
              private workspace.
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-6 pt-4 border-t border-slate-800/80">
              <div>
                <div className="flex items-center gap-2 text-emerald-400 text-sm font-medium mb-1">
                  <Lock className="h-4 w-4 shrink-0" />
                  Scoped Data
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Engagements and findings are isolated per authenticated account in Firestore.
                </p>
              </div>
              <div>
                <div className="flex items-center gap-2 text-emerald-400 text-sm font-medium mb-1">
                  <FileSearch className="h-4 w-4 shrink-0" />
                  Passive Recon
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Real DNS records, HTTP security headers, and TLS certificate checks.
                </p>
              </div>
              <div>
                <div className="flex items-center gap-2 text-amber-400 text-sm font-medium mb-1">
                  <Sparkles className="h-4 w-4 shrink-0" />
                  AI Triage
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Structured CVSS scoring, CWE mapping, and remediation guidance.
                </p>
              </div>
            </div>
          </div>

          <div className="lg:col-span-5">
            <div className="rounded-lg border border-slate-800 bg-[#0f1623] p-7">
              <div className="flex items-center gap-2 text-xs font-mono text-emerald-400 mb-3">
                <Terminal className="h-3.5 w-3.5" />
                Workspace Sign In
              </div>
              <h2 className="text-xl font-semibold text-slate-100 mb-2">
                Access your workbench
              </h2>
              <p className="text-sm text-slate-400 mb-6 leading-relaxed">
                Sign in with Google to create engagements, store findings, and synchronize your
                activity log across sessions.
              </p>

              {error && (
                <div className="mb-4 rounded border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-300 leading-relaxed">
                  {error}
                </div>
              )}

              <button
                type="button"
                onClick={handleSignIn}
                disabled={signingIn}
                className="w-full inline-flex items-center justify-center gap-2.5 rounded-md bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-60 disabled:cursor-not-allowed transition-colors cursor-pointer"
              >
                <svg className="h-4 w-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
                  <path
                    fill="currentColor"
                    d="M21.8 10.2h-9.8v3.9h5.6c-.2 1.3-1 2.4-2.1 3.1v2.6h3.4c2-1.8 3.1-4.5 3.1-7.7 0-.6-.1-1.3-.2-1.9Z"
                  />
                  <path
                    fill="currentColor"
                    d="M12 22c2.8 0 5.1-.9 6.8-2.5l-3.4-2.6c-.9.6-2.1 1-3.4 1-2.6 0-4.9-1.8-5.7-4.2H2.8v2.7C4.5 19.7 8 22 12 22Z"
                  />
                  <path
                    fill="currentColor"
                    d="M6.3 13.7c-.2-.6-.3-1.1-.3-1.7s.1-1.2.3-1.7V7.6H2.8C2.1 8.9 1.7 10.4 1.7 12s.4 3.1 1.1 4.4l3.5-2.7Z"
                  />
                  <path
                    fill="currentColor"
                    d="M12 6.1c1.5 0 2.9.5 3.9 1.5l2.9-2.9C17.1 3 14.8 2 12 2 8 2 4.5 4.3 2.8 7.6l3.5 2.7C7.1 7.9 9.4 6.1 12 6.1Z"
                  />
                </svg>
                {signingIn ? 'Signing in...' : 'Sign in with Google'}
              </button>

              <p className="mt-5 text-[11px] text-slate-500 leading-relaxed">
                By signing in, you confirm all targets entered into Cyrex are covered by explicit
                written authorization from the system owner.
              </p>
            </div>
          </div>
        </div>
      </main>

      <footer className="border-t border-slate-800/80 px-6 py-4 text-xs text-slate-500 flex flex-wrap items-center justify-between gap-2">
        <span>Cyrex Ethical Hacking & Penetration Testing Workbench</span>
        <span className="font-mono">Strict authorization required for all assessments</span>
      </footer>
    </div>
  );
};

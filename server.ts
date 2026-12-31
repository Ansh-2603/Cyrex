import 'dotenv/config';
import express, { Request, Response } from 'express';
import path from 'path';
import dns from 'dns/promises';
import http from 'http';
import https from 'https';
import net from 'net';
import tls from 'tls';
import { fileURLToPath } from 'url';
import { GoogleGenAI } from '@google/genai';
import { z } from 'zod';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const isProd = process.env.NODE_ENV === 'production';

// Shared server-side Gemini client using Interactions API
function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY is not configured in the server environment.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { timeout: 45_000, headers: { 'User-Agent': 'aistudio-build' } },
  });
}

// Simple bounded in-memory rate limiter (per IP + route bucket)
const RATE_BUCKETS_MAX = 5000;
const rateBuckets = new Map<string, { count: number; resetAt: number }>();

const rateCleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [key, bucket] of rateBuckets) {
    if (now > bucket.resetAt) rateBuckets.delete(key);
  }
}, 5 * 60_000);
rateCleanupTimer.unref();

function checkRateLimit(key: string, max = 30, windowMs = 60_000): boolean {
  const now = Date.now();
  const bucket = rateBuckets.get(key);
  if (!bucket || now > bucket.resetAt) {
    if (rateBuckets.size >= RATE_BUCKETS_MAX) {
      const oldestKey = rateBuckets.keys().next().value;
      if (oldestKey) rateBuckets.delete(oldestKey);
    }
    rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (bucket.count >= max) return false;
  bucket.count += 1;
  return true;
}

// Strict SSRF protection helpers
const DOMAIN_REGEX = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
    if (lower.startsWith('fe80') || lower.startsWith('ff')) return true;
    if (lower.startsWith('::ffff:')) {
      return isPrivateOrReservedIp(lower.replace('::ffff:', ''));
    }
    return false;
  }
  return true;
}

function normalizeHostname(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  let candidate = trimmed;
  if (candidate.startsWith('http://') || candidate.startsWith('https://')) {
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error('Only HTTP/HTTPS targets are permitted.');
      }
      candidate = parsed.hostname.toLowerCase();
    } catch {
      throw new Error('Invalid target URL or hostname.');
    }
  }
  candidate = candidate.replace(/\.$/, '');
  if (net.isIP(candidate)) {
    throw new Error('Direct IP literals are blocked. Provide a valid public domain name.');
  }
  if (candidate === 'localhost' || candidate.endsWith('.local') || candidate.endsWith('.internal')) {
    throw new Error('Internal or loopback hostnames are not permitted.');
  }
  if (!DOMAIN_REGEX.test(candidate)) {
    throw new Error('Please enter a valid fully qualified domain name (e.g., example.com).');
  }
  return candidate;
}

async function resolvePublicIps(hostname: string): Promise<{ ipv4: string[]; ipv6: string[] }> {
  const [ipv4Res, ipv6Res] = await Promise.allSettled([
    dns.resolve4(hostname),
    dns.resolve6(hostname),
  ]);
  const ipv4 = ipv4Res.status === 'fulfilled' ? ipv4Res.value : [];
  const ipv6 = ipv6Res.status === 'fulfilled' ? ipv6Res.value : [];

  for (const ip of [...ipv4, ...ipv6]) {
    if (isPrivateOrReservedIp(ip)) {
      throw new Error('Resolved address points to a private or reserved network and was blocked.');
    }
  }
  return { ipv4, ipv6 };
}

function parseAndValidateTargetUrl(raw: string): URL {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Please enter a target domain or URL.');
  }
  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  const candidate = hasScheme ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Invalid target URL or domain name.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs are permitted.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('URLs containing embedded credentials are not permitted.');
  }
  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    throw new Error('Only standard HTTP/HTTPS ports (80, 443) are permitted.');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (net.isIP(hostname)) {
    throw new Error('Direct IP literals are blocked. Provide a valid public domain name.');
  }
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localhost')
  ) {
    throw new Error('Internal or loopback hostnames are not permitted.');
  }
  if (!DOMAIN_REGEX.test(hostname)) {
    throw new Error('Please enter a valid fully qualified domain name (e.g., example.com).');
  }

  parsed.hostname = hostname;
  return parsed;
}

function getPreferredPublicIp(resolved: { ipv4: string[]; ipv6: string[] }): {
  ip: string;
  family: 4 | 6;
} {
  if (resolved.ipv4.length > 0) return { ip: resolved.ipv4[0], family: 4 };
  if (resolved.ipv6.length > 0) return { ip: resolved.ipv6[0], family: 6 };
  throw new Error('Target domain did not resolve to any public IP address.');
}

function safeFetchResponseHeaders(
  parsedUrl: URL,
  pinnedIp: string,
  family: 4 | 6,
  method: 'HEAD' | 'GET' = 'HEAD',
): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders }> {
  return new Promise((resolve, reject) => {
    const isHttps = parsedUrl.protocol === 'https:';
    const port = parsedUrl.port ? Number(parsedUrl.port) : isHttps ? 443 : 80;
    const reqPath = `${parsedUrl.pathname || '/'}${parsedUrl.search || ''}`;

    const requestOptions: https.RequestOptions = {
      hostname: pinnedIp,
      port,
      path: reqPath,
      method,
      family,
      timeout: 6000,
      headers: {
        Host: parsedUrl.host,
        'User-Agent': 'Cyrex-Passive-Header-Check/1.0',
        Accept: '*/*',
        Connection: 'close',
      },
      ...(isHttps ? { servername: parsedUrl.hostname, rejectUnauthorized: false } : {}),
    };

    const transport = isHttps ? https : http;
    const req = transport.request(requestOptions, (res) => {
      const statusCode = res.statusCode || 0;
      const headers = res.headers;
      res.resume();
      resolve({ statusCode, headers });
    });

    req.setTimeout(6000, () => {
      req.destroy(new Error('Target HTTP request timed out after 6 seconds.'));
    });

    req.on('error', (err) => {
      reject(new Error(`Unable to fetch headers: ${err.message}`));
    });

    req.end();
  });
}

function getHeaderString(headers: http.IncomingHttpHeaders, key: string): string | null {
  const val = headers[key];
  if (Array.isArray(val)) return val.join(', ').slice(0, 300);
  if (typeof val === 'string' && val.trim().length > 0) return val.trim().slice(0, 300);
  return null;
}

function gradeSecurityHeaders(
  headers: http.IncomingHttpHeaders,
  isHttps: boolean,
): {
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  score: number;
  checks: Array<{
    key: string;
    label: string;
    present: boolean;
    value: string | null;
    importance: 'High' | 'Medium' | 'Low';
    recommendation: string;
  }>;
  disclosures: { server: string | null; poweredBy: string | null };
  warnings: string[];
  missingCount: number;
} {
  const specs: Array<{
    key: string;
    label: string;
    importance: 'High' | 'Medium' | 'Low';
    weight: number;
    recommendation: string;
  }> = [
    {
      key: 'content-security-policy',
      label: 'Content-Security-Policy',
      importance: 'High',
      weight: 25,
      recommendation: 'Define a strict CSP to restrict script, style, and frame origins and mitigate XSS.',
    },
    {
      key: 'strict-transport-security',
      label: 'Strict-Transport-Security',
      importance: 'High',
      weight: 25,
      recommendation: 'Set max-age=31536000; includeSubDomains over HTTPS to prevent protocol downgrade.',
    },
    {
      key: 'x-frame-options',
      label: 'X-Frame-Options',
      importance: 'Medium',
      weight: 20,
      recommendation: 'Set DENY or SAMEORIGIN (or CSP frame-ancestors) to prevent clickjacking.',
    },
    {
      key: 'x-content-type-options',
      label: 'X-Content-Type-Options',
      importance: 'Medium',
      weight: 15,
      recommendation: 'Set nosniff to prevent MIME-type sniffing attacks.',
    },
    {
      key: 'referrer-policy',
      label: 'Referrer-Policy',
      importance: 'Low',
      weight: 8,
      recommendation: 'Set strict-origin-when-cross-origin or no-referrer to limit URL leakage.',
    },
    {
      key: 'permissions-policy',
      label: 'Permissions-Policy',
      importance: 'Low',
      weight: 7,
      recommendation: 'Disable unused browser APIs such as camera, microphone, and geolocation.',
    },
  ];

  let score = 0;
  const warnings: string[] = [];

  const checks = specs.map((spec) => {
    const value = getHeaderString(headers, spec.key);
    const present = Boolean(value);
    if (present) {
      score += spec.weight;
      if (spec.key === 'x-content-type-options' && value?.toLowerCase() !== 'nosniff') {
        score -= 5;
        warnings.push('X-Content-Type-Options is present but not set to "nosniff".');
      }
      if (spec.key === 'strict-transport-security' && value && !/max-age=\d{6,}/i.test(value)) {
        score -= 5;
        warnings.push('Strict-Transport-Security max-age may be too short (< 100,000 seconds).');
      }
    } else {
      warnings.push(`Missing ${spec.label} (${spec.importance} priority): ${spec.recommendation}`);
    }
    return {
      key: spec.key,
      label: spec.label,
      present,
      value,
      importance: spec.importance,
      recommendation: spec.recommendation,
    };
  });

  const server = getHeaderString(headers, 'server');
  const poweredBy = getHeaderString(headers, 'x-powered-by');

  const hasBannerLeak = Boolean(
    (server && /\d/.test(server)) || poweredBy,
  );
  if (server) {
    if (/\d/.test(server)) {
      score -= 5;
      warnings.push(`Server banner discloses version details: "${server}". Strip version strings.`);
    } else {
      warnings.push(`Server header disclosed: "${server}". Consider suppressing proxy identifiers.`);
    }
  }
  if (poweredBy) {
    score -= 5;
    warnings.push(`X-Powered-By header disclosed: "${poweredBy}". Disable framework fingerprinting.`);
  }
  if (!isHttps) {
    score = Math.min(score, 55);
    warnings.push('Target responded over plain HTTP. Redirect all traffic to HTTPS.');
  }

  score = Math.max(0, Math.min(100, score));
  const missingCount = checks.filter((c) => !c.present).length;

  let grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  if (score >= 97 && isHttps && !hasBannerLeak) grade = 'A+';
  else if (score >= 90) grade = 'A';
  else if (score >= 75) grade = 'B';
  else if (score >= 60) grade = 'C';
  else if (score >= 40) grade = 'D';
  else grade = 'F';

  return {
    grade,
    score,
    checks,
    disclosures: { server, poweredBy },
    warnings,
    missingCount,
  };
}

function inspectTlsCertificate(
  hostname: string,
  pinnedIp?: string,
  family?: 4 | 6,
): Promise<{
  protocol: string | null;
  cipher: string | null;
  authorized: boolean;
  authorizationError: string | null;
  subject: string;
  subjectOrg: string | null;
  issuer: string;
  issuerOrg: string | null;
  validFrom: string;
  validTo: string;
  daysRemaining: number | null;
  status: 'Valid' | 'Expiring Soon' | 'Expired' | 'Untrusted';
  serialNumber: string | null;
  fingerprint256: string | null;
  altNames: string[];
  warnings: string[];
}> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host: pinnedIp || hostname,
        port: 443,
        servername: hostname,
        ...(family ? { family } : {}),
        rejectUnauthorized: false,
        timeout: 5500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const protocol = socket.getProtocol();
          const cipherInfo = socket.getCipher();
          const authorized = socket.authorized;
          const authError = socket.authorizationError
            ? String(socket.authorizationError)
            : null;
          socket.end();

          if (!cert || Object.keys(cert).length === 0) {
            reject(new Error('No TLS certificate presented on port 443.'));
            return;
          }

          const validToDate = cert.valid_to ? new Date(cert.valid_to) : null;
          const daysRemaining =
            validToDate && !Number.isNaN(validToDate.getTime())
              ? Math.floor((validToDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24))
              : null;

          const altNames =
            typeof cert.subjectaltname === 'string'
              ? cert.subjectaltname
                  .split(',')
                  .map((s) => s.trim().replace(/^DNS:/, ''))
                  .slice(0, 25)
              : [];

          const subjectCN = cert.subject?.CN;
          const subjectO = cert.subject?.O;
          const issuerCN = cert.issuer?.CN;
          const issuerO = cert.issuer?.O;

          const warnings: string[] = [];
          let status: 'Valid' | 'Expiring Soon' | 'Expired' | 'Untrusted' = 'Valid';

          if (!authorized) {
            status = 'Untrusted';
            warnings.push(`Certificate chain is not trusted: ${authError || 'verification failed'}.`);
          }
          if (daysRemaining !== null && daysRemaining < 0) {
            status = 'Expired';
            warnings.push(`Certificate expired ${Math.abs(daysRemaining)} day(s) ago.`);
          } else if (daysRemaining !== null && daysRemaining <= 30) {
            if (status === 'Valid') status = 'Expiring Soon';
            warnings.push(`Certificate expires soon (${daysRemaining} day(s) remaining).`);
          }
          if (protocol === 'TLSv1' || protocol === 'TLSv1.1') {
            warnings.push(`Deprecated protocol negotiated (${protocol}). Disable TLS versions below 1.2.`);
          }

          resolve({
            protocol: protocol || null,
            cipher: cipherInfo ? `${cipherInfo.name} (${cipherInfo.version})` : null,
            authorized,
            authorizationError: authError,
            subject: Array.isArray(subjectCN) ? subjectCN[0] : subjectCN || hostname,
            subjectOrg: Array.isArray(subjectO) ? subjectO[0] : subjectO || null,
            issuer:
              Array.isArray(issuerCN)
                ? issuerCN[0]
                : issuerCN || (Array.isArray(issuerO) ? issuerO[0] : issuerO) || 'Unknown',
            issuerOrg: Array.isArray(issuerO) ? issuerO[0] : issuerO || null,
            validFrom: cert.valid_from || 'Unknown',
            validTo: cert.valid_to || 'Unknown',
            daysRemaining,
            status,
            serialNumber: cert.serialNumber || null,
            fingerprint256: cert.fingerprint256 || null,
            altNames,
            warnings,
          });
        } catch (err) {
          socket.destroy();
          reject(err);
        }
      },
    );

    socket.setTimeout(5500, () => {
      socket.destroy();
      reject(new Error('TLS handshake timed out.'));
    });

    socket.on('error', (err) => {
      socket.destroy();
      reject(new Error(`TLS connection failed: ${err.message}`));
    });
  });
}

function parseSpfRecord(txtRecords: string[]): {
  present: boolean;
  record: string | null;
  policy: string | null;
  status: 'Strong' | 'Moderate' | 'Weak' | 'Missing';
  assessment: string;
} {
  const spf = txtRecords.find((t) => t.toLowerCase().startsWith('v=spf1'));
  if (!spf) {
    return {
      present: false,
      record: null,
      policy: null,
      status: 'Missing',
      assessment: 'No SPF TXT record found. Domain is more vulnerable to sender spoofing.',
    };
  }
  const lower = spf.toLowerCase();
  if (lower.includes('+all')) {
    return {
      present: true,
      record: spf,
      policy: '+all (Allow All)',
      status: 'Weak',
      assessment: 'SPF ends with +all, allowing any server to send mail as this domain.',
    };
  }
  if (lower.includes('?all')) {
    return {
      present: true,
      record: spf,
      policy: '?all (Neutral)',
      status: 'Weak',
      assessment: 'SPF uses neutral (?all) which offers no spoofing enforcement.',
    };
  }
  if (lower.includes('-all')) {
    return {
      present: true,
      record: spf,
      policy: '-all (Hard Fail)',
      status: 'Strong',
      assessment: 'SPF enforces hard fail (-all) for unauthorized sending hosts.',
    };
  }
  if (lower.includes('~all')) {
    return {
      present: true,
      record: spf,
      policy: '~all (Soft Fail)',
      status: 'Moderate',
      assessment: 'SPF uses soft fail (~all). Consider pairing with enforced DMARC.',
    };
  }
  return {
    present: true,
    record: spf,
    policy: 'No all mechanism',
    status: 'Moderate',
    assessment: 'SPF record exists without an explicit trailing all mechanism.',
  };
}

function parseDmarcRecord(dmarcTxtRecords: string[]): {
  present: boolean;
  record: string | null;
  policy: string | null;
  rua: string | null;
  pct: string | null;
  status: 'Strong' | 'Moderate' | 'Weak' | 'Missing';
  assessment: string;
} {
  const dmarc = dmarcTxtRecords.find((t) => t.toLowerCase().startsWith('v=dmarc1'));
  if (!dmarc) {
    return {
      present: false,
      record: null,
      policy: null,
      rua: null,
      pct: null,
      status: 'Missing',
      assessment: 'No _dmarc TXT record found. Add DMARC to protect against domain impersonation.',
    };
  }
  const policyMatch = dmarc.match(/(?:^|;\s*)p\s*=\s*([a-zA-Z]+)/i);
  const ruaMatch = dmarc.match(/(?:^|;\s*)rua\s*=\s*([^;]+)/i);
  const pctMatch = dmarc.match(/(?:^|;\s*)pct\s*=\s*(\d+)/i);
  const policy = policyMatch ? policyMatch[1].toLowerCase() : null;
  const rua = ruaMatch ? ruaMatch[1].trim() : null;
  const pct = pctMatch ? `${pctMatch[1]}%` : '100%';

  if (policy === 'reject') {
    return {
      present: true,
      record: dmarc,
      policy: 'reject',
      rua,
      pct,
      status: 'Strong',
      assessment: 'DMARC policy enforces reject for failing messages.',
    };
  }
  if (policy === 'quarantine') {
    return {
      present: true,
      record: dmarc,
      policy: 'quarantine',
      rua,
      pct,
      status: 'Moderate',
      assessment: 'DMARC quarantines failing mail. Moving to p=reject offers strongest protection.',
    };
  }
  return {
    present: true,
    record: dmarc,
    policy: policy || 'none',
    rua,
    pct,
    status: 'Weak',
    assessment: 'DMARC is in monitor-only mode (p=none) and does not block spoofed email.',
  };
}

const SECURITY_HEADERS = [
  { key: 'strict-transport-security', label: 'Strict-Transport-Security', importance: 'High' },
  { key: 'content-security-policy', label: 'Content-Security-Policy', importance: 'High' },
  { key: 'x-frame-options', label: 'X-Frame-Options', importance: 'Medium' },
  { key: 'x-content-type-options', label: 'X-Content-Type-Options', importance: 'Medium' },
  { key: 'referrer-policy', label: 'Referrer-Policy', importance: 'Low' },
  { key: 'permissions-policy', label: 'Permissions-Policy', importance: 'Low' },
];

const targetOnlySchema = z.object({
  target: z.string().min(3).max(300),
});

const reconRequestSchema = z.object({
  target: z.string().min(3).max(255),
  scanType: z.enum(['DNS & Headers', 'Subdomain Intel', 'TLS & Cert Check', 'WHOIS & Tech']),
});

const analyzeRequestSchema = z.object({
  input: z.string().min(10).max(60000),
  mode: z.enum([
    'Network Scan Triage',
    'Web App / HTTP Analysis',
    'Secure Code Review',
  ]),
  engagementScope: z.string().max(500).optional(),
  fileName: z.string().max(160).optional(),
});

const reportSummarySchema = z.object({
  projectName: z.string().min(1).max(120),
  clientName: z.string().min(1).max(120),
  targetScope: z.string().min(1).max(500),
  rulesOfEngagement: z.string().max(4000).optional(),
  status: z.string().max(40).optional(),
  findings: z
    .array(
      z.object({
        title: z.string().max(160),
        severity: z.enum(['Critical', 'High', 'Medium', 'Low', 'Info']),
        cvssScore: z.number().min(0).max(10),
        status: z.string().max(32),
        cweId: z.string().max(32).optional(),
        affectedAsset: z.string().max(250).optional(),
      }),
    )
    .max(100),
  reconHighlights: z
    .array(
      z.object({
        target: z.string().max(255),
        scanType: z.string().max(64),
        summary: z.string().max(500),
      }),
    )
    .max(30)
    .optional(),
  scanCount: z.number().min(0).max(500),
});

function formatGeminiError(err: unknown): { status: number; message: string } {
  const raw = err instanceof Error ? err.message : String(err);
  if (raw.includes('GEMINI_API_KEY is not configured')) {
    return {
      status: 503,
      message: 'AI analysis is unavailable because GEMINI_API_KEY is not configured in Settings > Secrets.',
    };
  }
  if (raw.includes('API_KEY_INVALID') || raw.includes('PERMISSION_DENIED') || raw.includes('403')) {
    return {
      status: 403,
      message: 'Gemini API authentication failed. Please verify your API key in Settings > Secrets.',
    };
  }
  if (raw.includes('RESOURCE_EXHAUSTED') || raw.includes('429')) {
    return {
      status: 429,
      message: 'Gemini API quota reached. Please retry shortly or check your API plan in Settings > Secrets.',
    };
  }
  if (raw.includes('503') || raw.includes('high demand') || raw.includes('UNAVAILABLE')) {
    return {
      status: 503,
      message: 'Gemini is temporarily experiencing high demand. Please retry in a moment.',
    };
  }
  return {
    status: 500,
    message: `Analysis failed: ${raw.slice(0, 240)}`,
  };
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Helmet-style security headers middleware (scores 100/100 A+ on Cyrex's own scanner)
  const cspDirectives = [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://apis.google.com https://accounts.google.com https://www.gstatic.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' data: https://fonts.gstatic.com",
    "img-src 'self' data: blob: https://*.googleusercontent.com https://*.gstatic.com",
    "connect-src 'self' https://*.googleapis.com https://*.firebaseio.com https://*.firebaseapp.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://firestore.googleapis.com https://nvd.nist.gov https://www.cisa.gov",
    "frame-src 'self' https://*.firebaseapp.com https://accounts.google.com",
    "frame-ancestors 'self' https://aistudio.google.com https://*.google.com",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join('; ');

  app.use((_req, res, next) => {
    res.setHeader('Content-Security-Policy', cspDirectives);
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader(
      'Permissions-Policy',
      'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    );
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
    res.setHeader('X-DNS-Prefetch-Control', 'off');
    res.removeHeader('X-Powered-By');
    next();
  });

  app.use(express.json({ limit: '200kb' }));

  // Handle malformed JSON bodies cleanly without leaking stack traces
  app.use((err: Error & { status?: number; type?: string }, _req: Request, res: Response, next: express.NextFunction) => {
    if (err && err.type === 'entity.parse.failed') {
      res.status(400).json({ error: 'Malformed JSON request body.' });
      return;
    }
    if (err && err.type === 'entity.too.large') {
      res.status(413).json({ error: 'Request payload exceeds the 200 KB limit.' });
      return;
    }
    next(err);
  });

  // Lightweight health probe for Cloud Run startup/liveness checks
  app.get('/api/health', (_req: Request, res: Response) => {
    res.status(200).json({ status: 'ok' });
  });

  // ------------------------------------------------------------------
  // HTTP Repeater Proxy — POST /api/repeater/send (SSRF-Hardened)
  // ------------------------------------------------------------------
  const REPEATER_TIMEOUT_MS = 10_000;
  const REPEATER_MAX_RESPONSE_BYTES = 512 * 1024; // 512 KB
  const BLOCKED_REQUEST_HEADERS = new Set([
    'host',
    'content-length',
    'transfer-encoding',
    'connection',
    'keep-alive',
    'upgrade',
    'proxy-authorization',
    'proxy-connection',
    'te',
    'trailer',
  ]);
  const HEADER_NAME_REGEX = /^[a-zA-Z0-9-]+$/;

  const repeaterRequestSchema = z.object({
    method: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']),
    url: z.string().trim().min(1, 'Provide a target URL.').max(2048),
    headers: z
      .array(
        z.object({
          key: z.string().max(128),
          value: z.string().max(4096),
        }),
      )
      .max(40)
      .optional(),
    body: z.string().max(120_000).optional(),
  });

  function sendPinnedHttpRequest(opts: {
    parsedUrl: URL;
    pinnedIp: string;
    family: 4 | 6;
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS';
    headers: Record<string, string>;
    body?: string;
  }): Promise<{
    status: number;
    statusText: string;
    httpVersion: string;
    latencyMs: number;
    headers: Record<string, string>;
    rawHeaders: string;
    rawBody: string;
    sizeBytes: number;
    truncated: boolean;
  }> {
    return new Promise((resolve, reject) => {
      const { parsedUrl, pinnedIp, family, method, headers, body } = opts;
      const isHttps = parsedUrl.protocol === 'https:';
      const port = parsedUrl.port ? Number(parsedUrl.port) : isHttps ? 443 : 80;
      const reqPath = `${parsedUrl.pathname || '/'}${parsedUrl.search || ''}`;

      const hasBody =
        typeof body === 'string' &&
        body.length > 0 &&
        method !== 'GET' &&
        method !== 'OPTIONS';
      const bodyBuffer = hasBody ? Buffer.from(body, 'utf8') : null;

      const outgoingHeaders: Record<string, string> = {
        Host: parsedUrl.host,
        'User-Agent': 'Cyrex-HTTP-Repeater/1.0',
        Accept: '*/*',
        ...headers,
        Connection: 'close',
      };
      if (bodyBuffer) {
        outgoingHeaders['Content-Length'] = String(bodyBuffer.byteLength);
      }

      const startNs = process.hrtime.bigint();
      const requestOptions: https.RequestOptions = {
        hostname: pinnedIp,
        port,
        path: reqPath,
        method,
        family,
        timeout: REPEATER_TIMEOUT_MS,
        headers: outgoingHeaders,
        // Pin DNS lookup to validated IP so DNS rebinding cannot bypass SSRF checks
        ...(isHttps ? { servername: parsedUrl.hostname, rejectUnauthorized: false } : {}),
      };

      const transport = isHttps ? https : http;
      const req = transport.request(requestOptions, (res) => {
        const chunks: Buffer[] = [];
        let receivedBytes = 0;
        let truncated = false;

        res.on('data', (chunk: Buffer) => {
          if (receivedBytes >= REPEATER_MAX_RESPONSE_BYTES) {
            truncated = true;
            res.destroy();
            return;
          }
          const remaining = REPEATER_MAX_RESPONSE_BYTES - receivedBytes;
          if (chunk.length > remaining) {
            chunks.push(chunk.subarray(0, remaining));
            receivedBytes += remaining;
            truncated = true;
            res.destroy();
          } else {
            chunks.push(chunk);
            receivedBytes += chunk.length;
          }
        });

        const finalize = () => {
          const latencyMs = Math.max(
            1,
            Math.round(Number(process.hrtime.bigint() - startNs) / 1_000_000),
          );
          const status = res.statusCode || 0;
          const statusText = res.statusMessage || http.STATUS_CODES[status] || '';
          const httpVersion = res.httpVersion || '1.1';

          const flatHeaders: Record<string, string> = {};
          const rawHeaderLines: string[] = [`HTTP/${httpVersion} ${status} ${statusText}`.trim()];
          for (const [k, v] of Object.entries(res.headers)) {
            if (v === undefined) continue;
            const valueStr = Array.isArray(v) ? v.join(', ') : String(v);
            flatHeaders[k] = valueStr;
            if (Array.isArray(v)) {
              for (const item of v) rawHeaderLines.push(`${k}: ${item}`);
            } else {
              rawHeaderLines.push(`${k}: ${v}`);
            }
          }

          const rawBody = Buffer.concat(chunks).toString('utf8');
          resolve({
            status,
            statusText,
            httpVersion,
            latencyMs,
            headers: flatHeaders,
            rawHeaders: rawHeaderLines.join('\n'),
            rawBody,
            sizeBytes: receivedBytes,
            truncated,
          });
        };

        res.on('end', finalize);
        res.on('close', () => {
          if (truncated) finalize();
        });
      });

      req.setTimeout(REPEATER_TIMEOUT_MS, () => {
        req.destroy(new Error('Request timed out after 10 seconds.'));
      });

      req.on('error', (err) => {
        reject(err);
      });

      if (bodyBuffer) {
        req.write(bodyBuffer);
      }
      req.end();
    });
  }

  app.post('/api/repeater/send', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`repeater:${clientIp}`, 30, 60_000)) {
      res.status(429).json({
        error: 'Rate limit exceeded. Wait a minute before sending more requests.',
      });
      return;
    }

    const parsed = repeaterRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid HTTP repeater request.',
      });
      return;
    }

    const { method, url, headers = [], body } = parsed.data;

    let parsedUrl: URL;
    let resolved: { ipv4: string[]; ipv6: string[] };
    let pinned: { ip: string; family: 4 | 6 };
    try {
      parsedUrl = parseAndValidateTargetUrl(url);
      resolved = await resolvePublicIps(parsedUrl.hostname);
      pinned = getPreferredPublicIp(resolved);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Target URL blocked by SSRF policy.',
      });
      return;
    }

    // Sanitize custom request headers (block hop-by-hop headers and CRLF injection)
    const cleanHeaders: Record<string, string> = {};
    for (const row of headers) {
      const key = row.key.trim();
      if (!key) continue;
      if (!HEADER_NAME_REGEX.test(key)) {
        res.status(400).json({ error: `Invalid header name: "${key.slice(0, 40)}".` });
        return;
      }
      const lower = key.toLowerCase();
      if (BLOCKED_REQUEST_HEADERS.has(lower)) continue;
      if (/[\r\n]/.test(row.value)) {
        res.status(400).json({ error: `Header "${key}" contains invalid newline characters.` });
        return;
      }
      cleanHeaders[key] = row.value.trim();
    }

    try {
      const result = await sendPinnedHttpRequest({
        parsedUrl,
        pinnedIp: pinned.ip,
        family: pinned.family,
        method,
        headers: cleanHeaders,
        body,
      });

      const contentType =
        result.headers['content-type'] || result.headers['Content-Type'] || '';
      let formattedBody = result.rawBody;
      let isJson = false;
      const trimmedBody = result.rawBody.trim();
      if (
        trimmedBody.length > 0 &&
        (contentType.toLowerCase().includes('json') ||
          trimmedBody.startsWith('{') ||
          trimmedBody.startsWith('['))
      ) {
        try {
          formattedBody = JSON.stringify(JSON.parse(trimmedBody), null, 2);
          isJson = true;
        } catch {
          formattedBody = result.rawBody;
        }
      }

      res.json({
        status: result.status,
        statusText: result.statusText,
        httpVersion: result.httpVersion,
        latencyMs: result.latencyMs,
        sizeBytes: result.sizeBytes,
        headers: result.headers,
        rawHeaders: result.rawHeaders,
        body: formattedBody,
        rawBody: result.rawBody,
        contentType,
        isJson,
        truncated: result.truncated,
        resolvedIp: pinned.ip,
        targetUrl: parsedUrl.toString(),
        redirectLocation: result.headers.location || null,
        timestamp: new Date().toISOString(),
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to complete HTTP request.';
      const isTimeout = message.toLowerCase().includes('timed out');
      res.status(isTimeout ? 504 : 502).json({ error: message });
    }
  });

  // ------------------------------------------------------------------
  // CVE & Threat Intel — NIST NVD v2.0 + CISA KEV (In-Memory Cached)
  // ------------------------------------------------------------------
  const NVD_CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes
  const KEV_CACHE_TTL_MS = 30 * 60 * 1000; // 30 minutes
  const NVD_CACHE_MAX_ENTRIES = 100;
  const NVD_BASE_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
  const CISA_KEV_URL =
    'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
  const CVE_ID_PATTERN = /^CVE-\d{4}-\d{4,}$/i;

  interface CachedKevVulnerability {
    cveID: string;
    vendorProject: string;
    product: string;
    vulnerabilityName: string;
    dateAdded: string;
    shortDescription: string;
    requiredAction: string;
    dueDate: string;
    knownRansomwareCampaignUse: string;
    notes: string;
    cwes: string[];
  }

  interface KevCacheRecord {
    fetchedAt: number;
    expiresAt: number;
    catalogVersion: string;
    dateReleased: string;
    entries: CachedKevVulnerability[];
    byCve: Map<string, CachedKevVulnerability>;
  }

  interface ParsedCveResult {
    id: string;
    published: string | null;
    lastModified: string | null;
    description: string;
    cvssScore: number | null;
    cvssVersion: string | null;
    cvssVector: string | null;
    severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
    cweIds: string[];
    references: Array<{ url: string; source: string; tags: string[] }>;
    kev: CachedKevVulnerability | null;
  }

  const nvdSearchCache = new Map<
    string,
    { cachedAt: number; expiresAt: number; totalResults: number; mode: 'cveId' | 'keyword'; results: Omit<ParsedCveResult, 'kev'>[] }
  >();
  let kevCache: KevCacheRecord | null = null;
  let kevInFlight: Promise<KevCacheRecord> | null = null;

  function sanitizeHttpUrl(raw: unknown): string | null {
    if (typeof raw !== 'string') return null;
    try {
      const parsed = new URL(raw);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        return parsed.toString();
      }
      return null;
    } catch {
      return null;
    }
  }

  function normalizeNvdSeverity(
    rawSeverity: unknown,
    score: number | null,
  ): 'Critical' | 'High' | 'Medium' | 'Low' | 'Info' {
    const upper = typeof rawSeverity === 'string' ? rawSeverity.toUpperCase() : '';
    if (upper === 'CRITICAL') return 'Critical';
    if (upper === 'HIGH') return 'High';
    if (upper === 'MEDIUM') return 'Medium';
    if (upper === 'LOW') return 'Low';
    if (upper === 'NONE') return 'Info';
    if (score !== null) {
      if (score >= 9.0) return 'Critical';
      if (score >= 7.0) return 'High';
      if (score >= 4.0) return 'Medium';
      if (score > 0) return 'Low';
    }
    return 'Info';
  }

  async function fetchCisaKevCatalog(forceRefresh = false): Promise<KevCacheRecord> {
    const now = Date.now();
    if (!forceRefresh && kevCache && now < kevCache.expiresAt) {
      return kevCache;
    }
    if (kevInFlight) return kevInFlight;

    kevInFlight = (async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 14_000);
      try {
        const res = await fetch(CISA_KEV_URL, {
          signal: controller.signal,
          headers: {
            Accept: 'application/json',
            'User-Agent': 'Cyrex-Workbench/1.0 (Authorized Security Research)',
          },
        });
        if (!res.ok) {
          throw new Error(`CISA KEV feed returned HTTP ${res.status}`);
        }
        const raw = (await res.json()) as {
          catalogVersion?: string;
          dateReleased?: string;
          vulnerabilities?: Array<Record<string, unknown>>;
        };
        const list = Array.isArray(raw.vulnerabilities) ? raw.vulnerabilities : [];
        const entries: CachedKevVulnerability[] = [];
        const byCve = new Map<string, CachedKevVulnerability>();

        for (const item of list) {
          const cveID = typeof item.cveID === 'string' ? item.cveID.trim().toUpperCase() : '';
          if (!cveID) continue;
          const entry: CachedKevVulnerability = {
            cveID,
            vendorProject: typeof item.vendorProject === 'string' ? item.vendorProject : 'Unknown',
            product: typeof item.product === 'string' ? item.product : 'Unknown',
            vulnerabilityName:
              typeof item.vulnerabilityName === 'string' ? item.vulnerabilityName : cveID,
            dateAdded: typeof item.dateAdded === 'string' ? item.dateAdded : '',
            shortDescription:
              typeof item.shortDescription === 'string' ? item.shortDescription : '',
            requiredAction: typeof item.requiredAction === 'string' ? item.requiredAction : '',
            dueDate: typeof item.dueDate === 'string' ? item.dueDate : '',
            knownRansomwareCampaignUse:
              typeof item.knownRansomwareCampaignUse === 'string'
                ? item.knownRansomwareCampaignUse
                : 'Unknown',
            notes: typeof item.notes === 'string' ? item.notes : '',
            cwes: Array.isArray(item.cwes)
              ? item.cwes.filter((c): c is string => typeof c === 'string')
              : [],
          };
          entries.push(entry);
          byCve.set(cveID, entry);
        }

        entries.sort((a, b) => b.dateAdded.localeCompare(a.dateAdded));
        const record: KevCacheRecord = {
          fetchedAt: Date.now(),
          expiresAt: Date.now() + KEV_CACHE_TTL_MS,
          catalogVersion: raw.catalogVersion || 'unknown',
          dateReleased: raw.dateReleased || '',
          entries,
          byCve,
        };
        kevCache = record;
        return record;
      } finally {
        clearTimeout(timer);
        kevInFlight = null;
      }
    })();

    return kevInFlight;
  }

  function extractNvdItem(vuln: Record<string, unknown>): Omit<ParsedCveResult, 'kev'> | null {
    const cve = vuln.cve as Record<string, unknown> | undefined;
    if (!cve || typeof cve.id !== 'string') return null;

    const descriptions = Array.isArray(cve.descriptions)
      ? (cve.descriptions as Array<{ lang?: string; value?: string }>)
      : [];
    const englishDesc =
      descriptions.find((d) => d.lang === 'en' && typeof d.value === 'string')?.value ||
      descriptions.find((d) => typeof d.value === 'string')?.value ||
      'No description available from NIST NVD.';

    const metrics = (cve.metrics as Record<string, Array<Record<string, unknown>>>) || {};
    let cvssScore: number | null = null;
    let cvssVersion: string | null = null;
    let cvssVector: string | null = null;
    let rawSeverity: unknown = undefined;

    const pickMetric = (key: string, label: string) => {
      const arr = metrics[key];
      if (!Array.isArray(arr) || arr.length === 0) return false;
      const primary = arr.find((m) => m.type === 'Primary') || arr[0];
      const data = primary?.cvssData as Record<string, unknown> | undefined;
      if (!data || typeof data.baseScore !== 'number') return false;
      cvssScore = data.baseScore;
      cvssVersion = label;
      cvssVector = typeof data.vectorString === 'string' ? data.vectorString : null;
      rawSeverity = data.baseSeverity ?? primary?.baseSeverity;
      return true;
    };

    if (!pickMetric('cvssMetricV31', '3.1')) {
      if (!pickMetric('cvssMetricV30', '3.0')) {
        pickMetric('cvssMetricV2', '2.0');
      }
    }

    const cweSet = new Set<string>();
    const weaknesses = Array.isArray(cve.weaknesses)
      ? (cve.weaknesses as Array<{ description?: Array<{ value?: string }> }>)
      : [];
    for (const w of weaknesses) {
      for (const d of w.description || []) {
        if (typeof d.value === 'string' && /^CWE-\d+$/i.test(d.value.trim())) {
          cweSet.add(d.value.trim().toUpperCase());
        }
      }
    }

    const references: Array<{ url: string; source: string; tags: string[] }> = [];
    const rawRefs = Array.isArray(cve.references)
      ? (cve.references as Array<{ url?: string; source?: string; tags?: string[] }>)
      : [];
    const seenUrls = new Set<string>();
    for (const ref of rawRefs) {
      const safeUrl = sanitizeHttpUrl(ref.url);
      if (!safeUrl || seenUrls.has(safeUrl)) continue;
      seenUrls.add(safeUrl);
      references.push({
        url: safeUrl,
        source: typeof ref.source === 'string' ? ref.source : 'Reference',
        tags: Array.isArray(ref.tags)
          ? ref.tags.filter((t): t is string => typeof t === 'string').slice(0, 4)
          : [],
      });
      if (references.length >= 10) break;
    }

    return {
      id: cve.id.toUpperCase(),
      published: typeof cve.published === 'string' ? cve.published : null,
      lastModified: typeof cve.lastModified === 'string' ? cve.lastModified : null,
      description: englishDesc.trim(),
      cvssScore,
      cvssVersion,
      cvssVector,
      severity: normalizeNvdSeverity(rawSeverity, cvssScore),
      cweIds: Array.from(cweSet).slice(0, 6),
      references,
    };
  }

  const cveQuerySchema = z.object({
    query: z.string().trim().min(2, 'Enter at least 2 characters or a CVE ID.').max(120),
  });

  app.get('/api/intel/kev', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`intel-kev:${clientIp}`, 30, 60_000)) {
      res.status(429).json({ error: 'Rate limit exceeded. Please wait before refreshing CISA KEV.' });
      return;
    }

    const q = typeof req.query.query === 'string' ? req.query.query.trim().toLowerCase() : '';
    const ransomwareOnly = req.query.ransomware === 'true';
    const refresh = req.query.refresh === 'true';
    const rawLimit = Number(req.query.limit);
    const maxItems = Number.isFinite(rawLimit)
      ? Math.max(1, Math.min(200, Math.floor(rawLimit)))
      : 60;

    const wasCached = Boolean(kevCache && Date.now() < kevCache.expiresAt && !refresh);

    try {
      const catalog = await fetchCisaKevCatalog(refresh);
      let filtered = catalog.entries;
      if (ransomwareOnly) {
        filtered = filtered.filter(
          (e) => e.knownRansomwareCampaignUse.toLowerCase() === 'known',
        );
      }
      if (q) {
        filtered = filtered.filter(
          (e) =>
            e.cveID.toLowerCase().includes(q) ||
            e.vendorProject.toLowerCase().includes(q) ||
            e.product.toLowerCase().includes(q) ||
            e.vulnerabilityName.toLowerCase().includes(q) ||
            e.shortDescription.toLowerCase().includes(q),
        );
      }

      res.json({
        catalogVersion: catalog.catalogVersion,
        dateReleased: catalog.dateReleased,
        totalCount: catalog.entries.length,
        matchedCount: filtered.length,
        cached: wasCached,
        cachedAt: new Date(catalog.fetchedAt).toISOString(),
        vulnerabilities: filtered.slice(0, maxItems),
      });
    } catch (err) {
      if (kevCache) {
        res.json({
          catalogVersion: kevCache.catalogVersion,
          dateReleased: kevCache.dateReleased,
          totalCount: kevCache.entries.length,
          matchedCount: kevCache.entries.length,
          cached: true,
          stale: true,
          cachedAt: new Date(kevCache.fetchedAt).toISOString(),
          vulnerabilities: kevCache.entries.slice(0, maxItems),
        });
        return;
      }
      res.status(502).json({
        error:
          err instanceof Error
            ? `Failed to fetch CISA KEV catalog: ${err.message}`
            : 'Unable to reach CISA KEV feed.',
      });
    }
  });

  app.get('/api/intel/cve', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`intel-cve:${clientIp}`, 25, 60_000)) {
      res.status(429).json({
        error: 'Rate limit exceeded. Please wait a minute before running more CVE lookups.',
      });
      return;
    }

    const parsed = cveQuerySchema.safeParse({ query: req.query.query });
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Provide a valid CVE ID or software keyword.',
      });
      return;
    }

    const rawQuery = parsed.data.query;
    const isCveId = CVE_ID_PATTERN.test(rawQuery);
    const cacheKey = `${isCveId ? 'id' : 'kw'}:${rawQuery.toUpperCase()}`;

    // Best-effort CISA KEV catalog sync (never blocks NVD results if CISA temporarily fails)
    let kevCatalog: KevCacheRecord | null = null;
    try {
      kevCatalog = await fetchCisaKevCatalog(false);
    } catch {
      kevCatalog = kevCache;
    }

    const now = Date.now();
    const cachedEntry = nvdSearchCache.get(cacheKey);
    if (cachedEntry && now < cachedEntry.expiresAt) {
      const enriched: ParsedCveResult[] = cachedEntry.results.map((item) => ({
        ...item,
        kev: kevCatalog?.byCve.get(item.id) || null,
      }));
      res.json({
        query: rawQuery,
        mode: cachedEntry.mode,
        totalResults: cachedEntry.totalResults,
        cached: true,
        cachedAt: new Date(cachedEntry.cachedAt).toISOString(),
        kevCatalogSynced: Boolean(kevCatalog),
        kevCatalogCount: kevCatalog?.entries.length || 0,
        results: enriched,
      });
      return;
    }

    const url = new URL(NVD_BASE_URL);
    if (isCveId) {
      url.searchParams.set('cveId', rawQuery.toUpperCase());
    } else {
      url.searchParams.set('keywordSearch', rawQuery);
      url.searchParams.set('resultsPerPage', '20');
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 14_000);
    const headers: Record<string, string> = {
      Accept: 'application/json',
      'User-Agent': 'Cyrex-Workbench/1.0 (Authorized Security Research)',
    };
    if (process.env.NVD_API_KEY) {
      headers.apiKey = process.env.NVD_API_KEY;
    }

    try {
      const nvdRes = await fetch(url.toString(), { signal: controller.signal, headers });
      if (nvdRes.status === 404 && isCveId) {
        nvdSearchCache.set(cacheKey, {
          cachedAt: now,
          expiresAt: now + NVD_CACHE_TTL_MS,
          totalResults: 0,
          mode: 'cveId',
          results: [],
        });
        res.json({
          query: rawQuery,
          mode: 'cveId',
          totalResults: 0,
          cached: false,
          cachedAt: new Date(now).toISOString(),
          kevCatalogSynced: Boolean(kevCatalog),
          kevCatalogCount: kevCatalog?.entries.length || 0,
          results: [],
        });
        return;
      }
      if (nvdRes.status === 403 || nvdRes.status === 429) {
        res.status(429).json({
          error:
            'NIST NVD API rate limit reached. Results are cached for 15 minutes — please retry in a moment.',
        });
        return;
      }
      if (!nvdRes.ok) {
        res.status(502).json({
          error: `NIST NVD API returned HTTP ${nvdRes.status}. Please try again shortly.`,
        });
        return;
      }

      const data = (await nvdRes.json()) as {
        totalResults?: number;
        vulnerabilities?: Array<Record<string, unknown>>;
      };
      const rawVulns = Array.isArray(data.vulnerabilities) ? data.vulnerabilities : [];
      const parsedItems = rawVulns
        .map((v) => extractNvdItem(v))
        .filter((item): item is Omit<ParsedCveResult, 'kev'> => item !== null);

      // Sort: CISA KEV first, then CVSS score descending, then published date descending
      parsedItems.sort((a, b) => {
        const aKev = kevCatalog?.byCve.has(a.id) ? 1 : 0;
        const bKev = kevCatalog?.byCve.has(b.id) ? 1 : 0;
        if (bKev !== aKev) return bKev - aKev;
        const aScore = a.cvssScore ?? -1;
        const bScore = b.cvssScore ?? -1;
        if (bScore !== aScore) return bScore - aScore;
        return (b.published || '').localeCompare(a.published || '');
      });

      if (nvdSearchCache.size >= NVD_CACHE_MAX_ENTRIES) {
        const oldestKey = nvdSearchCache.keys().next().value;
        if (oldestKey) nvdSearchCache.delete(oldestKey);
      }
      nvdSearchCache.set(cacheKey, {
        cachedAt: now,
        expiresAt: now + NVD_CACHE_TTL_MS,
        totalResults: typeof data.totalResults === 'number' ? data.totalResults : parsedItems.length,
        mode: isCveId ? 'cveId' : 'keyword',
        results: parsedItems,
      });

      const enriched: ParsedCveResult[] = parsedItems.map((item) => ({
        ...item,
        kev: kevCatalog?.byCve.get(item.id) || null,
      }));

      res.json({
        query: rawQuery,
        mode: isCveId ? 'cveId' : 'keyword',
        totalResults: typeof data.totalResults === 'number' ? data.totalResults : parsedItems.length,
        cached: false,
        cachedAt: new Date(now).toISOString(),
        kevCatalogSynced: Boolean(kevCatalog),
        kevCatalogCount: kevCatalog?.entries.length || 0,
        results: enriched,
      });
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        res.status(504).json({
          error: 'NIST NVD API timed out. Try a more specific CVE ID or keyword.',
        });
        return;
      }
      res.status(502).json({
        error:
          err instanceof Error
            ? `Failed to query NIST NVD API: ${err.message}`
            : 'Unable to reach NIST NVD API.',
      });
    } finally {
      clearTimeout(timer);
    }
  });

  // ------------------------------------------------------------------
  // 1. POST /api/recon/headers — HTTP Security Headers & Grade
  // ------------------------------------------------------------------
  app.post('/api/recon/headers', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`recon-headers:${clientIp}`, 25, 60_000)) {
      res.status(429).json({ error: 'Rate limit exceeded. Please wait a minute before retrying.' });
      return;
    }

    const parsed = targetOnlySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide a valid public URL or domain name.' });
      return;
    }

    try {
      const targetUrl = parseAndValidateTargetUrl(parsed.data.target);
      const resolved = await resolvePublicIps(targetUrl.hostname);
      const { ip, family } = getPreferredPublicIp(resolved);

      let response: { statusCode: number; headers: http.IncomingHttpHeaders };
      try {
        response = await safeFetchResponseHeaders(targetUrl, ip, family, 'HEAD');
        if (response.statusCode === 405 || response.statusCode === 403) {
          response = await safeFetchResponseHeaders(targetUrl, ip, family, 'GET');
        }
      } catch {
        response = await safeFetchResponseHeaders(targetUrl, ip, family, 'GET');
      }

      const analysis = gradeSecurityHeaders(response.headers, targetUrl.protocol === 'https:');
      const redirectLocation = getHeaderString(response.headers, 'location');

      res.json({
        target: targetUrl.hostname,
        url: targetUrl.toString(),
        resolvedIp: ip,
        statusCode: response.statusCode,
        redirectLocation,
        ...analysis,
        checkedAt: new Date().toISOString(),
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to analyze HTTP security headers.',
      });
    }
  });

  // ------------------------------------------------------------------
  // 2. POST /api/recon/dns — Native DNS Lookups + SPF/DMARC Inspection
  // ------------------------------------------------------------------
  app.post('/api/recon/dns', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`recon-dns:${clientIp}`, 30, 60_000)) {
      res.status(429).json({ error: 'Rate limit exceeded. Please wait a minute before retrying.' });
      return;
    }

    const parsed = targetOnlySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide a valid domain name or URL.' });
      return;
    }

    let hostname: string;
    try {
      hostname = normalizeHostname(parsed.data.target);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid target domain.' });
      return;
    }

    try {
      const [aRes, aaaaRes, mxRes, txtRes, nsRes, cnameRes, dmarcRes] = await Promise.allSettled([
        dns.resolve4(hostname),
        dns.resolve6(hostname),
        dns.resolveMx(hostname),
        dns.resolveTxt(hostname),
        dns.resolveNs(hostname),
        dns.resolveCname(hostname),
        dns.resolveTxt(`_dmarc.${hostname}`),
      ]);

      const a = aRes.status === 'fulfilled' ? aRes.value.slice(0, 16) : [];
      const aaaa = aaaaRes.status === 'fulfilled' ? aaaaRes.value.slice(0, 12) : [];
      const mx =
        mxRes.status === 'fulfilled'
          ? [...mxRes.value]
              .sort((x, y) => x.priority - y.priority)
              .slice(0, 12)
              .map((r) => ({ priority: r.priority, exchange: r.exchange }))
          : [];
      const txt =
        txtRes.status === 'fulfilled'
          ? txtRes.value.map((chunks) => chunks.join('')).slice(0, 20)
          : [];
      const ns = nsRes.status === 'fulfilled' ? nsRes.value.slice(0, 10) : [];
      const cname = cnameRes.status === 'fulfilled' ? cnameRes.value.slice(0, 8) : [];
      const dmarcTxt =
        dmarcRes.status === 'fulfilled'
          ? dmarcRes.value.map((chunks) => chunks.join('')).slice(0, 8)
          : [];

      const spf = parseSpfRecord(txt);
      const dmarc = parseDmarcRecord(dmarcTxt);
      const warnings: string[] = [];

      if (a.some((ip) => isPrivateOrReservedIp(ip)) || aaaa.some((ip) => isPrivateOrReservedIp(ip))) {
        warnings.push('One or more DNS A/AAAA records resolve to private or reserved IP ranges.');
      }
      if (!spf.present || spf.status === 'Weak') warnings.push(spf.assessment);
      if (!dmarc.present || dmarc.status === 'Weak') warnings.push(dmarc.assessment);

      const recordCount = a.length + aaaa.length + mx.length + txt.length + ns.length + cname.length;

      res.json({
        target: hostname,
        records: { a, aaaa, mx, txt, ns, cname },
        emailSecurity: { spf, dmarc },
        warnings,
        recordCount,
        checkedAt: new Date().toISOString(),
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to perform DNS lookup.',
      });
    }
  });

  // ------------------------------------------------------------------
  // 3. POST /api/recon/ssl — TLS/SSL Certificate & Protocol Inspection
  // ------------------------------------------------------------------
  app.post('/api/recon/ssl', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`recon-ssl:${clientIp}`, 25, 60_000)) {
      res.status(429).json({ error: 'Rate limit exceeded. Please wait a minute before retrying.' });
      return;
    }

    const parsed = targetOnlySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide a valid public domain name or URL.' });
      return;
    }

    try {
      const targetUrl = parseAndValidateTargetUrl(parsed.data.target);
      const resolved = await resolvePublicIps(targetUrl.hostname);
      const { ip, family } = getPreferredPublicIp(resolved);
      const cert = await inspectTlsCertificate(targetUrl.hostname, ip, family);

      res.json({
        target: targetUrl.hostname,
        resolvedIp: ip,
        ...cert,
        checkedAt: new Date().toISOString(),
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to inspect TLS/SSL certificate.',
      });
    }
  });

  // ------------------------------------------------------------------
  // Legacy Combined Passive Recon Endpoint
  // ------------------------------------------------------------------
  app.post('/api/recon/inspect', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`recon:${clientIp}`, 20, 60_000)) {
      res.status(429).json({ error: 'Rate limit exceeded. Please wait a minute before running another check.' });
      return;
    }

    const parsed = reconRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid scan request. Provide a valid domain name and check type.' });
      return;
    }

    let hostname: string;
    try {
      hostname = normalizeHostname(parsed.data.target);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid target hostname.' });
      return;
    }

    const { scanType } = parsed.data;
    const highlights: string[] = [];

    try {
      const { ipv4, ipv6 } = await resolvePublicIps(hostname);

      const [mxRes, txtRes, nsRes, cnameRes] = await Promise.allSettled([
        dns.resolveMx(hostname),
        dns.resolveTxt(hostname),
        dns.resolveNs(hostname),
        dns.resolveCname(hostname),
      ]);

      const dnsRecords = {
        a: ipv4.slice(0, 12),
        aaaa: ipv6.slice(0, 8),
        mx: mxRes.status === 'fulfilled'
          ? mxRes.value.map((r) => `${r.priority} ${r.exchange}`).slice(0, 10)
          : [],
        txt: txtRes.status === 'fulfilled'
          ? txtRes.value.map((chunks) => chunks.join('')).slice(0, 10)
          : [],
        ns: nsRes.status === 'fulfilled' ? nsRes.value.slice(0, 8) : [],
        cname: cnameRes.status === 'fulfilled' ? cnameRes.value.slice(0, 6) : [],
      };

      if (ipv4.length > 0) highlights.push(`A records: ${ipv4.slice(0, 4).join(', ')}`);
      if (dnsRecords.ns.length > 0) highlights.push(`Nameservers: ${dnsRecords.ns.slice(0, 3).join(', ')}`);
      if (dnsRecords.mx.length > 0) highlights.push(`MX records found: ${dnsRecords.mx.length}`);

      let headersResult: {
        statusCode: number | null;
        checks: Array<{ label: string; present: boolean; value: string | null; importance: string }>;
        serverBanner: string | null;
        poweredBy: string | null;
        fetchError: string | null;
      } | null = null;

      if (scanType === 'DNS & Headers' || scanType === 'WHOIS & Tech') {
        try {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 5000);
          const response = await fetch(`https://${hostname}/`, {
            method: 'HEAD',
            redirect: 'manual',
            signal: controller.signal,
            headers: { 'User-Agent': 'Cyrex-Passive-Header-Check/1.0' },
          });
          clearTimeout(timer);

          const checks = SECURITY_HEADERS.map((h) => {
            const val = response.headers.get(h.key);
            return {
              label: h.label,
              present: Boolean(val),
              value: val ? val.slice(0, 220) : null,
              importance: h.importance,
            };
          });

          const missingCount = checks.filter((c) => !c.present).length;
          const serverBanner = response.headers.get('server');
          const poweredBy = response.headers.get('x-powered-by');

          if (missingCount > 0) {
            highlights.push(`Missing ${missingCount} of ${checks.length} security headers`);
          } else {
            highlights.push('All 6 checked HTTP security headers are present');
          }
          if (serverBanner) highlights.push(`Server banner disclosed: ${serverBanner.slice(0, 80)}`);
          if (poweredBy) highlights.push(`X-Powered-By disclosed: ${poweredBy.slice(0, 80)}`);

          headersResult = {
            statusCode: response.status,
            checks,
            serverBanner: serverBanner ? serverBanner.slice(0, 120) : null,
            poweredBy: poweredBy ? poweredBy.slice(0, 120) : null,
            fetchError: null,
          };
        } catch (err) {
          headersResult = {
            statusCode: null,
            checks: SECURITY_HEADERS.map((h) => ({
              label: h.label,
              present: false,
              value: null,
              importance: h.importance,
            })),
            serverBanner: null,
            poweredBy: null,
            fetchError: err instanceof Error ? err.message : 'Unable to fetch HTTPS headers.',
          };
          highlights.push('HTTPS HEAD probe did not complete');
        }
      }

      let tlsResult = null;
      if (scanType === 'TLS & Cert Check' || scanType === 'DNS & Headers') {
        try {
          tlsResult = await inspectTlsCertificate(hostname);
          highlights.push(
            `TLS ${tlsResult.protocol || 'unknown'} · Issuer: ${tlsResult.issuer}${
              tlsResult.daysRemaining !== null ? ` · ${tlsResult.daysRemaining}d left` : ''
            }`,
          );
        } catch (err) {
          highlights.push(err instanceof Error ? err.message.slice(0, 140) : 'TLS check failed');
        }
      }

      // Passive subdomain DNS resolution for a curated small list of common prefixes
      let discoveredSubdomains: Array<{ host: string; ips: string[] }> = [];
      if (scanType === 'Subdomain Intel') {
        const commonPrefixes = ['www', 'api', 'app', 'portal', 'mail', 'dev', 'staging', 'docs', 'cdn', 'status'];
        const checks = await Promise.allSettled(
          commonPrefixes.map(async (sub) => {
            const fqdn = `${sub}.${hostname}`;
            const ips = await dns.resolve4(fqdn);
            const publicIps = ips.filter((ip) => !isPrivateOrReservedIp(ip));
            return publicIps.length > 0 ? { host: fqdn, ips: publicIps.slice(0, 3) } : null;
          }),
        );
        discoveredSubdomains = checks
          .filter((r): r is PromiseFulfilledResult<{ host: string; ips: string[] } | null> => r.status === 'fulfilled')
          .map((r) => r.value)
          .filter((v): v is { host: string; ips: string[] } => v !== null);

        highlights.push(`Resolved ${discoveredSubdomains.length} common public subdomains`);
        for (const sub of discoveredSubdomains.slice(0, 4)) {
          highlights.push(`Subdomain: ${sub.host} -> ${sub.ips[0]}`);
        }
      }

      // DNS / Email posture hints for WHOIS & Tech
      const techHints: string[] = [];
      if (scanType === 'WHOIS & Tech' || scanType === 'DNS & Headers') {
        const hasSpf = dnsRecords.txt.some((t) => t.toLowerCase().includes('v=spf1'));
        techHints.push(hasSpf ? 'SPF TXT record configured' : 'No SPF TXT record detected');
        if (headersResult?.serverBanner) techHints.push(`Server: ${headersResult.serverBanner}`);
        if (headersResult?.poweredBy) techHints.push(`Runtime header: ${headersResult.poweredBy}`);
        for (const txt of dnsRecords.txt.slice(0, 6)) {
          if (txt.includes('google-site-verification')) techHints.push('Google Workspace / Search verification TXT found');
          if (txt.includes('MS=')) techHints.push('Microsoft 365 verification TXT found');
        }
      }

      const resultCount =
        dnsRecords.a.length +
        dnsRecords.aaaa.length +
        dnsRecords.mx.length +
        dnsRecords.ns.length +
        dnsRecords.txt.length +
        discoveredSubdomains.length;

      const summary = `Passive ${scanType} check completed for ${hostname}. Collected ${resultCount} DNS/discovery records${
        headersResult?.statusCode ? `, HTTPS ${headersResult.statusCode}` : ''
      }${tlsResult?.protocol ? `, ${tlsResult.protocol}` : ''}.`;

      res.json({
        target: hostname,
        scanType,
        status: 'Completed',
        summary,
        resultCount,
        highlights: highlights.slice(0, 15),
        dnsRecords,
        headers: headersResult,
        tls: tlsResult,
        subdomains: discoveredSubdomains,
        techHints,
        checkedAt: new Date().toISOString(),
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to inspect target hostname.',
      });
    }
  });

  // ------------------------------------------------------------------
  // AI Vulnerability Analyzer Endpoint (Gemini Interactions API)
  // ------------------------------------------------------------------
  app.post('/api/ai/analyze', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`ai:${clientIp}`, 15, 60_000)) {
      res.status(429).json({ error: 'Rate limit exceeded. Please wait before submitting another analysis.' });
      return;
    }

    const parsed = analyzeRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide between 10 and 60,000 characters and a valid analysis mode.' });
      return;
    }

    const { input, mode, engagementScope, fileName } = parsed.data;
    const modeGuidance: Record<typeof mode, string> = {
      'Network Scan Triage':
        'Focus on open ports, exposed administrative services, outdated software banners, weak protocols, and attack surface reduction. Map each finding to MITRE ATT&CK (e.g., "MITRE ATT&CK T1046 — Network Service Discovery") or OWASP as appropriate.',
      'Web App / HTTP Analysis':
        'Focus on Nikto findings, HTTP response headers, cookies, auth/session exposure, CORS, reflected input, information leaks, and misconfigured endpoints. Map each finding to OWASP Top 10 (e.g., "OWASP A05:2021 — Security Misconfiguration").',
      'Secure Code Review':
        'Focus on injection flaws, broken access control, unsafe deserialization, hardcoded secrets, SSRF, XSS, path traversal, and insecure cryptography. Map each finding to OWASP Top 10 and cite the matching CWE ID.',
    };

    try {
      const ai = getGeminiClient();
      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        store: false,
        generation_config: { thinking_level: 'low' },
        system_instruction:
          `You are Cyrex, a senior defensive application and infrastructure security engineer assisting with authorized penetration testing. Analysis mode: "${mode}". ${modeGuidance[mode]} Identify all distinct, evidence-grounded vulnerabilities or misconfigurations present in the input (typically 1 to 6 prioritized findings, ordered Critical to Info). Do not invent findings unsupported by the input. For each finding, provide an accurate Title, Severity, realistic estimated CVSS v3.1 base score (0.0–10.0), OWASP Top 10 or MITRE ATT&CK mapping, CWE ID, affected asset/endpoint/port when visible, clear Technical Description, 2 to 5 safe non-destructive Proof-of-Concept / Verification Steps suitable for authorized testing, concrete Remediation Guidance, and a concise hardened code or config snippet. Never generate destructive payloads or weaponized exploits.`,
        input: `Analysis Mode: ${mode}\nSource File: ${fileName || 'Pasted input'}\nAuthorized Scope Context: ${engagementScope || 'Authorized test environment'}\n\nSubmitted Artifact:\n${input}`,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              summary: {
                type: 'string',
                description: 'Brief 1 to 2 sentence triage overview of the submitted artifact.',
              },
              findings: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    title: { type: 'string', description: 'Concise vulnerability title.' },
                    severity: {
                      type: 'string',
                      enum: ['Critical', 'High', 'Medium', 'Low', 'Info'],
                    },
                    cvssScore: {
                      type: 'number',
                      description: 'Estimated CVSS v3.1 base score from 0.0 to 10.0.',
                    },
                    frameworkMapping: {
                      type: 'string',
                      description: 'OWASP Top 10 or MITRE ATT&CK mapping (e.g., OWASP A03:2021 — Injection).',
                    },
                    cweId: { type: 'string', description: 'Matching CWE identifier (e.g., CWE-89).' },
                    affectedAsset: {
                      type: 'string',
                      description: 'Affected host, port, URL, endpoint, or file path referenced in the input.',
                    },
                    technicalDescription: {
                      type: 'string',
                      description: 'Clear explanation of root cause, evidence observed, and potential impact.',
                    },
                    verificationSteps: {
                      type: 'array',
                      items: { type: 'string' },
                      description: '2 to 5 safe, non-destructive proof-of-concept / verification steps.',
                    },
                    remediation: {
                      type: 'string',
                      description: 'Actionable remediation guidance.',
                    },
                    secureExample: {
                      type: 'string',
                      description: 'Concise hardened code, header, or firewall configuration example.',
                    },
                  },
                  required: [
                    'title',
                    'severity',
                    'cvssScore',
                    'frameworkMapping',
                    'cweId',
                    'affectedAsset',
                    'technicalDescription',
                    'verificationSteps',
                    'remediation',
                    'secureExample',
                  ],
                },
              },
            },
            required: ['summary', 'findings'],
          },
        },
      });

      const rawText = interaction.output_text?.trim();
      if (!rawText) {
        res.status(502).json({ error: 'The model returned an empty response. Please try again.' });
        return;
      }

      const analysis = JSON.parse(rawText);
      res.json({ analysis });
    } catch (err) {
      const formatted = formatGeminiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  // ------------------------------------------------------------------
  // AI Report Executive Summary Endpoint
  // ------------------------------------------------------------------
  app.post('/api/ai/report-summary', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`report:${clientIp}`, 10, 60_000)) {
      res.status(429).json({ error: 'Rate limit exceeded. Please wait before generating another summary.' });
      return;
    }

    const parsed = reportSummarySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid engagement data for summary generation.' });
      return;
    }

    const {
      projectName,
      clientName,
      targetScope,
      rulesOfEngagement,
      status,
      findings,
      reconHighlights,
      scanCount,
    } = parsed.data;
    const findingsText =
      findings.length > 0
        ? findings
            .map(
              (f) =>
                `- [${f.severity} / CVSS ${f.cvssScore.toFixed(1)}] ${f.title} (Status: ${f.status}${f.cweId ? `, ${f.cweId}` : ''}${f.affectedAsset ? `, Asset: ${f.affectedAsset}` : ''})`,
            )
            .join('\n')
        : 'No vulnerabilities recorded yet.';
    const reconText =
      reconHighlights && reconHighlights.length > 0
        ? reconHighlights
            .map((r) => `- ${r.target} (${r.scanType}): ${r.summary}`)
            .join('\n')
        : `${scanCount} passive recon scan(s) saved.`;

    try {
      const ai = getGeminiClient();
      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        store: false,
        generation_config: { thinking_level: 'low' },
        system_instruction:
          'You are writing a clear, non-technical executive summary and business risk overview for a penetration testing report addressed to executive leadership, board members, and non-technical stakeholders. Avoid dense exploit jargon; translate findings into business risk, operational impact, and clear remediation priority. Ground every statement strictly in the supplied engagement data — never invent findings, assets, or metrics.',
        input: `Engagement: ${projectName}\nClient: ${clientName}\nStatus: ${status || 'Active'}\nAuthorized Scope: ${targetScope}\nRules of Engagement: ${rulesOfEngagement || 'Standard authorized testing scope.'}\nRecon Scans Completed: ${scanCount}\nRecon Highlights:\n${reconText}\n\nRecorded Findings:\n${findingsText}`,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              executiveSummary: {
                type: 'string',
                description:
                  '2 to 3 concise, plain-language paragraphs summarizing what was assessed, the overall security posture, and key business takeaways.',
              },
              overallRiskRating: {
                type: 'string',
                enum: ['Critical', 'High', 'Medium', 'Low', 'Informational'],
                description: 'Overall engagement risk level derived strictly from active findings.',
              },
              riskOverview: {
                type: 'string',
                description:
                  '1 concise plain-English paragraph explaining business impact, likelihood context, and urgency behind the risk rating.',
              },
              topPriorities: {
                type: 'array',
                items: { type: 'string' },
                description: '3 to 4 brief, non-technical action items ordered by urgency.',
              },
            },
            required: ['executiveSummary', 'overallRiskRating', 'riskOverview', 'topPriorities'],
          },
        },
      });

      const rawText = interaction.output_text?.trim();
      if (!rawText) {
        res.status(502).json({ error: 'The model returned an empty executive summary.' });
        return;
      }

      const summaryData = JSON.parse(rawText) as {
        executiveSummary: string;
        overallRiskRating: string;
        riskOverview: string;
        topPriorities: string[];
      };

      res.json(summaryData);
    } catch (err) {
      const formatted = formatGeminiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  // ------------------------------------------------------------------
  // Cyrex AI Copilot Endpoint — Context-Aware Defensive Assistant
  // ------------------------------------------------------------------
  const copilotRequestSchema = z.object({
    messages: z
      .array(
        z.object({
          role: z.enum(['user', 'assistant']),
          content: z.string().trim().min(1).max(6000),
        }),
      )
      .min(1)
      .max(16),
    context: z
      .object({
        projectName: z.string().max(120),
        clientName: z.string().max(120).optional(),
        targetScope: z.string().max(500),
        rulesOfEngagement: z.string().max(2000).optional(),
        status: z.string().max(40).optional(),
        findings: z
          .array(
            z.object({
              title: z.string().max(160),
              severity: z.enum(['Critical', 'High', 'Medium', 'Low', 'Info']),
              cvssScore: z.number().min(0).max(10),
              cweId: z.string().max(32).optional(),
              affectedAsset: z.string().max(250).optional(),
              status: z.string().max(32),
              remediation: z.string().max(600).optional(),
            }),
          )
          .max(40)
          .optional(),
        reconScans: z
          .array(
            z.object({
              target: z.string().max(255),
              scanType: z.string().max(64),
              status: z.string().max(32),
              summary: z.string().max(500),
              highlights: z.array(z.string().max(240)).max(8).optional(),
            }),
          )
          .max(20)
          .optional(),
      })
      .nullable()
      .optional(),
  });

  app.post('/api/ai/copilot', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`copilot:${clientIp}`, 20, 60_000)) {
      res.status(429).json({
        error: 'Rate limit exceeded. Please wait a minute before sending more Copilot messages.',
      });
      return;
    }

    const parsed = copilotRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid Copilot request payload.',
      });
      return;
    }

    const { messages, context } = parsed.data;

    let contextBlock = 'No active engagement is currently selected.';
    let findingCount = 0;
    let scanCount = 0;

    if (context) {
      const findingList = context.findings || [];
      const scanList = context.reconScans || [];
      findingCount = findingList.length;
      scanCount = scanList.length;

      const findingsSummary =
        findingList.length > 0
          ? findingList
              .map(
                (f, idx) =>
                  `${idx + 1}. [${f.severity} / CVSS ${f.cvssScore.toFixed(1)} / ${f.status}] ${f.title}` +
                  `${f.cweId ? ` (${f.cweId})` : ''}` +
                  `${f.affectedAsset ? ` — Asset: ${f.affectedAsset}` : ''}` +
                  `${f.remediation ? ` | Current guidance: ${f.remediation}` : ''}`,
              )
              .join('\n')
          : 'None logged yet.';

      const reconSummary =
        scanList.length > 0
          ? scanList
              .map(
                (s, idx) =>
                  `${idx + 1}. ${s.target} [${s.scanType} · ${s.status}]: ${s.summary}` +
                  (s.highlights && s.highlights.length > 0
                    ? ` (Highlights: ${s.highlights.join('; ')})`
                    : ''),
              )
              .join('\n')
          : 'No saved recon scans yet.';

      contextBlock = [
        `Active Engagement: ${context.projectName}${context.clientName ? ` (Client: ${context.clientName})` : ''}`,
        `Status: ${context.status || 'Active'}`,
        `Target Scope: ${context.targetScope}`,
        `Rules of Engagement: ${context.rulesOfEngagement || 'Standard authorized scope.'}`,
        '',
        `Latest Recon Results (${scanList.length}):`,
        reconSummary,
        '',
        `Logged Findings (${findingList.length}):`,
        findingsSummary,
      ].join('\n');
    }

    const transcript =
      messages.length === 1
        ? messages[0].content
        : messages
            .map((m) => `${m.role === 'user' ? 'User' : 'Cyrex Copilot'}: ${m.content}`)
            .join('\n\n');

    try {
      const ai = getGeminiClient();
      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        store: false,
        generation_config: { thinking_level: 'low' },
        system_instruction:
          'You are Cyrex AI Copilot, a concise senior defensive cybersecurity engineer embedded inside an authorized penetration testing workbench. Use the active engagement context strictly — never invent assets, scans, or findings that are not present. Format answers cleanly with Markdown headings, concise bullets, and fenced code blocks with language tags (e.g., ```ts, ```bash, ```nginx, ```yaml) whenever giving remediation patches, configurations, or safe defensive verification commands. Stay strictly within authorized defensive testing and remediation; never generate destructive payloads or weaponized exploits.\n\n--- ACTIVE ENGAGEMENT CONTEXT ---\n' +
          contextBlock,
        input: transcript,
      });

      const reply = interaction.output_text?.trim();
      if (!reply) {
        res.status(502).json({ error: 'Copilot returned an empty response. Please try again.' });
        return;
      }

      res.json({
        reply,
        contextAttached: context
          ? { projectName: context.projectName, findingCount, scanCount }
          : null,
      });
    } catch (err) {
      const formatted = formatGeminiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  // Clean JSON 404 for unknown API routes (before SPA fallback in both dev & prod)
  app.use('/api/*', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // ------------------------------------------------------------------
  // Frontend Static / Vite Dev Middleware
  // ------------------------------------------------------------------
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      plugins: [
        {
          name: 'disable-hmr-ws-client',
          enforce: 'post',
          transform(code, id) {
            if (id.includes('vite/dist/client/client.mjs')) {
              return {
                code: code.replace(
                  'transport.connect(createHMRHandler(handleMessage));',
                  '/* HMR WebSocket disabled in middleware mode */',
                ),
                map: null,
              };
            }
            return null;
          },
        },
      ],
      server: {
        middlewareMode: true,
        hmr: false,
        ws: false,
        watch: process.env.DISABLE_HMR === 'true' ? null : {},
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  // Final Express JSON error handler
  app.use((err: unknown, _req: Request, res: Response, _next: express.NextFunction) => {
    console.error('Unhandled server error:', err instanceof Error ? err.message : err);
    if (!res.headersSent) {
      res.status(500).json({ error: 'Internal server error.' });
    }
  });

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`Cyrex workbench listening on http://0.0.0.0:${PORT}`);
    if (!process.env.GEMINI_API_KEY) {
      console.warn(
        '[Cyrex] GEMINI_API_KEY is not set; AI endpoints will return 503 JSON errors until configured.',
      );
    }
  });

  // Graceful shutdown for Cloud Run container lifecycle
  const shutdown = (signal: string) => {
    console.log(`[Cyrex] Received ${signal}, closing HTTP server gracefully...`);
    server.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 8_000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

startServer().catch((err) => {
  console.error('Failed to start Cyrex server:', err);
  process.exit(1);
});

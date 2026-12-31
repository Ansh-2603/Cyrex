export type EngagementStatus = 'Scoping' | 'Active' | 'Reporting' | 'Completed';
export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
export type FindingStatus = 'Open' | 'Confirmed' | 'Remediated' | 'Accepted';
export type FindingSource = 'Manual' | 'AI Analyzer' | 'Recon';
export type ScanType = 'DNS & Headers' | 'Subdomain Intel' | 'TLS & Cert Check' | 'WHOIS & Tech';
export type ActivityCategory = 'engagement' | 'finding' | 'recon' | 'ai' | 'report';
export type PayloadCategory =
  | 'XSS'
  | 'SQLi'
  | 'Command Injection'
  | 'SSRF'
  | 'Path Traversal'
  | 'Auth Bypass'
  | 'Custom';

export type NavTab =
  | 'dashboard'
  | 'engagements'
  | 'recon'
  | 'repeater'
  | 'analyzer'
  | 'payloads'
  | 'intel'
  | 'reports';

// Synced verbatim with firebase-blueprint.json constraints
export const BLUEPRINT_LIMITS = {
  idPattern: /^[a-zA-Z0-9_-]+$/,
  engagement: {
    projectNameMin: 2,
    projectNameMax: 120,
    clientNameMin: 2,
    clientNameMax: 120,
    targetScopeMin: 3,
    targetScopeMax: 500,
    rulesMax: 4000,
  },
  finding: {
    titleMin: 3,
    titleMax: 160,
    cweMax: 32,
    assetMax: 250,
    descriptionMax: 4000,
    remediationMax: 4000,
  },
  recon: {
    targetMin: 3,
    targetMax: 255,
    summaryMax: 2000,
    highlightsMax: 15,
    highlightItemMax: 300,
  },
  activity: {
    actionMax: 120,
    detailMax: 300,
  },
  payload: {
    nameMin: 2,
    nameMax: 100,
    payloadMax: 2000,
    notesMax: 1000,
  },
  report: {
    titleMin: 3,
    titleMax: 160,
    summaryMax: 8000,
  },
} as const;

export interface TimestampLike {
  toDate: () => Date;
  toMillis: () => number;
}

export interface Engagement {
  id: string;
  ownerId: string;
  projectName: string;
  clientName: string;
  targetScope: string;
  rulesOfEngagement: string;
  status: EngagementStatus;
  createdAt: TimestampLike | null;
  updatedAt: TimestampLike | null;
}

export interface Finding {
  id: string;
  ownerId: string;
  engagementId: string;
  title: string;
  severity: SeverityLevel;
  cvssScore: number;
  cweId: string;
  affectedAsset: string;
  description: string;
  remediation: string;
  status: FindingStatus;
  source: FindingSource;
  createdAt: TimestampLike | null;
  updatedAt: TimestampLike | null;
}

export interface ReconScan {
  id: string;
  ownerId: string;
  engagementId: string;
  target: string;
  scanType: ScanType;
  status: 'Completed' | 'Failed';
  summary: string;
  resultCount: number;
  highlights: string[];
  createdAt: TimestampLike | null;
}

export interface ActivityLog {
  id: string;
  ownerId: string;
  engagementId: string;
  action: string;
  detail: string;
  category: ActivityCategory;
  createdAt: TimestampLike | null;
}

export interface SavedPayload {
  id: string;
  ownerId: string;
  name: string;
  category: PayloadCategory;
  payload: string;
  notes: string;
  createdAt: TimestampLike | null;
}

export interface ReportRecord {
  id: string;
  ownerId: string;
  engagementId: string;
  title: string;
  executiveSummary: string;
  findingCount: number;
  criticalHighCount: number;
  createdAt: TimestampLike | null;
}

export interface ReconApiResponse {
  target: string;
  scanType: ScanType;
  status: 'Completed' | 'Failed';
  summary: string;
  resultCount: number;
  highlights: string[];
  dnsRecords: {
    a: string[];
    aaaa: string[];
    mx: string[];
    txt: string[];
    ns: string[];
    cname: string[];
  };
  headers: {
    statusCode: number | null;
    checks: Array<{ label: string; present: boolean; value: string | null; importance: string }>;
    serverBanner: string | null;
    poweredBy: string | null;
    fetchError: string | null;
  } | null;
  tls: {
    protocol: string | null;
    authorized: boolean;
    subject: string;
    issuer: string;
    validFrom: string;
    validTo: string;
    daysRemaining: number | null;
    altNames: string[];
  } | null;
  subdomains: Array<{ host: string; ips: string[] }>;
  techHints: string[];
  checkedAt: string;
}

export interface ReconHeadersResult {
  target: string;
  url: string;
  resolvedIp: string;
  statusCode: number;
  redirectLocation: string | null;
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
  disclosures: {
    server: string | null;
    poweredBy: string | null;
  };
  warnings: string[];
  missingCount: number;
  checkedAt: string;
}

export interface ReconDnsResult {
  target: string;
  records: {
    a: string[];
    aaaa: string[];
    mx: Array<{ priority: number; exchange: string }>;
    txt: string[];
    ns: string[];
    cname: string[];
  };
  emailSecurity: {
    spf: {
      present: boolean;
      record: string | null;
      policy: string | null;
      status: 'Strong' | 'Moderate' | 'Weak' | 'Missing';
      assessment: string;
    };
    dmarc: {
      present: boolean;
      record: string | null;
      policy: string | null;
      rua: string | null;
      pct: string | null;
      status: 'Strong' | 'Moderate' | 'Weak' | 'Missing';
      assessment: string;
    };
  };
  warnings: string[];
  recordCount: number;
  checkedAt: string;
}

export interface ReconSslResult {
  target: string;
  resolvedIp: string;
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
  checkedAt: string;
}

export type AiAnalysisMode =
  | 'Network Scan Triage'
  | 'Web App / HTTP Analysis'
  | 'Secure Code Review';

export interface AiFindingItem {
  title: string;
  severity: SeverityLevel;
  cvssScore: number;
  frameworkMapping: string;
  cweId: string;
  affectedAsset: string;
  technicalDescription: string;
  verificationSteps: string[];
  remediation: string;
  secureExample: string;
}

export interface AiAnalysisResult {
  summary: string;
  findings: AiFindingItem[];
}

export interface CveReference {
  url: string;
  source: string;
  tags: string[];
}

export interface CisaKevEntry {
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

export interface CveIntelItem {
  id: string;
  published: string | null;
  lastModified: string | null;
  description: string;
  cvssScore: number | null;
  cvssVersion: string | null;
  cvssVector: string | null;
  severity: SeverityLevel;
  cweIds: string[];
  references: CveReference[];
  kev: CisaKevEntry | null;
}

export interface CveSearchResponse {
  query: string;
  mode: 'cveId' | 'keyword';
  totalResults: number;
  cached: boolean;
  cachedAt: string;
  kevCatalogSynced: boolean;
  kevCatalogCount: number;
  results: CveIntelItem[];
}

export interface KevFeedResponse {
  catalogVersion: string;
  dateReleased: string;
  totalCount: number;
  matchedCount: number;
  cached: boolean;
  stale?: boolean;
  cachedAt: string;
  vulnerabilities: CisaKevEntry[];
}

export type RepeaterMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS';

export interface RepeaterHeaderRow {
  id: string;
  key: string;
  value: string;
  enabled: boolean;
}

export interface RepeaterResponse {
  status: number;
  statusText: string;
  httpVersion: string;
  latencyMs: number;
  sizeBytes: number;
  headers: Record<string, string>;
  rawHeaders: string;
  body: string;
  rawBody: string;
  contentType: string;
  isJson: boolean;
  truncated: boolean;
  resolvedIp: string;
  targetUrl: string;
  redirectLocation: string | null;
  timestamp: string;
}

export interface RepeaterHistoryEntry {
  id: string;
  method: RepeaterMethod;
  url: string;
  headers: RepeaterHeaderRow[];
  body: string;
  response: RepeaterResponse;
  sentAt: string;
}

export interface AnalyzerPrefill {
  mode: AiAnalysisMode;
  input: string;
  fileName?: string;
  nonce: number;
}

export function formatRelativeTime(ts: TimestampLike | null | undefined): string {
  if (!ts) return 'Just now';
  const date = typeof ts.toDate === 'function' ? ts.toDate() : null;
  if (!date) return 'Just now';
  const diffSec = Math.floor((Date.now() - date.getTime()) / 1000);
  if (diffSec < 60) return 'Just now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  if (diffSec < 604800) return `${Math.floor(diffSec / 86400)}d ago`;
  return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

export function formatShortDate(ts: TimestampLike | null | undefined): string {
  if (!ts || typeof ts.toDate !== 'function') return 'Pending';
  return ts.toDate().toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

export function extractDomainFromScope(scope: string): string {
  const match = scope.match(/(?:https?:\/\/)?(?:www\.)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)/);
  return match ? match[1].toLowerCase() : '';
}

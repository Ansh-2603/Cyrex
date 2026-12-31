import {
  Engagement,
  Finding,
  ReconScan,
  SeverityLevel,
  extractDomainFromScope,
} from '../types';

export type MapNodeKind = 'root' | 'dns' | 'ssl' | 'http' | 'asset' | 'finding';

export interface MapNode {
  id: string;
  kind: MapNodeKind;
  label: string;
  sublabel: string;
  assetRef: string;
  severity?: SeverityLevel;
  cvssScore?: number;
  x: number;
  y: number;
  color: string;
  fill: string;
  linkedCves: string[];
  metadata: Array<{ label: string; value: string }>;
  highlights: string[];
  description?: string;
  remediation?: string;
  findingId?: string;
  scanId?: string;
}

export interface MapEdge {
  id: string;
  from: string;
  to: string;
  label?: string;
  color: string;
  dashed?: boolean;
}

export const FINDING_SEVERITY_COLORS: Record<
  SeverityLevel,
  { stroke: string; fill: string; text: string; badge: string }
> = {
  Critical: {
    stroke: '#ef4444',
    fill: 'rgba(239, 68, 68, 0.16)',
    text: '#fca5a5',
    badge: 'bg-red-500/20 text-red-300 border-red-500/50',
  },
  High: {
    stroke: '#f97316',
    fill: 'rgba(249, 115, 22, 0.16)',
    text: '#fdba74',
    badge: 'bg-orange-500/20 text-orange-300 border-orange-500/50',
  },
  Medium: {
    stroke: '#f59e0b',
    fill: 'rgba(245, 158, 11, 0.15)',
    text: '#fcd34d',
    badge: 'bg-amber-500/20 text-amber-300 border-amber-500/50',
  },
  Low: {
    stroke: '#3b82f6',
    fill: 'rgba(59, 130, 246, 0.16)',
    text: '#93c5fd',
    badge: 'bg-blue-500/20 text-blue-300 border-blue-500/50',
  },
  Info: {
    stroke: '#64748b',
    fill: 'rgba(100, 116, 139, 0.18)',
    text: '#cbd5e1',
    badge: 'bg-slate-500/20 text-slate-300 border-slate-500/40',
  },
};

export const KIND_COLORS: Record<Exclude<MapNodeKind, 'finding'>, { stroke: string; fill: string; label: string }> = {
  root: { stroke: '#10b981', fill: 'rgba(16, 185, 129, 0.16)', label: 'Target Scope' },
  dns: { stroke: '#06b6d4', fill: 'rgba(6, 182, 212, 0.14)', label: 'DNS Record' },
  ssl: { stroke: '#a855f7', fill: 'rgba(168, 85, 247, 0.14)', label: 'SSL / TLS' },
  http: { stroke: '#14b8a6', fill: 'rgba(20, 184, 166, 0.14)', label: 'HTTP Server' },
  asset: { stroke: '#38bdf8', fill: 'rgba(56, 189, 248, 0.14)', label: 'Recon Asset' },
};

const CVE_REGEX = /CVE-\d{4}-\d{4,}/gi;

export function extractCveIds(text: string): string[] {
  const matches = text.match(CVE_REGEX);
  if (!matches) return [];
  return Array.from(new Set(matches.map((m) => m.toUpperCase())));
}

function truncateLabel(value: string, max = 26): string {
  const clean = value.trim();
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

function normalizeHost(raw: string): string {
  const cleaned = raw.trim().toLowerCase();
  const domain = extractDomainFromScope(cleaned);
  return domain || cleaned.replace(/^https?:\/\//, '').split('/')[0];
}

export function buildAttackSurfaceGraph(
  engagement: Engagement,
  reconScans: ReconScan[],
  findings: Finding[],
): { nodes: MapNode[]; edges: MapEdge[] } {
  const centerX = 520;
  const centerY = 310;

  const scopedScans = reconScans.filter((s) => s.engagementId === engagement.id);
  const scopedFindings = findings.filter((f) => f.engagementId === engagement.id);
  const rootDomain =
    extractDomainFromScope(engagement.targetScope) ||
    engagement.targetScope.split(',')[0].trim() ||
    engagement.projectName;

  const allRootCves = extractCveIds(
    scopedFindings.map((f) => `${f.title} ${f.cweId} ${f.description}`).join(' '),
  );

  const nodes: MapNode[] = [
    {
      id: 'root',
      kind: 'root',
      label: truncateLabel(rootDomain, 28),
      sublabel: 'Root Target Scope',
      assetRef: rootDomain,
      x: centerX,
      y: centerY,
      color: KIND_COLORS.root.stroke,
      fill: KIND_COLORS.root.fill,
      linkedCves: allRootCves,
      highlights: [],
      metadata: [
        { label: 'Engagement', value: engagement.projectName },
        { label: 'Client', value: engagement.clientName },
        { label: 'Target Scope', value: engagement.targetScope },
        { label: 'Status', value: engagement.status },
        { label: 'Saved Scans', value: String(scopedScans.length) },
        { label: 'Logged Findings', value: String(scopedFindings.length) },
      ],
      description: engagement.rulesOfEngagement || 'Authorized penetration testing scope.',
    },
  ];

  const edges: MapEdge[] = [];
  const innerCandidates: Omit<MapNode, 'x' | 'y'>[] = [];
  const seenKeys = new Set<string>();
  const assetNodeIdByHost = new Map<string, string>();
  assetNodeIdByHost.set(normalizeHost(rootDomain), 'root');

  const pushUniqueInner = (key: string, node: Omit<MapNode, 'x' | 'y'>, parentId = 'root', edgeLabel?: string) => {
    if (seenKeys.has(key)) {
      const existing = innerCandidates.find((n) => n.id === node.id);
      if (existing) {
        for (const h of node.highlights) {
          if (!existing.highlights.includes(h)) existing.highlights.push(h);
        }
      }
      return;
    }
    seenKeys.add(key);
    innerCandidates.push(node);
    edges.push({
      id: `edge-${parentId}-${node.id}`,
      from: parentId,
      to: node.id,
      label: edgeLabel,
      color: node.color,
    });
  };

  for (const scan of scopedScans) {
    const scanHost = normalizeHost(scan.target);
    const parentId =
      scanHost && scanHost !== normalizeHost(rootDomain)
        ? `asset-${scanHost}`
        : 'root';

    // Distinct host/subdomain asset node
    if (parentId !== 'root' && !assetNodeIdByHost.has(scanHost)) {
      assetNodeIdByHost.set(scanHost, parentId);
      pushUniqueInner(
        `asset:${scanHost}`,
        {
          id: parentId,
          kind: 'asset',
          label: truncateLabel(scan.target, 22),
          sublabel: scan.scanType,
          assetRef: scan.target,
          color: KIND_COLORS.asset.stroke,
          fill: KIND_COLORS.asset.fill,
          linkedCves: extractCveIds(`${scan.summary} ${scan.highlights.join(' ')}`),
          scanId: scan.id,
          highlights: scan.highlights.slice(0, 6),
          metadata: [
            { label: 'Target', value: scan.target },
            { label: 'Scan Type', value: scan.scanType },
            { label: 'Status', value: scan.status },
            { label: 'Records', value: String(scan.resultCount) },
          ],
          description: scan.summary,
        },
        'root',
        'Host',
      );
    }

    const lines = [scan.summary, ...scan.highlights].filter(Boolean);
    let matchedStructured = false;

    for (const line of lines) {
      const lower = line.toLowerCase();

      // DNS records (A, AAAA, MX, NS, SPF, DMARC)
      if (
        /\b(a|aaaa|mx|ns|cname|txt|spf|dmarc|dns|ipv4|ipv6)\b/.test(lower) &&
        !lower.includes('header')
      ) {
        matchedStructured = true;
        const recordType = /\bmx\b/.test(lower)
          ? 'MX'
          : /\bns\b/.test(lower)
            ? 'NS'
            : /\bdmarc\b/.test(lower)
              ? 'DMARC'
              : /\bspf\b/.test(lower)
                ? 'SPF'
                : /\baaaa\b|\bipv6\b/.test(lower)
                  ? 'AAAA'
                  : 'A / DNS';
        const id = `dns-${scanHost}-${recordType.replace(/[^a-z0-9]/gi, '').toLowerCase()}`;
        pushUniqueInner(
          id,
          {
            id,
            kind: 'dns',
            label: `${recordType} Record`,
            sublabel: truncateLabel(line, 24),
            assetRef: scan.target,
            color: KIND_COLORS.dns.stroke,
            fill: KIND_COLORS.dns.fill,
            linkedCves: extractCveIds(line),
            scanId: scan.id,
            highlights: [line],
            metadata: [
              { label: 'Record Group', value: recordType },
              { label: 'Target', value: scan.target },
              { label: 'Source Scan', value: scan.scanType },
              { label: 'Status', value: scan.status },
            ],
            description: scan.summary,
          },
          parentId,
          'DNS',
        );
      }

      // SSL / TLS issuer & protocol
      if (/\b(tls|ssl|cert|certificate|issuer|expir|x\.509|cipher)\b/.test(lower)) {
        matchedStructured = true;
        const id = `ssl-${scanHost}`;
        pushUniqueInner(
          id,
          {
            id,
            kind: 'ssl',
            label: 'SSL / TLS Cert',
            sublabel: truncateLabel(line, 24),
            assetRef: scan.target,
            color: KIND_COLORS.ssl.stroke,
            fill: KIND_COLORS.ssl.fill,
            linkedCves: extractCveIds(line),
            scanId: scan.id,
            highlights: [line],
            metadata: [
              { label: 'Target', value: scan.target },
              { label: 'Scan Type', value: scan.scanType },
              { label: 'Status', value: scan.status },
            ],
            description: scan.summary,
          },
          parentId,
          'TLS',
        );
      }

      // HTTP Server Banner / Security Headers
      if (
        /\b(server|x-powered-by|csp|content-security-policy|hsts|strict-transport|x-frame|x-content-type|grade|banner|http|nginx|apache|cloudflare)\b/.test(
          lower,
        )
      ) {
        matchedStructured = true;
        const label = /\b(server|banner|nginx|apache|cloudflare|powered-by)\b/.test(lower)
          ? 'HTTP Banner'
          : 'HTTP Headers';
        const id = `http-${scanHost}-${label.replace(/[^a-z0-9]/gi, '').toLowerCase()}`;
        pushUniqueInner(
          id,
          {
            id,
            kind: 'http',
            label,
            sublabel: truncateLabel(line, 24),
            assetRef: scan.target,
            color: KIND_COLORS.http.stroke,
            fill: KIND_COLORS.http.fill,
            linkedCves: extractCveIds(line),
            scanId: scan.id,
            highlights: [line],
            metadata: [
              { label: 'Target', value: scan.target },
              { label: 'Category', value: label },
              { label: 'Source Scan', value: scan.scanType },
            ],
            description: scan.summary,
          },
          parentId,
          'HTTP',
        );
      }
    }

    if (!matchedStructured && parentId === 'root') {
      const id = `scan-${scan.id}`;
      pushUniqueInner(
        id,
        {
          id,
          kind: 'asset',
          label: truncateLabel(scan.scanType, 22),
          sublabel: truncateLabel(scan.target, 24),
          assetRef: scan.target,
          color: KIND_COLORS.asset.stroke,
          fill: KIND_COLORS.asset.fill,
          linkedCves: extractCveIds(`${scan.summary} ${scan.highlights.join(' ')}`),
          scanId: scan.id,
          highlights: scan.highlights,
          metadata: [
            { label: 'Target', value: scan.target },
            { label: 'Scan Type', value: scan.scanType },
            { label: 'Records', value: String(scan.resultCount) },
          ],
          description: scan.summary,
        },
        'root',
        'Recon',
      );
    }
  }

  // Cap inner nodes to keep graph clean and legible
  const visibleInner = innerCandidates.slice(0, 14);
  const innerIds = new Set(visibleInner.map((n) => n.id));
  const innerCount = visibleInner.length;
  const innerRadius = innerCount <= 4 ? 175 : innerCount <= 8 ? 195 : 215;

  visibleInner.forEach((node, idx) => {
    const angle = (-Math.PI / 2) + (idx * 2 * Math.PI) / Math.max(1, innerCount);
    nodes.push({
      ...node,
      x: Math.round(centerX + Math.cos(angle) * innerRadius),
      y: Math.round(centerY + Math.sin(angle) * innerRadius),
    });
  });

  // Remove edges pointing to truncated inner nodes
  const validNodeIds = new Set(nodes.map((n) => n.id));
  for (let i = edges.length - 1; i >= 0; i -= 1) {
    if (!validNodeIds.has(edges[i].to) || !validNodeIds.has(edges[i].from)) {
      edges.splice(i, 1);
    }
  }

  // Place Finding nodes on outer ring (color-coded by severity)
  const visibleFindings = scopedFindings.slice(0, 18);
  const outerCount = visibleFindings.length;
  const outerRadius = innerCount > 0 ? 315 : 205;

  visibleFindings.forEach((f, idx) => {
    const style = FINDING_SEVERITY_COLORS[f.severity];
    const assetHost = f.affectedAsset ? normalizeHost(f.affectedAsset) : '';
    const candidateParent = assetHost ? assetNodeIdByHost.get(assetHost) : undefined;
    const parentId =
      candidateParent && (candidateParent === 'root' || innerIds.has(candidateParent))
        ? candidateParent
        : 'root';

    // Slight angular offset so outer nodes don't line up strictly behind inner nodes
    const angle =
      (-Math.PI / 2) +
      Math.PI / Math.max(2, outerCount) +
      (idx * 2 * Math.PI) / Math.max(1, outerCount);

    const nodeId = `finding-${f.id}`;
    const cves = extractCveIds(`${f.title} ${f.cweId} ${f.description}`);

    nodes.push({
      id: nodeId,
      kind: 'finding',
      label: truncateLabel(f.title, 24),
      sublabel: `${f.severity} · CVSS ${f.cvssScore.toFixed(1)}`,
      assetRef: f.affectedAsset || rootDomain,
      severity: f.severity,
      cvssScore: f.cvssScore,
      findingId: f.id,
      x: Math.round(centerX + Math.cos(angle) * outerRadius * 1.18),
      y: Math.round(centerY + Math.sin(angle) * outerRadius * 0.88),
      color: style.stroke,
      fill: style.fill,
      linkedCves: cves,
      highlights: [],
      metadata: [
        { label: 'Severity', value: f.severity },
        { label: 'CVSS v3.1', value: f.cvssScore.toFixed(1) },
        { label: 'Status', value: f.status },
        { label: 'Source', value: f.source },
        { label: 'Affected Asset', value: f.affectedAsset || rootDomain },
        ...(f.cweId ? [{ label: 'CWE / CVE', value: f.cweId }] : []),
      ],
      description: f.description,
      remediation: f.remediation,
    });

    edges.push({
      id: `edge-${parentId}-${nodeId}`,
      from: parentId,
      to: nodeId,
      color: style.stroke,
      dashed: true,
    });
  });

  return { nodes, edges };
}

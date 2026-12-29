import { Engagement, Finding, ReconScan, SeverityLevel } from '../types';

export const SEVERITY_ORDER: readonly SeverityLevel[] = [
  'Critical',
  'High',
  'Medium',
  'Low',
  'Info',
] as const;

export type OverallRiskRating =
  | 'Critical'
  | 'High'
  | 'Medium'
  | 'Low'
  | 'Informational';

export interface ReportSectionFlags {
  executiveSummary: boolean;
  scopeAndRoe: boolean;
  reconSummary: boolean;
  detailedFindings: boolean;
  remediationRoadmap: boolean;
}

export const DEFAULT_REPORT_SECTIONS: ReportSectionFlags = {
  executiveSummary: true,
  scopeAndRoe: true,
  reconSummary: true,
  detailedFindings: true,
  remediationRoadmap: true,
};

export interface RoadmapPhase {
  id: 'immediate' | 'short-term' | 'hardening';
  label: string;
  timeframe: string;
  goal: string;
  items: Finding[];
}

export interface ReportExportPayload {
  engagement: Engagement;
  findings: Finding[];
  reconScans: ReconScan[];
  sections: ReportSectionFlags;
  executiveSummary: string;
  riskRating: OverallRiskRating;
  riskOverview: string;
  topPriorities: string[];
  generatedAtIso: string;
}

export function sortFindingsByRisk(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
      b.cvssScore - a.cvssScore,
  );
}

export function computeSeverityCounts(
  findings: Finding[],
): Record<SeverityLevel, number> {
  const counts: Record<SeverityLevel, number> = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Info: 0,
  };
  for (const f of findings) {
    counts[f.severity] += 1;
  }
  return counts;
}

export function computeBaselineRiskRating(findings: Finding[]): OverallRiskRating {
  const active = findings.filter(
    (f) => f.status !== 'Remediated' && f.status !== 'Accepted',
  );
  const pool = active.length > 0 ? active : findings;
  if (pool.some((f) => f.severity === 'Critical')) return 'Critical';
  if (pool.some((f) => f.severity === 'High')) return 'High';
  if (pool.some((f) => f.severity === 'Medium')) return 'Medium';
  if (pool.some((f) => f.severity === 'Low')) return 'Low';
  return 'Informational';
}

export function buildDefaultRiskOverview(
  rating: OverallRiskRating,
  findings: Finding[],
  scanCount: number,
): string {
  const openCount = findings.filter(
    (f) => f.status === 'Open' || f.status === 'Confirmed',
  ).length;
  const critHighOpen = findings.filter(
    (f) =>
      (f.severity === 'Critical' || f.severity === 'High') &&
      (f.status === 'Open' || f.status === 'Confirmed'),
  ).length;

  if (findings.length === 0) {
    return `No active vulnerabilities have been logged across ${scanCount} saved reconnaissance check(s). Continue periodic monitoring and complete full manual verification before final sign-off.`;
  }
  if (critHighOpen > 0) {
    return `Overall risk is rated ${rating} due to ${critHighOpen} unresolved Critical/High exposure(s) among ${openCount} open finding(s). Leadership should prioritize immediate containment and targeted engineering fixes before broader feature releases.`;
  }
  if (openCount > 0) {
    return `Overall risk is rated ${rating}. No unresolved Critical or High vulnerabilities remain, though ${openCount} open finding(s) require scheduled remediation to reduce residual exposure and strengthen defense-in-depth.`;
  }
  return `All ${findings.length} documented finding(s) are currently marked Remediated or Accepted. Maintain standard regression testing and periodic configuration audits to preserve this posture.`;
}

export function buildRemediationRoadmap(findings: Finding[]): {
  phases: RoadmapPhase[];
  resolvedCount: number;
  acceptedCount: number;
} {
  const active = sortFindingsByRisk(
    findings.filter((f) => f.status !== 'Remediated' && f.status !== 'Accepted'),
  );
  const resolvedCount = findings.filter((f) => f.status === 'Remediated').length;
  const acceptedCount = findings.filter((f) => f.status === 'Accepted').length;

  const phases: RoadmapPhase[] = [
    {
      id: 'immediate',
      label: 'Phase 1 — Immediate Containment',
      timeframe: '0–7 Days',
      goal: 'Eliminate Critical and High-risk exposures that pose direct business or data-loss risk.',
      items: active.filter((f) => f.severity === 'Critical' || f.severity === 'High'),
    },
    {
      id: 'short-term',
      label: 'Phase 2 — Short-Term Remediation',
      timeframe: '8–30 Days',
      goal: 'Resolve Medium-severity weaknesses and close exploitable configuration gaps.',
      items: active.filter((f) => f.severity === 'Medium'),
    },
    {
      id: 'hardening',
      label: 'Phase 3 — Hardening & Hygiene',
      timeframe: '31–90 Days',
      goal: 'Address Low and Informational observations to strengthen long-term security posture.',
      items: active.filter((f) => f.severity === 'Low' || f.severity === 'Info'),
    },
  ];

  return { phases, resolvedCount, acceptedCount };
}

export function makeReportSlug(projectName: string): string {
  const base = projectName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return base || 'cyrex-assessment';
}

export function buildReportMarkdown(payload: ReportExportPayload): string {
  const {
    engagement,
    findings,
    reconScans,
    sections,
    executiveSummary,
    riskRating,
    riskOverview,
    topPriorities,
    generatedAtIso,
  } = payload;

  const sortedFindings = sortFindingsByRisk(findings);
  const counts = computeSeverityCounts(sortedFindings);
  const roadmap = buildRemediationRoadmap(sortedFindings);
  const reportDate = generatedAtIso.slice(0, 10);

  const lines: string[] = [
    `# ${engagement.projectName} — Penetration Testing Report`,
    '',
    '> **Classification:** Confidential — Authorized Security Assessment',
    '',
    `- **Client:** ${engagement.clientName}`,
    `- **Authorized Scope:** \`${engagement.targetScope}\``,
    `- **Engagement Status:** ${engagement.status}`,
    `- **Overall Risk Rating:** **${riskRating}**`,
    `- **Report Date:** ${reportDate}`,
    `- **Logged Findings:** ${sortedFindings.length} (${counts.Critical} Critical, ${counts.High} High, ${counts.Medium} Medium, ${counts.Low} Low, ${counts.Info} Info)`,
    `- **Saved Recon Scans:** ${reconScans.length}`,
    '',
  ];

  let sectionNum = 1;

  if (sections.executiveSummary) {
    lines.push(
      `## ${sectionNum}. Executive Summary`,
      '',
      executiveSummary.trim() || 'No executive summary provided.',
      '',
      '### Risk Overview',
      '',
      `**Overall Rating:** ${riskRating}`,
      '',
      riskOverview.trim(),
      '',
    );
    if (topPriorities.length > 0) {
      lines.push('### Key Leadership Priorities', '');
      for (const p of topPriorities) {
        lines.push(`- ${p}`);
      }
      lines.push('');
    }
    lines.push(
      '### Severity Distribution',
      '',
      '| Severity | Count |',
      '| :--- | ---: |',
      ...SEVERITY_ORDER.map((sev) => `| ${sev} | ${counts[sev]} |`),
      '',
    );
    sectionNum += 1;
  }

  if (sections.scopeAndRoe) {
    lines.push(
      `## ${sectionNum}. Scope & Rules of Engagement`,
      '',
      `- **Target Scope:** \`${engagement.targetScope}\``,
      `- **Client Organization:** ${engagement.clientName}`,
      `- **Engagement Status:** ${engagement.status}`,
      '',
      '### Rules of Engagement',
      '',
      engagement.rulesOfEngagement?.trim() ||
        'Standard authorized gray-box/black-box assessment rules applied within the declared target scope.',
      '',
    );
    sectionNum += 1;
  }

  if (sections.reconSummary) {
    lines.push(`## ${sectionNum}. Reconnaissance Summary`, '');
    if (reconScans.length === 0) {
      lines.push('No passive reconnaissance scans are attached to this engagement.', '');
    } else {
      lines.push(
        '| Target | Scan Type | Status | Records | Summary |',
        '| :--- | :--- | :--- | ---: | :--- |',
        ...reconScans.map(
          (s) =>
            `| \`${s.target}\` | ${s.scanType} | ${s.status} | ${s.resultCount} | ${s.summary.replace(/\|/g, '\\|')} |`,
        ),
        '',
      );
      for (const s of reconScans) {
        if (s.highlights.length > 0) {
          lines.push(`#### ${s.target} — ${s.scanType} Highlights`, '');
          for (const h of s.highlights) {
            lines.push(`- ${h}`);
          }
          lines.push('');
        }
      }
    }
    sectionNum += 1;
  }

  if (sections.detailedFindings) {
    lines.push(`## ${sectionNum}. Detailed Findings`, '');
    if (sortedFindings.length === 0) {
      lines.push('No security findings have been logged for this engagement.', '');
    } else {
      lines.push(
        '| # | Severity | CVSS | Title | Status | Asset |',
        '| ---: | :--- | ---: | :--- | :--- | :--- |',
        ...sortedFindings.map(
          (f, i) =>
            `| ${i + 1} | ${f.severity} | ${f.cvssScore.toFixed(1)} | ${f.title.replace(/\|/g, '\\|')} | ${f.status} | \`${f.affectedAsset || engagement.targetScope}\` |`,
        ),
        '',
      );

      sortedFindings.forEach((f, idx) => {
        lines.push(
          `### ${sectionNum}.${idx + 1} [${f.severity}] ${f.title}`,
          '',
          `- **Severity:** ${f.severity}`,
          `- **CVSS v3.1:** ${f.cvssScore.toFixed(1)}`,
          `- **CWE / Reference:** ${f.cweId || 'N/A'}`,
          `- **Status:** ${f.status}`,
          `- **Source:** ${f.source}`,
          `- **Affected Asset:** \`${f.affectedAsset || engagement.targetScope}\``,
          '',
          '**Technical Description**',
          '',
          f.description.trim() || 'No technical description provided.',
          '',
          '**Remediation Guidance**',
          '',
          f.remediation.trim() || 'Review with engineering and apply standard defensive hardening.',
          '',
        );
      });
    }
    sectionNum += 1;
  }

  if (sections.remediationRoadmap) {
    lines.push(`## ${sectionNum}. Remediation Roadmap`, '');
    for (const phase of roadmap.phases) {
      lines.push(`### ${phase.label} (${phase.timeframe})`, '', phase.goal, '');
      if (phase.items.length === 0) {
        lines.push('_No active findings in this window._', '');
      } else {
        for (const item of phase.items) {
          lines.push(
            `- **[${item.severity} · CVSS ${item.cvssScore.toFixed(1)}] ${item.title}** — ${item.remediation || 'Schedule remediation and verify fix.'}`,
          );
        }
        lines.push('');
      }
    }
    if (roadmap.resolvedCount > 0 || roadmap.acceptedCount > 0) {
      lines.push(
        `> **Closed Items:** ${roadmap.resolvedCount} remediated, ${roadmap.acceptedCount} risk-accepted.`,
        '',
      );
    }
  }

  lines.push(
    '---',
    '_Generated with Cyrex Ethical Hacking & Penetration Testing Workbench. Distribution restricted to authorized stakeholders._',
  );

  return lines.join('\n');
}

export function buildReportJson(payload: ReportExportPayload): string {
  const {
    engagement,
    findings,
    reconScans,
    sections,
    executiveSummary,
    riskRating,
    riskOverview,
    topPriorities,
    generatedAtIso,
  } = payload;

  const sortedFindings = sortFindingsByRisk(findings);
  const counts = computeSeverityCounts(sortedFindings);
  const roadmap = buildRemediationRoadmap(sortedFindings);

  const output: Record<string, unknown> = {
    schemaVersion: '1.0',
    generator: 'Cyrex Workbench',
    classification: 'Confidential — Authorized Security Assessment',
    generatedAt: generatedAtIso,
    includedSections: sections,
    engagement: {
      id: engagement.id,
      projectName: engagement.projectName,
      clientName: engagement.clientName,
      status: engagement.status,
      targetScope: engagement.targetScope,
      ...(sections.scopeAndRoe
        ? { rulesOfEngagement: engagement.rulesOfEngagement || '' }
        : {}),
    },
    metrics: {
      overallRiskRating: riskRating,
      totalFindings: sortedFindings.length,
      severityCounts: counts,
      reconScansCount: reconScans.length,
    },
  };

  if (sections.executiveSummary) {
    output.executiveSummary = {
      narrative: executiveSummary.trim(),
      overallRiskRating: riskRating,
      riskOverview: riskOverview.trim(),
      topPriorities,
    };
  }

  if (sections.reconSummary) {
    output.reconSummary = reconScans.map((s) => ({
      id: s.id,
      target: s.target,
      scanType: s.scanType,
      status: s.status,
      resultCount: s.resultCount,
      summary: s.summary,
      highlights: s.highlights,
    }));
  }

  if (sections.detailedFindings) {
    output.detailedFindings = sortedFindings.map((f, index) => ({
      number: index + 1,
      id: f.id,
      title: f.title,
      severity: f.severity,
      cvssScore: f.cvssScore,
      cweId: f.cweId || null,
      status: f.status,
      source: f.source,
      affectedAsset: f.affectedAsset || engagement.targetScope,
      description: f.description,
      remediation: f.remediation,
    }));
  }

  if (sections.remediationRoadmap) {
    output.remediationRoadmap = {
      phases: roadmap.phases.map((p) => ({
        id: p.id,
        label: p.label,
        timeframe: p.timeframe,
        goal: p.goal,
        findings: p.items.map((f) => ({
          id: f.id,
          title: f.title,
          severity: f.severity,
          cvssScore: f.cvssScore,
          remediation: f.remediation,
        })),
      })),
      remediatedCount: roadmap.resolvedCount,
      acceptedCount: roadmap.acceptedCount,
    };
  }

  return JSON.stringify(output, null, 2);
}

export function triggerFileDownload(
  content: string,
  filename: string,
  mimeType: string,
): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

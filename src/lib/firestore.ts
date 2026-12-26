import {
  addDoc,
  collection,
  deleteDoc,
  doc,
  serverTimestamp,
  setDoc,
  updateDoc,
  writeBatch,
} from 'firebase/firestore';
import { auth, db, handleFirestoreError, OperationType } from '../firebase';
import {
  ActivityCategory,
  BLUEPRINT_LIMITS,
  EngagementStatus,
  FindingSource,
  FindingStatus,
  PayloadCategory,
  ScanType,
  SeverityLevel,
} from '../types';

function requireUid(): string {
  const uid = auth.currentUser?.uid;
  if (!uid) throw new Error('You must be signed in to perform this action.');
  return uid;
}

function clampStr(value: string, max: number): string {
  return value.trim().slice(0, max);
}

export async function logActivity(
  engagementId: string,
  action: string,
  detail: string,
  category: ActivityCategory,
): Promise<void> {
  const uid = requireUid();
  try {
    await addDoc(collection(db, 'activityLogs'), {
      ownerId: uid,
      engagementId: clampStr(engagementId, 128),
      action: clampStr(action, BLUEPRINT_LIMITS.activity.actionMax),
      detail: clampStr(detail, BLUEPRINT_LIMITS.activity.detailMax),
      category,
      createdAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, 'activityLogs');
  }
}

export async function createEngagement(input: {
  projectName: string;
  clientName: string;
  targetScope: string;
  rulesOfEngagement: string;
  status: EngagementStatus;
}): Promise<string> {
  const uid = requireUid();
  const projectName = clampStr(input.projectName, BLUEPRINT_LIMITS.engagement.projectNameMax);
  const clientName = clampStr(input.clientName, BLUEPRINT_LIMITS.engagement.clientNameMax);
  const targetScope = clampStr(input.targetScope, BLUEPRINT_LIMITS.engagement.targetScopeMax);
  const rulesOfEngagement = clampStr(
    input.rulesOfEngagement,
    BLUEPRINT_LIMITS.engagement.rulesMax,
  );

  if (projectName.length < BLUEPRINT_LIMITS.engagement.projectNameMin) {
    throw new Error('Project name must be at least 2 characters.');
  }
  if (clientName.length < BLUEPRINT_LIMITS.engagement.clientNameMin) {
    throw new Error('Client name must be at least 2 characters.');
  }
  if (targetScope.length < BLUEPRINT_LIMITS.engagement.targetScopeMin) {
    throw new Error('Target scope must be at least 3 characters.');
  }

  try {
    const ref = await addDoc(collection(db, 'engagements'), {
      ownerId: uid,
      projectName,
      clientName,
      targetScope,
      rulesOfEngagement,
      status: input.status,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    await logActivity(ref.id, 'Created engagement', `${projectName} (${clientName})`, 'engagement');
    return ref.id;
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, 'engagements');
  }
}

export async function updateEngagement(
  id: string,
  input: {
    projectName: string;
    clientName: string;
    targetScope: string;
    rulesOfEngagement: string;
    status: EngagementStatus;
  },
): Promise<void> {
  requireUid();
  const projectName = clampStr(input.projectName, BLUEPRINT_LIMITS.engagement.projectNameMax);
  const clientName = clampStr(input.clientName, BLUEPRINT_LIMITS.engagement.clientNameMax);
  const targetScope = clampStr(input.targetScope, BLUEPRINT_LIMITS.engagement.targetScopeMax);
  const rulesOfEngagement = clampStr(
    input.rulesOfEngagement,
    BLUEPRINT_LIMITS.engagement.rulesMax,
  );

  try {
    await updateDoc(doc(db, 'engagements', id), {
      projectName,
      clientName,
      targetScope,
      rulesOfEngagement,
      status: input.status,
      updatedAt: serverTimestamp(),
    });
    await logActivity(id, 'Updated engagement', `${projectName} · Status: ${input.status}`, 'engagement');
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `engagements/${id}`);
  }
}

export async function deleteEngagement(id: string, projectName: string): Promise<void> {
  requireUid();
  try {
    await deleteDoc(doc(db, 'engagements', id));
    await logActivity('', 'Deleted engagement', projectName, 'engagement');
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `engagements/${id}`);
  }
}

export async function createFinding(input: {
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
}): Promise<string> {
  const uid = requireUid();
  const title = clampStr(input.title, BLUEPRINT_LIMITS.finding.titleMax);
  if (title.length < BLUEPRINT_LIMITS.finding.titleMin) {
    throw new Error('Finding title must be at least 3 characters.');
  }
  const description = clampStr(input.description, BLUEPRINT_LIMITS.finding.descriptionMax) || 'No description provided.';
  const score = Number.isFinite(input.cvssScore)
    ? Math.max(0, Math.min(10, Number(input.cvssScore.toFixed(1))))
    : 0;

  try {
    const ref = await addDoc(collection(db, 'findings'), {
      ownerId: uid,
      engagementId: input.engagementId,
      title,
      severity: input.severity,
      cvssScore: score,
      cweId: clampStr(input.cweId, BLUEPRINT_LIMITS.finding.cweMax),
      affectedAsset: clampStr(input.affectedAsset, BLUEPRINT_LIMITS.finding.assetMax),
      description,
      remediation: clampStr(input.remediation, BLUEPRINT_LIMITS.finding.remediationMax),
      status: input.status,
      source: input.source,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    await logActivity(
      input.engagementId,
      `Logged ${input.severity} finding`,
      `${title} (${input.source})`,
      input.source === 'AI Analyzer' ? 'ai' : 'finding',
    );
    return ref.id;
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, 'findings');
  }
}

export async function updateFindingStatus(
  id: string,
  engagementId: string,
  title: string,
  status: FindingStatus,
): Promise<void> {
  requireUid();
  try {
    await updateDoc(doc(db, 'findings', id), {
      status,
      updatedAt: serverTimestamp(),
    });
    await logActivity(engagementId, 'Updated finding status', `${title} -> ${status}`, 'finding');
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `findings/${id}`);
  }
}

export async function deleteFinding(id: string, engagementId: string, title: string): Promise<void> {
  requireUid();
  try {
    await deleteDoc(doc(db, 'findings', id));
    await logActivity(engagementId, 'Removed finding', title, 'finding');
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `findings/${id}`);
  }
}

export async function saveReconScan(input: {
  engagementId: string;
  target: string;
  scanType: ScanType;
  status: 'Completed' | 'Failed';
  summary: string;
  resultCount: number;
  highlights: string[];
}): Promise<string> {
  const uid = requireUid();
  const safeHighlights = input.highlights
    .slice(0, BLUEPRINT_LIMITS.recon.highlightsMax)
    .map((h) => clampStr(h, BLUEPRINT_LIMITS.recon.highlightItemMax))
    .filter(Boolean);

  try {
    const ref = await addDoc(collection(db, 'reconScans'), {
      ownerId: uid,
      engagementId: input.engagementId,
      target: clampStr(input.target, BLUEPRINT_LIMITS.recon.targetMax),
      scanType: input.scanType,
      status: input.status,
      summary: clampStr(input.summary, BLUEPRINT_LIMITS.recon.summaryMax),
      resultCount: Math.max(0, Math.min(500, Math.floor(input.resultCount))),
      highlights: safeHighlights,
      createdAt: serverTimestamp(),
    });
    await logActivity(
      input.engagementId,
      `Saved ${input.scanType} scan`,
      `${input.target} · ${Math.floor(input.resultCount)} records`,
      'recon',
    );
    return ref.id;
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, 'reconScans');
  }
}

export async function deleteReconScan(id: string): Promise<void> {
  requireUid();
  try {
    await deleteDoc(doc(db, 'reconScans', id));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `reconScans/${id}`);
  }
}

export async function saveCustomPayload(input: {
  name: string;
  category: PayloadCategory;
  payload: string;
  notes: string;
}): Promise<string> {
  const uid = requireUid();
  const name = clampStr(input.name, BLUEPRINT_LIMITS.payload.nameMax);
  const payload = clampStr(input.payload, BLUEPRINT_LIMITS.payload.payloadMax);
  if (name.length < BLUEPRINT_LIMITS.payload.nameMin) {
    throw new Error('Probe name must be at least 2 characters.');
  }
  if (!payload) {
    throw new Error('Payload text cannot be empty.');
  }
  try {
    const ref = await addDoc(collection(db, 'savedPayloads'), {
      ownerId: uid,
      name,
      category: input.category,
      payload,
      notes: clampStr(input.notes, BLUEPRINT_LIMITS.payload.notesMax),
      createdAt: serverTimestamp(),
    });
    return ref.id;
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, 'savedPayloads');
  }
}

export async function deleteCustomPayload(id: string): Promise<void> {
  requireUid();
  try {
    await deleteDoc(doc(db, 'savedPayloads', id));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `savedPayloads/${id}`);
  }
}

export async function saveReport(input: {
  engagementId: string;
  title: string;
  executiveSummary: string;
  findingCount: number;
  criticalHighCount: number;
}): Promise<string> {
  const uid = requireUid();
  const title = clampStr(input.title, BLUEPRINT_LIMITS.report.titleMax);
  if (title.length < BLUEPRINT_LIMITS.report.titleMin) {
    throw new Error('Report title must be at least 3 characters.');
  }
  try {
    const ref = await addDoc(collection(db, 'reports'), {
      ownerId: uid,
      engagementId: input.engagementId,
      title,
      executiveSummary: clampStr(input.executiveSummary, BLUEPRINT_LIMITS.report.summaryMax),
      findingCount: Math.max(0, Math.min(1000, Math.floor(input.findingCount))),
      criticalHighCount: Math.max(0, Math.min(1000, Math.floor(input.criticalHighCount))),
      createdAt: serverTimestamp(),
    });
    await logActivity(input.engagementId, 'Saved report snapshot', title, 'report');
    return ref.id;
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, 'reports');
  }
}

export async function deleteReport(id: string): Promise<void> {
  requireUid();
  try {
    await deleteDoc(doc(db, 'reports', id));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `reports/${id}`);
  }
}

/**
 * Explicit user-triggered sample engagement loader (<= 10 total writes in one batch).
 * Never called automatically on mount or empty snapshots.
 */
export async function loadSampleEngagement(): Promise<string> {
  const uid = requireUid();
  try {
    const engRef = doc(collection(db, 'engagements'));
    // Commit parent engagement first so relational exists()/get() rules pass for child records.
    await setDoc(engRef, {
      ownerId: uid,
      projectName: 'Apex Portal Q4 Web Assessment',
      clientName: 'Apex Financial Systems',
      targetScope: 'portal.example.com, api.example.com',
      rulesOfEngagement:
        'Authorized gray-box assessment. Testing window: 09:00-18:00 UTC. No denial-of-service, social engineering, or destructive writes against production customer records.',
      status: 'Active',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });

    const batch = writeBatch(db);

    const sampleFindings: Array<{
      title: string;
      severity: SeverityLevel;
      cvssScore: number;
      cweId: string;
      affectedAsset: string;
      description: string;
      remediation: string;
      status: FindingStatus;
      source: FindingSource;
    }> = [
      {
        title: 'Broken Object Level Authorization on Invoice Export',
        severity: 'Critical',
        cvssScore: 9.1,
        cweId: 'CWE-639',
        affectedAsset: 'api.example.com/v2/invoices/{id}/export',
        description:
          'Authenticated tenant users can retrieve invoice documents belonging to another organization by supplying an alternate numeric invoice identifier without server-side ownership validation.',
        remediation:
          'Enforce tenant and user ownership checks against the authenticated session on every object lookup, and migrate sequential identifiers to opaque UUIDs.',
        status: 'Confirmed',
        source: 'Manual',
      },
      {
        title: 'Parameterized Filter Missing in Search Endpoint',
        severity: 'High',
        cvssScore: 8.2,
        cweId: 'CWE-89',
        affectedAsset: 'api.example.com/v2/ledger/search',
        description:
          'The sortBy query parameter is concatenated directly into the ORDER BY clause before execution, allowing unexpected SQL syntax evaluation during authorized boundary testing.',
        remediation:
          'Map user-supplied sort keys through a strict allowlist of permitted column names and bind all filter values as prepared parameters.',
        status: 'Open',
        source: 'AI Analyzer',
      },
      {
        title: 'Missing Content-Security-Policy Response Header',
        severity: 'Medium',
        cvssScore: 5.4,
        cweId: 'CWE-693',
        affectedAsset: 'portal.example.com',
        description:
          'Production responses omit a Content-Security-Policy header, widening the blast radius if script injection is introduced in a third-party widget.',
        remediation:
          'Deploy a restrictive Content-Security-Policy in report-only mode first, eliminate inline scripts via nonces, then enforce across all routes.',
        status: 'Open',
        source: 'Recon',
      },
      {
        title: 'Server Banner Version Disclosure',
        severity: 'Low',
        cvssScore: 3.1,
        cweId: 'CWE-200',
        affectedAsset: 'portal.example.com',
        description:
          'HTTP responses disclose specific reverse-proxy software version strings, assisting passive fingerprinting.',
        remediation:
          'Disable detailed Server and X-Powered-By response headers in edge proxy and application middleware configuration.',
        status: 'Remediated',
        source: 'Recon',
      },
    ];

    for (const f of sampleFindings) {
      const fRef = doc(collection(db, 'findings'));
      batch.set(fRef, {
        ownerId: uid,
        engagementId: engRef.id,
        ...f,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }

    const scanRef = doc(collection(db, 'reconScans'));
    batch.set(scanRef, {
      ownerId: uid,
      engagementId: engRef.id,
      target: 'example.com',
      scanType: 'DNS & Headers',
      status: 'Completed',
      summary: 'Sample baseline DNS, TLS, and HTTP security header review for Apex Portal Q4.',
      resultCount: 8,
      highlights: [
        'TLSv1.3 verified on primary host',
        'Missing Content-Security-Policy header',
        'SPF TXT policy present on apex domain',
      ],
      createdAt: serverTimestamp(),
    });

    const logEntries: Array<{ action: string; detail: string; category: ActivityCategory }> = [
      {
        action: 'Created engagement',
        detail: 'Apex Portal Q4 Web Assessment (Apex Financial Systems)',
        category: 'engagement',
      },
      {
        action: 'Logged Critical finding',
        detail: 'Broken Object Level Authorization on Invoice Export',
        category: 'finding',
      },
      {
        action: 'Saved DNS & Headers scan',
        detail: 'example.com · 8 records',
        category: 'recon',
      },
    ];

    for (const entry of logEntries) {
      const logRef = doc(collection(db, 'activityLogs'));
      batch.set(logRef, {
        ownerId: uid,
        engagementId: engRef.id,
        ...entry,
        createdAt: serverTimestamp(),
      });
    }

    await batch.commit();
    return engRef.id;
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, 'engagements');
  }
}

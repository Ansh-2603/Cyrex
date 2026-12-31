import { useEffect, useMemo, useState } from 'react';
import { onAuthStateChanged, signOut, User } from 'firebase/auth';
import {
  collection,
  limit,
  onSnapshot,
  query,
  where,
} from 'firebase/firestore';
import { auth, db, handleFirestoreError, OperationType } from './firebase';
import {
  ActivityLog,
  AnalyzerPrefill,
  Engagement,
  Finding,
  NavTab,
  ReconScan,
  ReportRecord,
  SavedPayload,
  TimestampLike,
} from './types';
import { ErrorBoundary } from './components/ErrorBoundary';
import { AuthGate } from './components/AuthGate';
import { Layout } from './components/Layout';
import { DashboardView } from './components/views/DashboardView';
import { EngagementsView } from './components/views/EngagementsView';
import { ReconView } from './components/views/ReconView';
import { HttpRepeaterView } from './components/views/HttpRepeaterView';
import { AiAnalyzerView } from './components/views/AiAnalyzerView';
import { PayloadToolkitView } from './components/views/PayloadToolkitView';
import { ThreatIntelView } from './components/views/ThreatIntelView';
import { ReportsView } from './components/views/ReportsView';
import { AiCopilotDrawer } from './components/AiCopilotDrawer';

function sortByCreatedDesc<T extends { createdAt: TimestampLike | null }>(items: T[]): T[] {
  return [...items].sort((a, b) => {
    const am = a.createdAt && typeof a.createdAt.toMillis === 'function' ? a.createdAt.toMillis() : Date.now();
    const bm = b.createdAt && typeof b.createdAt.toMillis === 'function' ? b.createdAt.toMillis() : Date.now();
    return bm - am;
  });
}

function CyrexApp() {
  const [authReady, setAuthReady] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [openCreateModal, setOpenCreateModal] = useState(false);

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [reconScans, setReconScans] = useState<ReconScan[]>([]);
  const [activityLogs, setActivityLogs] = useState<ActivityLog[]>([]);
  const [savedPayloads, setSavedPayloads] = useState<SavedPayload[]>([]);
  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [loadingData, setLoadingData] = useState(true);
  const [selectedEngagementId, setSelectedEngagementId] = useState<string | null>(null);
  const [analyzerPrefill, setAnalyzerPrefill] = useState<AnalyzerPrefill | null>(null);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (firebaseUser) => {
      setUser(firebaseUser);
      setAuthReady(true);
      if (!firebaseUser) {
        setEngagements([]);
        setFindings([]);
        setReconScans([]);
        setActivityLogs([]);
        setSavedPayloads([]);
        setReports([]);
        setSelectedEngagementId(null);
        setLoadingData(false);
      }
    });
    return unsub;
  }, []);

  const uid = user?.uid ?? null;

  useEffect(() => {
    if (!authReady || !uid) return;
    setLoadingData(true);

    const engQuery = query(
      collection(db, 'engagements'),
      where('ownerId', '==', uid),
      limit(50),
    );
    const findingsQuery = query(
      collection(db, 'findings'),
      where('ownerId', '==', uid),
      limit(150),
    );
    const scansQuery = query(
      collection(db, 'reconScans'),
      where('ownerId', '==', uid),
      limit(100),
    );
    const activityQuery = query(
      collection(db, 'activityLogs'),
      where('ownerId', '==', uid),
      limit(40),
    );
    const payloadsQuery = query(
      collection(db, 'savedPayloads'),
      where('ownerId', '==', uid),
      limit(50),
    );
    const reportsQuery = query(
      collection(db, 'reports'),
      where('ownerId', '==', uid),
      limit(30),
    );

    let firstEngLoaded = false;

    const unsubs = [
      onSnapshot(
        engQuery,
        (snap) => {
          const rows = sortByCreatedDesc(
            snap.docs.map((d) => ({ id: d.id, ...d.data() }) as Engagement),
          );
          setEngagements(rows);
          if (!firstEngLoaded) {
            firstEngLoaded = true;
            setLoadingData(false);
          }
        },
        (err) => handleFirestoreError(err, OperationType.LIST, 'engagements'),
      ),
      onSnapshot(
        findingsQuery,
        (snap) => {
          setFindings(
            sortByCreatedDesc(snap.docs.map((d) => ({ id: d.id, ...d.data() }) as Finding)),
          );
        },
        (err) => handleFirestoreError(err, OperationType.LIST, 'findings'),
      ),
      onSnapshot(
        scansQuery,
        (snap) => {
          setReconScans(
            sortByCreatedDesc(snap.docs.map((d) => ({ id: d.id, ...d.data() }) as ReconScan)),
          );
        },
        (err) => handleFirestoreError(err, OperationType.LIST, 'reconScans'),
      ),
      onSnapshot(
        activityQuery,
        (snap) => {
          setActivityLogs(
            sortByCreatedDesc(snap.docs.map((d) => ({ id: d.id, ...d.data() }) as ActivityLog)),
          );
        },
        (err) => handleFirestoreError(err, OperationType.LIST, 'activityLogs'),
      ),
      onSnapshot(
        payloadsQuery,
        (snap) => {
          setSavedPayloads(
            sortByCreatedDesc(snap.docs.map((d) => ({ id: d.id, ...d.data() }) as SavedPayload)),
          );
        },
        (err) => handleFirestoreError(err, OperationType.LIST, 'savedPayloads'),
      ),
      onSnapshot(
        reportsQuery,
        (snap) => {
          setReports(
            sortByCreatedDesc(snap.docs.map((d) => ({ id: d.id, ...d.data() }) as ReportRecord)),
          );
        },
        (err) => handleFirestoreError(err, OperationType.LIST, 'reports'),
      ),
    ];

    return () => {
      for (const unsub of unsubs) unsub();
    };
  }, [authReady, uid]);

  const activeEngagement = useMemo(() => {
    if (engagements.length === 0) return null;
    if (selectedEngagementId) {
      const match = engagements.find((e) => e.id === selectedEngagementId);
      if (match) return match;
    }
    return engagements.find((e) => e.status === 'Active') || engagements[0];
  }, [engagements, selectedEngagementId]);

  const handleQuickCreateEngagement = () => {
    setActiveTab('engagements');
    setOpenCreateModal(true);
  };

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#0a0e17] flex items-center justify-center">
        <div className="font-mono text-xs text-slate-400">Loading Cyrex...</div>
      </div>
    );
  }

  if (!user) {
    return <AuthGate />;
  }

  return (
    <Layout
      activeTab={activeTab}
      onSelectTab={setActiveTab}
      user={user}
      onSignOut={() => void signOut(auth)}
      engagements={engagements}
      activeEngagement={activeEngagement}
      onSelectEngagement={setSelectedEngagementId}
      onQuickCreateEngagement={handleQuickCreateEngagement}
    >
      {activeTab === 'dashboard' && (
        <DashboardView
          engagements={engagements}
          findings={findings}
          reconScans={reconScans}
          activityLogs={activityLogs}
          activeEngagement={activeEngagement}
          loading={loadingData}
          onNavigate={setActiveTab}
          onQuickCreateEngagement={handleQuickCreateEngagement}
          onSelectEngagement={setSelectedEngagementId}
        />
      )}

      {activeTab === 'engagements' && (
        <EngagementsView
          engagements={engagements}
          findings={findings}
          activeEngagementId={activeEngagement?.id ?? null}
          onSelectEngagement={setSelectedEngagementId}
          openCreateModal={openCreateModal}
          onCloseCreateModal={() => setOpenCreateModal(false)}
        />
      )}

      {activeTab === 'recon' && (
        <ReconView
          activeEngagement={activeEngagement}
          reconScans={reconScans}
          onQuickCreateEngagement={handleQuickCreateEngagement}
        />
      )}

      {activeTab === 'repeater' && (
        <HttpRepeaterView
          activeEngagement={activeEngagement}
          onSendToAnalyzer={(prefill) => {
            setAnalyzerPrefill(prefill);
            setActiveTab('analyzer');
          }}
        />
      )}

      {activeTab === 'analyzer' && (
        <AiAnalyzerView
          activeEngagement={activeEngagement}
          findings={findings}
          onQuickCreateEngagement={handleQuickCreateEngagement}
          prefill={analyzerPrefill}
          onClearPrefill={() => setAnalyzerPrefill(null)}
        />
      )}

      {activeTab === 'payloads' && (
        <PayloadToolkitView savedPayloads={savedPayloads} />
      )}

      {activeTab === 'intel' && (
        <ThreatIntelView
          activeEngagement={activeEngagement}
          findings={findings}
          onQuickCreateEngagement={handleQuickCreateEngagement}
        />
      )}

      {activeTab === 'reports' && (
        <ReportsView
          engagements={engagements}
          activeEngagement={activeEngagement}
          findings={findings}
          reconScans={reconScans}
          reports={reports}
          onSelectEngagement={setSelectedEngagementId}
        />
      )}

      <AiCopilotDrawer
        activeEngagement={activeEngagement}
        findings={findings}
        reconScans={reconScans}
      />
    </Layout>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <CyrexApp />
    </ErrorBoundary>
  );
}

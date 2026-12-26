import React, { useMemo, useState } from 'react';
import { Plus, Search, Trash2, Edit3, Check, Lock, X } from 'lucide-react';
import {
  BLUEPRINT_LIMITS,
  Engagement,
  EngagementStatus,
  Finding,
  formatShortDate,
} from '../../types';
import { createEngagement, deleteEngagement, updateEngagement } from '../../lib/firestore';

interface EngagementsViewProps {
  engagements: Engagement[];
  findings: Finding[];
  activeEngagementId: string | null;
  onSelectEngagement: (id: string) => void;
  openCreateModal: boolean;
  onCloseCreateModal: () => void;
}

const STATUS_OPTIONS: Array<EngagementStatus | 'All'> = [
  'All',
  'Scoping',
  'Active',
  'Reporting',
  'Completed',
];

const STATUS_TEXT_CLASS: Record<EngagementStatus, string> = {
  Scoping: 'text-slate-300',
  Active: 'text-emerald-400',
  Reporting: 'text-amber-400',
  Completed: 'text-slate-400',
};

export const EngagementsView: React.FC<EngagementsViewProps> = ({
  engagements,
  findings,
  activeEngagementId,
  onSelectEngagement,
  openCreateModal,
  onCloseCreateModal,
}) => {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<EngagementStatus | 'All'>('All');
  const [editing, setEditing] = useState<Engagement | null>(null);
  const [localModalOpen, setLocalModalOpen] = useState(false);

  const [projectName, setProjectName] = useState('');
  const [clientName, setClientName] = useState('');
  const [targetScope, setTargetScope] = useState('');
  const [rulesOfEngagement, setRulesOfEngagement] = useState('');
  const [status, setStatus] = useState<EngagementStatus>('Active');
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<Engagement | null>(null);

  const isModalOpen = openCreateModal || localModalOpen || Boolean(editing);

  const resetForm = () => {
    setProjectName('');
    setClientName('');
    setTargetScope('');
    setRulesOfEngagement('');
    setStatus('Active');
    setFormError(null);
  };

  const openNew = () => {
    setEditing(null);
    resetForm();
    setLocalModalOpen(true);
  };

  const openEdit = (eng: Engagement) => {
    setEditing(eng);
    setProjectName(eng.projectName);
    setClientName(eng.clientName);
    setTargetScope(eng.targetScope);
    setRulesOfEngagement(eng.rulesOfEngagement);
    setStatus(eng.status);
    setFormError(null);
    setLocalModalOpen(true);
  };

  const closeModal = () => {
    setEditing(null);
    setLocalModalOpen(false);
    onCloseCreateModal();
    resetForm();
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);

    if (projectName.trim().length < BLUEPRINT_LIMITS.engagement.projectNameMin) {
      setFormError('Project name must be at least 2 characters.');
      return;
    }
    if (clientName.trim().length < BLUEPRINT_LIMITS.engagement.clientNameMin) {
      setFormError('Client name must be at least 2 characters.');
      return;
    }
    if (targetScope.trim().length < BLUEPRINT_LIMITS.engagement.targetScopeMin) {
      setFormError('Target scope must be at least 3 characters.');
      return;
    }

    setSaving(true);
    try {
      if (editing) {
        await updateEngagement(editing.id, {
          projectName,
          clientName,
          targetScope,
          rulesOfEngagement,
          status,
        });
      } else {
        const newId = await createEngagement({
          projectName,
          clientName,
          targetScope,
          rulesOfEngagement,
          status,
        });
        onSelectEngagement(newId);
      }
      closeModal();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to save engagement.');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (eng: Engagement) => {
    try {
      await deleteEngagement(eng.id, eng.projectName);
      setConfirmDelete(null);
    } catch (err) {
      console.error(err);
    }
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return engagements.filter((eng) => {
      if (statusFilter !== 'All' && eng.status !== statusFilter) return false;
      if (!q) return true;
      return (
        eng.projectName.toLowerCase().includes(q) ||
        eng.clientName.toLowerCase().includes(q) ||
        eng.targetScope.toLowerCase().includes(q)
      );
    });
  }, [engagements, search, statusFilter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">Engagements</h1>
          <p className="text-sm text-slate-400 mt-1">
            Create, scope, and switch between authorized penetration testing projects.
          </p>
        </div>
        <button
          type="button"
          onClick={openNew}
          className="inline-flex items-center gap-2 rounded-md bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Plus className="h-3.5 w-3.5" />
          New Engagement
        </button>
      </div>

      {/* Filters */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search project, client, or scope..."
            className="w-full rounded-md border border-slate-800 bg-[#0f1623] pl-9 pr-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60"
          />
        </div>

        <div className="flex items-center gap-1 p-1 rounded-md border border-slate-800 bg-[#0f1623] overflow-x-auto">
          {STATUS_OPTIONS.map((opt) => (
            <button
              key={opt}
              type="button"
              onClick={() => setStatusFilter(opt)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                statusFilter === opt
                  ? 'bg-emerald-500/15 text-emerald-400'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              {opt}
            </button>
          ))}
        </div>
      </div>

      {/* Engagement Table */}
      <div className="rounded-lg border border-slate-800 bg-[#0f1623] overflow-hidden">
        {filtered.length === 0 ? (
          <div className="py-16 px-6 text-center">
            <p className="text-sm font-medium text-slate-300">
              {engagements.length === 0 ? 'No engagements yet' : 'No matching engagements'}
            </p>
            <p className="text-xs text-slate-500 mt-1 mb-5">
              {engagements.length === 0
                ? 'Create your first authorized pentest project to start scoping targets and logging findings.'
                : 'Adjust your search query or status filter.'}
            </p>
            {engagements.length === 0 && (
              <button
                type="button"
                onClick={openNew}
                className="inline-flex items-center gap-2 rounded-md bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 transition-colors cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" />
                Create Engagement
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400">
                  <th className="py-3 px-4">Project & Client</th>
                  <th className="py-3 px-4">Target Scope</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Findings</th>
                  <th className="py-3 px-4">Created</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-sm">
                {filtered.map((eng) => {
                  const isActive = eng.id === activeEngagementId;
                  const count = findings.filter((f) => f.engagementId === eng.id).length;
                  const isLocked = eng.status === 'Completed';
                  return (
                    <tr
                      key={eng.id}
                      className={`hover:bg-slate-800/30 transition-colors ${
                        isActive ? 'bg-emerald-500/[0.04]' : ''
                      }`}
                    >
                      <td className="py-3.5 px-4 align-top">
                        <div className="font-medium text-slate-100">{eng.projectName}</div>
                        <div className="text-xs text-slate-400 mt-0.5">{eng.clientName}</div>
                        {eng.rulesOfEngagement && (
                          <div className="text-[11px] text-slate-500 mt-1 max-w-md line-clamp-1">
                            {eng.rulesOfEngagement}
                          </div>
                        )}
                      </td>
                      <td className="py-3.5 px-4 align-top">
                        <div className="font-mono text-xs text-emerald-400/90 max-w-xs break-words">
                          {eng.targetScope}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 align-top whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1.5 text-xs font-medium ${
                            STATUS_TEXT_CLASS[eng.status]
                          }`}
                        >
                          {isLocked && <Lock className="h-3 w-3" />}
                          {eng.status}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 align-top text-right font-mono text-xs text-slate-300 tabular-nums">
                        {count}
                      </td>
                      <td className="py-3.5 px-4 align-top font-mono text-xs text-slate-400 whitespace-nowrap tabular-nums">
                        {formatShortDate(eng.createdAt)}
                      </td>
                      <td className="py-3.5 px-4 align-top text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onSelectEngagement(eng.id)}
                            className={`inline-flex items-center gap-1 rounded px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                              isActive
                                ? 'bg-emerald-500/15 text-emerald-400'
                                : 'border border-slate-700 text-slate-300 hover:border-slate-500'
                            }`}
                          >
                            {isActive && <Check className="h-3 w-3" />}
                            {isActive ? 'Selected' : 'Select'}
                          </button>
                          <button
                            type="button"
                            onClick={() => openEdit(eng)}
                            disabled={isLocked}
                            title={isLocked ? 'Completed engagements are locked' : 'Edit engagement'}
                            className="p-1.5 text-slate-400 hover:text-slate-100 disabled:opacity-35 disabled:cursor-not-allowed cursor-pointer"
                          >
                            <Edit3 className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmDelete(eng)}
                            title="Delete engagement"
                            className="p-1.5 text-slate-400 hover:text-red-400 cursor-pointer"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Create / Edit Engagement Modal */}
      {isModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-lg rounded-lg border border-slate-800 bg-[#0f1623] p-6 shadow-2xl max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between mb-5">
              <h2 className="text-lg font-semibold text-slate-100">
                {editing ? 'Edit Engagement' : 'Create Authorized Engagement'}
              </h2>
              <button
                type="button"
                onClick={closeModal}
                className="p-1 text-slate-400 hover:text-slate-100 cursor-pointer"
                aria-label="Close modal"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              {formError && (
                <div className="rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                  {formError}
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Project Name
                </label>
                <input
                  type="text"
                  required
                  maxLength={BLUEPRINT_LIMITS.engagement.projectNameMax}
                  value={projectName}
                  onChange={(e) => setProjectName(e.target.value)}
                  placeholder="Q4 Customer Portal Pentest"
                  className="w-full rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Client Name
                  </label>
                  <input
                    type="text"
                    required
                    maxLength={BLUEPRINT_LIMITS.engagement.clientNameMax}
                    value={clientName}
                    onChange={(e) => setClientName(e.target.value)}
                    placeholder="Acme Corp"
                    className="w-full rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Status
                  </label>
                  <select
                    value={status}
                    onChange={(e) => setStatus(e.target.value as EngagementStatus)}
                    className="w-full rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-sm text-slate-100 focus:border-emerald-500"
                  >
                    <option value="Scoping">Scoping</option>
                    <option value="Active">Active</option>
                    <option value="Reporting">Reporting</option>
                    <option value="Completed">Completed (locks record)</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Authorized Target Scope
                </label>
                <input
                  type="text"
                  required
                  maxLength={BLUEPRINT_LIMITS.engagement.targetScopeMax}
                  value={targetScope}
                  onChange={(e) => setTargetScope(e.target.value)}
                  placeholder="app.example.com, api.example.com"
                  className="w-full rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 font-mono text-xs text-emerald-300 placeholder:text-slate-500 focus:border-emerald-500"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Rules of Engagement
                </label>
                <textarea
                  rows={4}
                  maxLength={BLUEPRINT_LIMITS.engagement.rulesMax}
                  value={rulesOfEngagement}
                  onChange={(e) => setRulesOfEngagement(e.target.value)}
                  placeholder="Permitted testing windows, out-of-scope assets, escalation contacts, and safety constraints..."
                  className="w-full rounded-md border border-slate-700 bg-[#0a0e17] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500"
                />
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={closeModal}
                  className="rounded-md border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800/60 transition-colors cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="rounded-md bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-60 transition-colors cursor-pointer"
                >
                  {saving ? 'Saving...' : editing ? 'Save Changes' : 'Create Engagement'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Delete Confirmation Modal */}
      {confirmDelete && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-sm rounded-lg border border-slate-800 bg-[#0f1623] p-6 shadow-2xl">
            <h3 className="text-base font-semibold text-slate-100 mb-2">Delete engagement?</h3>
            <p className="text-xs text-slate-400 leading-relaxed mb-5">
              This removes <span className="text-slate-200">{confirmDelete.projectName}</span> from
              your engagements list. Existing child records remain intact until removed.
            </p>
            <div className="flex justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setConfirmDelete(null)}
                className="rounded-md border border-slate-700 px-3.5 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800/60 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => handleDelete(confirmDelete)}
                className="rounded-md bg-red-500 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-red-400 cursor-pointer"
              >
                Delete
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

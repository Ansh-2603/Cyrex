import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ExternalLink,
  Globe,
  Loader2,
  Lock,
  Network,
  Plus,
  RotateCcw,
  Server,
  ShieldAlert,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import {
  Engagement,
  Finding,
  NavTab,
  ReconScan,
  SeverityLevel,
} from '../types';
import {
  FINDING_SEVERITY_COLORS,
  KIND_COLORS,
  MapNode,
  buildAttackSurfaceGraph,
} from '../lib/attackSurface';
import { createFinding } from '../lib/firestore';

interface AttackSurfaceMapProps {
  engagement: Engagement | null;
  reconScans: ReconScan[];
  findings: Finding[];
  onNavigate: (tab: NavTab) => void;
  onQuickCreateEngagement: () => void;
}

type LayerFilter = 'all' | 'recon' | 'findings';

function nodeBadgeLabel(node: MapNode): string {
  if (node.kind === 'finding' && node.severity) return `${node.severity} Finding`;
  if (node.kind === 'root') return 'Root Target Scope';
  if (node.kind === 'dns') return 'DNS Record';
  if (node.kind === 'ssl') return 'SSL / TLS';
  if (node.kind === 'http') return 'HTTP Server';
  return 'Recon Asset';
}

function NodeGlyph({ kind, color }: { kind: MapNode['kind']; color: string }) {
  const props = { width: 14, height: 14, stroke: color, strokeWidth: 2, fill: 'none' };
  switch (kind) {
    case 'root':
      return <Globe {...props} />;
    case 'dns':
      return <Network {...props} />;
    case 'ssl':
      return <Lock {...props} />;
    case 'http':
      return <Server {...props} />;
    case 'finding':
      return <AlertTriangle {...props} />;
    default:
      return <ShieldAlert {...props} />;
  }
}

export const AttackSurfaceMap: React.FC<AttackSurfaceMapProps> = ({
  engagement,
  reconScans,
  findings,
  onNavigate,
  onQuickCreateEngagement,
}) => {
  const [layerFilter, setLayerFilter] = useState<LayerFilter>('all');
  const [selectedId, setSelectedId] = useState<string>('root');
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [offsets, setOffsets] = useState<Record<string, { dx: number; dy: number }>>({});

  // Quick Add Finding form inside Inspector
  const [showAddForm, setShowAddForm] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newSeverity, setNewSeverity] = useState<SeverityLevel>('Medium');
  const [newCvss, setNewCvss] = useState('5.5');
  const [newCwe, setNewCwe] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newRem, setNewRem] = useState('');
  const [savingFinding, setSavingFinding] = useState(false);
  const [formMsg, setFormMsg] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const svgRef = useRef<SVGSVGElement>(null);
  const dragRef = useRef<{
    type: 'pan' | 'node';
    nodeId?: string;
    startX: number;
    startY: number;
    origX: number;
    origY: number;
    moved: boolean;
  } | null>(null);

  // Reset layout when engagement switches
  useEffect(() => {
    setSelectedId('root');
    setOffsets({});
    setPan({ x: 0, y: 0 });
    setZoom(1);
    setShowAddForm(false);
    setFormMsg(null);
    setFormError(null);
  }, [engagement?.id]);

  const baseGraph = useMemo(() => {
    if (!engagement) return { nodes: [], edges: [] };
    return buildAttackSurfaceGraph(engagement, reconScans, findings);
  }, [engagement, reconScans, findings]);

  const positionedNodes = useMemo(() => {
    return baseGraph.nodes.map((node) => {
      const off = offsets[node.id];
      return off ? { ...node, x: node.x + off.dx, y: node.y + off.dy } : node;
    });
  }, [baseGraph.nodes, offsets]);

  const visibleNodes = useMemo(() => {
    if (layerFilter === 'all') return positionedNodes;
    if (layerFilter === 'recon') {
      return positionedNodes.filter((n) => n.kind !== 'finding');
    }
    return positionedNodes.filter((n) => n.kind === 'root' || n.kind === 'finding' || n.kind === 'asset');
  }, [positionedNodes, layerFilter]);

  const visibleNodeMap = useMemo(() => {
    const map = new Map<string, MapNode>();
    for (const n of visibleNodes) map.set(n.id, n);
    return map;
  }, [visibleNodes]);

  const visibleEdges = useMemo(
    () => baseGraph.edges.filter((e) => visibleNodeMap.has(e.from) && visibleNodeMap.has(e.to)),
    [baseGraph.edges, visibleNodeMap],
  );

  const selectedNode = useMemo(
    () => visibleNodeMap.get(selectedId) || visibleNodes[0] || null,
    [visibleNodeMap, selectedId, visibleNodes],
  );

  const handleResetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
    setOffsets({});
  };

  const handleSvgPointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    dragRef.current = {
      type: 'pan',
      startX: e.clientX,
      startY: e.clientY,
      origX: pan.x,
      origY: pan.y,
      moved: false,
    };
    e.currentTarget.setPointerCapture(e.pointerId);
  };

  const handleNodePointerDown = (e: React.PointerEvent<SVGGElement>, node: MapNode) => {
    e.stopPropagation();
    if (e.button !== 0) return;
    const off = offsets[node.id] || { dx: 0, dy: 0 };
    dragRef.current = {
      type: 'node',
      nodeId: node.id,
      startX: e.clientX,
      startY: e.clientY,
      origX: off.dx,
      origY: off.dy,
      moved: false,
    };
    setSelectedId(node.id);
    setShowAddForm(false);
    setFormMsg(null);
    setFormError(null);
    svgRef.current?.setPointerCapture(e.pointerId);
  };

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const drag = dragRef.current;
    if (!drag) return;
    const dx = e.clientX - drag.startX;
    const dy = e.clientY - drag.startY;
    if (Math.abs(dx) > 2 || Math.abs(dy) > 2) drag.moved = true;

    if (drag.type === 'pan') {
      setPan({ x: drag.origX + dx / zoom, y: drag.origY + dy / zoom });
    } else if (drag.type === 'node' && drag.nodeId) {
      const svgEl = svgRef.current;
      const rect = svgEl?.getBoundingClientRect();
      const scaleX = rect && rect.width > 0 ? 1040 / rect.width : 1;
      const scaleY = rect && rect.height > 0 ? 620 / rect.height : 1;
      setOffsets((prev) => ({
        ...prev,
        [drag.nodeId!]: {
          dx: drag.origX + (dx * scaleX) / zoom,
          dy: drag.origY + (dy * scaleY) / zoom,
        },
      }));
    }
  };

  const handlePointerUp = (e: React.PointerEvent<SVGSVGElement>) => {
    if (dragRef.current) {
      dragRef.current = null;
      if (e.currentTarget.hasPointerCapture(e.pointerId)) {
        e.currentTarget.releasePointerCapture(e.pointerId);
      }
    }
  };

  const handleQuickAddFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!engagement || !selectedNode) return;
    setFormError(null);
    setFormMsg(null);
    if (newTitle.trim().length < 3) {
      setFormError('Enter a finding title of at least 3 characters.');
      return;
    }
    const parsedCvss = Number(newCvss);
    const cvssScore = Number.isFinite(parsedCvss) ? Math.max(0, Math.min(10, parsedCvss)) : 5.0;
    setSavingFinding(true);
    try {
      const newId = await createFinding({
        engagementId: engagement.id,
        title: newTitle.trim(),
        severity: newSeverity,
        cvssScore,
        cweId: newCwe.trim().slice(0, 32),
        affectedAsset: selectedNode.assetRef.slice(0, 250),
        description:
          newDesc.trim() ||
          `Logged from Attack Surface Map on asset ${selectedNode.assetRef}.`,
        remediation: newRem.trim(),
        status: 'Open',
        source: 'Manual',
      });
      setSelectedId(`finding-${newId}`);
      setNewTitle('');
      setNewCwe('');
      setNewDesc('');
      setNewRem('');
      setShowAddForm(false);
      setFormMsg('Finding logged and added to the attack surface map.');
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to save finding.');
    } finally {
      setSavingFinding(false);
    }
  };

  if (!engagement) {
    return (
      <div className="rounded-lg border border-slate-800 bg-[#0f1623] py-16 px-6 text-center space-y-3">
        <Network className="h-8 w-8 text-slate-600 mx-auto" />
        <p className="text-sm font-medium text-slate-200">No active engagement selected</p>
        <p className="text-xs text-slate-400 max-w-md mx-auto">
          Create or select an engagement to map its target scope domain, reconnaissance records, and logged vulnerability nodes.
        </p>
        <button
          type="button"
          onClick={onQuickCreateEngagement}
          className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
        >
          <Plus className="h-3.5 w-3.5" />
          New Engagement
        </button>
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
      {/* Interactive SVG Graph Pane */}
      <section className="xl:col-span-8 rounded-lg border border-slate-800 bg-[#0b101b] flex flex-col overflow-hidden min-h-[540px]">
        {/* Toolbar */}
        <div className="px-4 py-2.5 border-b border-slate-800/90 bg-[#0f1623] flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex items-center gap-1.5">
            {(['all', 'recon', 'findings'] as LayerFilter[]).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => setLayerFilter(f)}
                className={`px-2.5 py-1 rounded text-[11px] font-medium capitalize transition-colors cursor-pointer ${
                  layerFilter === f
                    ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {f}
              </button>
            ))}
            <span className="font-mono text-[11px] text-slate-500 ml-2 tabular-nums">
              {visibleNodes.length} nodes · {visibleEdges.length} edges
            </span>
          </div>

          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.55, Number((z - 0.15).toFixed(2))))}
              className="p-1.5 rounded border border-slate-800 text-slate-400 hover:text-slate-100 hover:border-slate-600 cursor-pointer"
              title="Zoom out"
              aria-label="Zoom out"
            >
              <ZoomOut className="h-3.5 w-3.5" />
            </button>
            <span className="font-mono text-[11px] text-slate-400 w-11 text-center tabular-nums">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(1.9, Number((z + 0.15).toFixed(2))))}
              className="p-1.5 rounded border border-slate-800 text-slate-400 hover:text-slate-100 hover:border-slate-600 cursor-pointer"
              title="Zoom in"
              aria-label="Zoom in"
            >
              <ZoomIn className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={handleResetView}
              className="p-1.5 rounded border border-slate-800 text-slate-400 hover:text-slate-100 hover:border-slate-600 ml-1 cursor-pointer"
              title="Reset layout & zoom"
              aria-label="Reset layout"
            >
              <RotateCcw className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* SVG Viewport */}
        <div className="relative flex-1 min-h-[450px] overflow-hidden select-none">
          <svg
            ref={svgRef}
            viewBox="0 0 1040 620"
            className="w-full h-full min-h-[450px] cursor-grab active:cursor-grabbing"
            onPointerDown={handleSvgPointerDown}
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerUp}
            onPointerCancel={handlePointerUp}
          >
            <defs>
              <pattern id="cyrex-dot-grid" width="28" height="28" patternUnits="userSpaceOnUse">
                <circle cx="1" cy="1" r="1" fill="#1e293b" />
              </pattern>
            </defs>

            <rect width="1040" height="620" fill="url(#cyrex-dot-grid)" />

            <g transform={`translate(${520 + pan.x * zoom} ${310 + pan.y * zoom}) scale(${zoom}) translate(-520 -310)`}>
              {/* Edges */}
              {visibleEdges.map((edge) => {
                const from = visibleNodeMap.get(edge.from);
                const to = visibleNodeMap.get(edge.to);
                if (!from || !to) return null;
                const isConnected =
                  selectedNode && (selectedNode.id === edge.from || selectedNode.id === edge.to);
                const mx = (from.x + to.x) / 2;
                const my = (from.y + to.y) / 2 - 12;
                return (
                  <g key={edge.id}>
                    <path
                      d={`M ${from.x} ${from.y} Q ${mx} ${my} ${to.x} ${to.y}`}
                      fill="none"
                      stroke={edge.color}
                      strokeWidth={isConnected ? 2.2 : 1.25}
                      strokeOpacity={isConnected ? 0.92 : 0.38}
                      strokeDasharray={edge.dashed ? '5 4' : undefined}
                    />
                  </g>
                );
              })}

              {/* Nodes */}
              {visibleNodes.map((node) => {
                const isSelected = selectedNode?.id === node.id;
                const width = node.kind === 'root' ? 186 : node.kind === 'finding' ? 168 : 154;
                const height = node.kind === 'root' ? 60 : 50;
                const rx = node.kind === 'root' ? 10 : 7;
                return (
                  <g
                    key={node.id}
                    transform={`translate(${node.x - width / 2}, ${node.y - height / 2})`}
                    onPointerDown={(e) => handleNodePointerDown(e, node)}
                    className="cursor-pointer"
                    role="button"
                    tabIndex={0}
                    aria-label={`${nodeBadgeLabel(node)}: ${node.label}`}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setSelectedId(node.id);
                      }
                    }}
                  >
                    {isSelected && (
                      <rect
                        x={-5}
                        y={-5}
                        width={width + 10}
                        height={height + 10}
                        rx={rx + 3}
                        fill="none"
                        stroke={node.color}
                        strokeWidth={1.6}
                        strokeOpacity={0.75}
                      />
                    )}
                    <rect
                      width={width}
                      height={height}
                      rx={rx}
                      fill="#0f1623"
                      stroke={node.color}
                      strokeWidth={isSelected ? 2.2 : 1.4}
                    />
                    <rect
                      width={width}
                      height={height}
                      rx={rx}
                      fill={node.fill}
                      pointerEvents="none"
                    />

                    {/* Icon Box */}
                    <g transform={`translate(10, ${(height - 14) / 2})`}>
                      <NodeGlyph kind={node.kind} color={node.color} />
                    </g>

                    {/* Labels */}
                    <text
                      x={32}
                      y={node.kind === 'root' ? 25 : 21}
                      fill="#f8fafc"
                      fontSize={node.kind === 'root' ? 12.5 : 11.5}
                      fontWeight={600}
                      fontFamily="Plus Jakarta Sans, sans-serif"
                    >
                      {node.label}
                    </text>
                    <text
                      x={32}
                      y={node.kind === 'root' ? 43 : 37}
                      fill="#94a3b8"
                      fontSize={9.5}
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {node.sublabel}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>

          {/* Subtle Hint */}
          <div className="pointer-events-none absolute bottom-3 left-3 font-mono text-[10px] text-slate-500 bg-[#0a0e17]/85 border border-slate-800/80 px-2.5 py-1 rounded">
            Drag background to pan · Drag nodes to arrange · Click node to inspect
          </div>
        </div>

        {/* Color Legend Footer */}
        <div className="px-4 py-2.5 border-t border-slate-800/90 bg-[#0f1623] flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px] font-mono text-slate-400">
          {(['root', 'dns', 'ssl', 'http'] as const).map((k) => (
            <span key={k} className="inline-flex items-center gap-1.5">
              <span
                className="h-2.5 w-2.5 rounded-sm inline-block"
                style={{ backgroundColor: KIND_COLORS[k].stroke }}
              />
              {KIND_COLORS[k].label}
            </span>
          ))}
          <span className="text-slate-700">|</span>
          {(['Critical', 'High', 'Medium', 'Low'] as const).map((sev) => (
            <span key={sev} className="inline-flex items-center gap-1.5">
              <span
                className="h-2.5 w-2.5 rounded-full inline-block"
                style={{ backgroundColor: FINDING_SEVERITY_COLORS[sev].stroke }}
              />
              {sev}
            </span>
          ))}
        </div>
      </section>

      {/* Right-Hand Interactive Node Inspector */}
      <aside className="xl:col-span-4 rounded-lg border border-slate-800 bg-[#0f1623] flex flex-col max-h-[640px] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between gap-2 shrink-0">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Node Inspector
          </div>
          {selectedNode && (
            <span
              className="font-mono text-[10px] font-semibold px-2 py-0.5 rounded border"
              style={{
                borderColor: selectedNode.color,
                color: selectedNode.color,
                backgroundColor: selectedNode.fill,
              }}
            >
              {nodeBadgeLabel(selectedNode)}
            </span>
          )}
        </div>

        {!selectedNode ? (
          <div className="flex-1 flex items-center justify-center p-6 text-xs text-slate-500 text-center">
            Select a node on the Attack Surface Map to inspect metadata and linked vulnerabilities.
          </div>
        ) : (
          <div className="flex-1 overflow-y-auto p-5 space-y-5">
            {/* Title */}
            <div className="space-y-1">
              <h3 className="text-base font-semibold text-slate-50 break-words">
                {selectedNode.label}
              </h3>
              <p className="font-mono text-[11px] text-emerald-400 break-all">
                Asset: {selectedNode.assetRef}
              </p>
            </div>

            {formMsg && (
              <div className="rounded border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300">
                {formMsg}
              </div>
            )}

            {/* Quick Add Finding Action */}
            <div>
              <button
                type="button"
                onClick={() => {
                  setShowAddForm((prev) => !prev);
                  setFormError(null);
                  setFormMsg(null);
                }}
                className="w-full inline-flex items-center justify-center gap-1.5 rounded-md bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 transition-colors cursor-pointer"
              >
                {showAddForm ? <X className="h-3.5 w-3.5" /> : <Plus className="h-3.5 w-3.5" />}
                {showAddForm ? 'Cancel New Finding' : 'Add Finding for This Asset'}
              </button>
            </div>

            {/* Inline Quick Add Finding Form */}
            {showAddForm && (
              <form
                onSubmit={(e) => void handleQuickAddFinding(e)}
                className="rounded-md border border-slate-700 bg-[#0a0e17] p-3.5 space-y-2.5"
              >
                {formError && <div className="text-[11px] text-red-400">{formError}</div>}
                <div>
                  <label className="block text-[10px] uppercase tracking-wider text-slate-500 mb-1">
                    Finding Title
                  </label>
                  <input
                    type="text"
                    required
                    value={newTitle}
                    onChange={(e) => setNewTitle(e.target.value)}
                    placeholder="e.g. Exposed Admin Endpoint"
                    className="w-full rounded border border-slate-700 bg-[#0f1623] px-2.5 py-1.5 text-xs text-slate-100 focus:border-emerald-500"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="block text-[10px] uppercase tracking-wider text-slate-500 mb-1">
                      Severity
                    </label>
                    <select
                      value={newSeverity}
                      onChange={(e) => setNewSeverity(e.target.value as SeverityLevel)}
                      className="w-full rounded border border-slate-700 bg-[#0f1623] px-2 py-1.5 text-xs text-slate-100"
                    >
                      {(['Critical', 'High', 'Medium', 'Low', 'Info'] as SeverityLevel[]).map(
                        (s) => (
                          <option key={s} value={s}>
                            {s}
                          </option>
                        ),
                      )}
                    </select>
                  </div>
                  <div>
                    <label className="block text-[10px] uppercase tracking-wider text-slate-500 mb-1">
                      CVSS v3.1
                    </label>
                    <input
                      type="number"
                      min="0"
                      max="10"
                      step="0.1"
                      value={newCvss}
                      onChange={(e) => setNewCvss(e.target.value)}
                      className="w-full rounded border border-slate-700 bg-[#0f1623] px-2.5 py-1.5 text-xs font-mono text-slate-100"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-[10px] uppercase tracking-wider text-slate-500 mb-1">
                    CWE / CVE (optional)
                  </label>
                  <input
                    type="text"
                    value={newCwe}
                    onChange={(e) => setNewCwe(e.target.value)}
                    placeholder="CWE-284 or CVE-2024-3094"
                    className="w-full rounded border border-slate-700 bg-[#0f1623] px-2.5 py-1.5 text-xs font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[10px] uppercase tracking-wider text-slate-500 mb-1">
                    Description
                  </label>
                  <textarea
                    rows={2}
                    value={newDesc}
                    onChange={(e) => setNewDesc(e.target.value)}
                    placeholder="Brief evidence and risk summary..."
                    className="w-full rounded border border-slate-700 bg-[#0f1623] p-2 text-xs text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[10px] uppercase tracking-wider text-slate-500 mb-1">
                    Remediation (optional)
                  </label>
                  <textarea
                    rows={2}
                    value={newRem}
                    onChange={(e) => setNewRem(e.target.value)}
                    placeholder="Recommended defensive fix..."
                    className="w-full rounded border border-slate-700 bg-[#0f1623] p-2 text-xs text-slate-100"
                  />
                </div>
                <button
                  type="submit"
                  disabled={savingFinding}
                  className="w-full inline-flex items-center justify-center gap-1.5 rounded bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50 cursor-pointer"
                >
                  {savingFinding && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  Save Finding to Map
                </button>
              </form>
            )}

            {/* Technical Metadata */}
            <div className="space-y-2">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Technical Metadata
              </div>
              <dl className="divide-y divide-slate-800/80 rounded-md border border-slate-800 bg-[#0a0e17] px-3">
                {selectedNode.metadata.map((m) => (
                  <div
                    key={m.label}
                    className="py-2 flex items-start justify-between gap-3 text-xs"
                  >
                    <dt className="text-slate-500 shrink-0">{m.label}</dt>
                    <dd className="font-mono text-[11px] text-slate-200 text-right break-all">
                      {m.value}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>

            {/* Description / Remediation */}
            {selectedNode.description && (
              <div className="space-y-1.5">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Details
                </div>
                <p className="text-xs text-slate-300 leading-relaxed whitespace-pre-line">
                  {selectedNode.description}
                </p>
              </div>
            )}

            {selectedNode.highlights.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Recon Highlights
                </div>
                <ul className="space-y-1 text-xs text-slate-300 list-disc pl-4 font-mono text-[11px]">
                  {selectedNode.highlights.map((h, i) => (
                    <li key={i}>{h}</li>
                  ))}
                </ul>
              </div>
            )}

            {selectedNode.remediation && (
              <div className="rounded border border-emerald-500/25 bg-emerald-500/5 p-3 space-y-1">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-emerald-400">
                  Remediation
                </div>
                <p className="text-xs text-slate-200 leading-relaxed">
                  {selectedNode.remediation}
                </p>
              </div>
            )}

            {/* Linked CVEs */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Linked CVEs ({selectedNode.linkedCves.length})
                </span>
                <button
                  type="button"
                  onClick={() => onNavigate('intel')}
                  className="text-[11px] font-medium text-emerald-400 hover:text-emerald-300 cursor-pointer"
                >
                  Open Threat Intel
                </button>
              </div>
              {selectedNode.linkedCves.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No CVE IDs linked to this node yet.
                </p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {selectedNode.linkedCves.map((cve) => (
                    <a
                      key={cve}
                      href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 font-mono text-[11px] rounded border border-red-500/40 bg-red-500/10 px-2 py-1 text-red-300 hover:bg-red-500/20"
                    >
                      {cve}
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </aside>
    </div>
  );
};

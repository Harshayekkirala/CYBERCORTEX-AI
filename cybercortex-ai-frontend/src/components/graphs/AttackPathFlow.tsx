import { memo, useMemo } from 'react';
import { Background, Controls, Handle, MarkerType, Position, ReactFlow, type Edge, type Node, type NodeProps } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { Eye, HelpCircle, Sparkles } from 'lucide-react';
import type { AttackPath, AttackStage, StagePrediction } from '@/types';
import { severityColor } from '@/utils/severity';
import { formatDateTime } from '@/utils/format';

type StageData = { kind: 'stage'; stage: AttackStage; selected: boolean } | { kind: 'prediction'; prediction: StagePrediction; selected: boolean };
type StageNode = Node<StageData, 'stage'>;

const StageCard = memo(function StageCard({ data }: NodeProps<StageNode>) {
  if (data.kind === 'prediction') {
    const p = data.prediction;
    return (
      <div className={`w-[210px] rounded-xl border-2 border-dashed bg-[#140f2a] p-3 text-left ${data.selected ? 'border-violet-300' : 'border-accent-2/60'}`}>
        <Handle type="target" position={Position.Left} className="!bg-accent-2" />
        <p className="flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-violet-300">
          <Sparkles size={11} /> Hypothetical (topology)
        </p>
        <p className="mt-1 text-sm font-semibold text-fg">{p.tactic}</p>
        <p className="font-mono text-[11px] text-violet-300">{p.technique}</p>
        <p className="mt-1 text-[11px] text-muted">Likelihood: {p.likelihood}</p>
        {p.targets && p.targets.length > 0 && <p className="mt-0.5 truncate text-[10px] text-subtle">Targets: {p.targets.join(', ')}</p>}
      </div>
    );
  }
  const s = data.stage;
  const color = s.observed ? severityColor[s.risk] : '#7488A6';
  return (
    <div
      className="w-[210px] rounded-xl bg-card p-3 text-left shadow-lg"
      style={{ border: `${data.selected ? 2 : 1}px ${s.observed ? 'solid' : 'dashed'} ${data.selected ? 'var(--cc-accent)' : color}`, boxShadow: s.observed ? `0 0 18px -8px ${color}` : undefined }}
    >
      <Handle type="target" position={Position.Left} className="!bg-line-strong" />
      <p className="flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider" style={{ color }}>
        {s.observed ? <Eye size={11} /> : <HelpCircle size={11} />} {s.observed ? 'Observed' : 'Hypothesised'}
      </p>
      <p className="mt-1 text-sm font-semibold text-fg">{s.tactic}</p>
      <p className="truncate text-[11px] text-muted">{s.label}</p>
      {s.mitre.length > 0 && <p className="mt-1 truncate font-mono text-[11px] text-violet-300">{s.mitre.join(' · ')}</p>}
      <div className="mt-2 flex items-center justify-between text-[10px] text-subtle">
        <span className="truncate">{s.timestamp ? formatDateTime(s.timestamp).slice(5, 16) : 'no telemetry'}</span>
        <span>{s.evidenceCount ?? s.evidence.length} evid.</span>
      </div>
      <Handle type="source" position={Position.Right} className="!bg-line-strong" />
    </div>
  );
});

const nodeTypes = { stage: StageCard };

export interface AttackPathSelection {
  type: 'stage' | 'prediction';
  id: string;
}

export function AttackPathFlow({
  path,
  showPredictions,
  selected,
  onSelect,
  height = 340,
}: {
  path: AttackPath;
  showPredictions?: boolean;
  selected?: AttackPathSelection | null;
  onSelect?: (s: AttackPathSelection) => void;
  height?: number;
}) {
  const { nodes, edges } = useMemo(() => {
    // Wrap long paths into rows so nodes stay legible when fitted to the view.
    const PER_ROW = 4;
    const COL_W = 260;
    const ROW_H = 190;
    const ns: StageNode[] = path.stages.map((s, i) => ({
      id: s.id,
      type: 'stage',
      position: { x: (i % PER_ROW) * COL_W, y: Math.floor(i / PER_ROW) * ROW_H },
      data: { kind: 'stage', stage: s, selected: selected?.type === 'stage' && selected.id === s.id },
    }));
    const basisOf = new Map((path.transitions ?? []).map((t) => [`${t.from}->${t.to}`, t.basis]));
    const es: Edge[] = path.stages.slice(1).map((s, i) => {
      const prev = path.stages[i];
      // observed = shared entity or direct connection between the stages; inferred = correlation rule only
      const solid = (basisOf.get(`${prev.id}->${s.id}`) ?? (prev.observed && s.observed ? 'observed' : 'inferred')) === 'observed';
      return {
        id: `${prev.id}->${s.id}`,
        source: prev.id,
        target: s.id,
        type: 'smoothstep',
        animated: false, // React Flow animation renders as a dashed stroke, which would read as "inferred"
        style: { stroke: solid ? '#F97316' : '#7488A6', strokeWidth: 2, strokeDasharray: solid ? undefined : '6 4' },
        markerEnd: { type: MarkerType.ArrowClosed, color: solid ? '#F97316' : '#7488A6' },
      };
    });
    if (showPredictions && path.stages.length) {
      const last = path.stages[path.stages.length - 1];
      const lastRowY = Math.floor((path.stages.length - 1) / PER_ROW) * ROW_H;
      const predX = Math.min(path.stages.length, PER_ROW) * COL_W + 40;
      path.predictions.forEach((p, j) => {
        const id = `pred-${j}`;
        ns.push({
          id,
          type: 'stage',
          position: { x: predX, y: lastRowY + j * 125 - ((path.predictions.length - 1) * 125) / 2 + 20 },
          data: { kind: 'prediction', prediction: p, selected: selected?.type === 'prediction' && selected.id === id },
        });
        es.push({
          id: `${last.id}->${id}`,
          source: last.id,
          target: id,
          style: { stroke: '#8B5CF6', strokeWidth: 2, strokeDasharray: '4 4' },
          markerEnd: { type: MarkerType.ArrowClosed, color: '#8B5CF6' },
          label: p.likelihood,
          labelStyle: { fill: '#C4B5FD', fontSize: 10 },
          labelBgStyle: { fill: '#0D1729' },
        });
      });
    }
    return { nodes: ns, edges: es };
  }, [path, showPredictions, selected]);

  return (
    <div style={{ height }} className="grid-bg overflow-hidden rounded-xl border border-line bg-base">
      <ReactFlow
        key={`${path.incidentId}-${showPredictions ? 'p' : 'n'}`}
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.15 }}
        minZoom={0.3}
        maxZoom={1.6}
        nodesConnectable={false}
        nodesDraggable={false}
        onNodeClick={(_, n) => onSelect?.({ type: n.id.startsWith('pred-') ? 'prediction' : 'stage', id: n.id })}
        proOptions={{ hideAttribution: true }}
      >
        <Background color="transparent" />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}

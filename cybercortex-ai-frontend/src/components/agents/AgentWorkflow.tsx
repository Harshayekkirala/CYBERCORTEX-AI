import { memo, useMemo } from 'react';
import { Background, Handle, MarkerType, Position, ReactFlow, type Edge, type Node, type NodeProps } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { FileText, Inbox } from 'lucide-react';
import type { AgentId } from '@/types';
import type { AgentRun } from '@/store/useAppStore';
import { AGENT_ICON, AGENT_ORDER, AGENT_SHORT } from './agentMeta';

type WfData = { label: string; sub: string; agentId?: AgentId; state: 'idle' | 'active' | 'done'; kind: 'agent' | 'io' };
type WfNode = Node<WfData, 'wf'>;

const WfCard = memo(function WfCard({ data }: NodeProps<WfNode>) {
  const Icon = data.agentId ? AGENT_ICON[data.agentId] : data.label === 'Incident context' ? Inbox : FileText;
  const ring = data.state === 'active' ? 'border-accent shadow-[0_0_24px_-6px_var(--cc-accent)]' : data.state === 'done' ? 'border-ok/60' : 'border-line';
  return (
    <div className={`flex w-[150px] items-center gap-2 rounded-xl border bg-card px-3 py-2 ${ring}`}>
      <Handle type="target" position={Position.Left} className="!bg-line-strong" />
      <span className={`grid h-7 w-7 shrink-0 place-items-center rounded-lg ${data.state === 'active' ? 'bg-accent/20 text-accent' : data.state === 'done' ? 'bg-ok/15 text-emerald-300' : 'bg-card-2 text-subtle'}`}>
        <Icon size={14} />
      </span>
      <span className="min-w-0">
        <span className="block truncate text-xs font-semibold text-fg">{data.label}</span>
        <span className="block truncate text-[10px] text-subtle">{data.sub}</span>
      </span>
      <Handle type="source" position={Position.Right} className="!bg-line-strong" />
    </div>
  );
});

const nodeTypes = { wf: WfCard };

/**
 * Shared-context workflow: incident context → Identity / Network / Endpoint / Threat Intel (independent)
 * → Triage (fusion and scoring) → Investigation (narrative and attack path) → evidence summary.
 */
export function AgentWorkflow({ run, onSelect }: { run: AgentRun; onSelect?: (id: AgentId) => void }) {
  const { nodes, edges } = useMemo(() => {
    const stateOf = (id: AgentId): WfData['state'] => {
      if (run.status === 'idle') return 'idle';
      if (run.status === 'completed') return 'done';
      const i = AGENT_ORDER.indexOf(id);
      return i === run.step ? 'active' : i < run.step ? 'done' : 'idle';
    };
    const pos: Record<string, [number, number]> = {
      ctx: [0, 160],
      identity: [200, 10],
      network: [200, 110],
      endpoint: [200, 210],
      intel: [200, 310],
      triage: [420, 160],
      investigation: [620, 160],
      report: [820, 160],
    };
    const ns: WfNode[] = [
      { id: 'ctx', type: 'wf', position: { x: pos.ctx[0], y: pos.ctx[1] }, data: { label: 'Incident context', sub: run.status === 'idle' ? 'awaiting run' : run.incidentId, state: run.status === 'idle' ? 'idle' : 'done', kind: 'io' } },
      ...AGENT_ORDER.map<WfNode>((id) => ({ id, type: 'wf', position: { x: pos[id][0], y: pos[id][1] }, data: { label: AGENT_SHORT[id], sub: 'agent', agentId: id, state: stateOf(id), kind: 'agent' } })),
      { id: 'report', type: 'wf', position: { x: pos.report[0], y: pos.report[1] }, data: { label: 'Evidence summary', sub: run.status === 'completed' ? 'ready' : 'pending', state: run.status === 'completed' ? 'done' : 'idle', kind: 'io' } },
    ];
    const link = (s: string, t: string, label?: string): Edge => {
      const active = run.status !== 'idle' && ns.find((n) => n.id === s)?.data.state === 'done';
      return {
        id: `${s}-${t}`,
        source: s,
        target: t,
        animated: active,
        label,
        labelStyle: { fill: '#7488A6', fontSize: 9 },
        labelBgStyle: { fill: '#080F1E' },
        style: { stroke: active ? 'var(--cc-accent)' : '#2B4066', strokeWidth: 1.5 },
        markerEnd: { type: MarkerType.ArrowClosed, color: active ? '#00D9FF' : '#2B4066' },
      };
    };
    // Mirrors app/agents/coordinator.py: specialists read the shared context, triage fuses their findings,
    // investigation builds the narrative and attack path from the fused context.
    const es = [
      link('ctx', 'identity', 'scope'),
      link('ctx', 'network'),
      link('ctx', 'endpoint'),
      link('ctx', 'intel'),
      link('identity', 'triage', 'findings'),
      link('network', 'triage'),
      link('endpoint', 'triage'),
      link('intel', 'triage', 'matches'),
      link('triage', 'investigation', 'risk + context'),
      link('investigation', 'report'),
    ];
    return { nodes: ns, edges: es };
  }, [run]);

  return (
    <div className="grid-bg h-[340px] overflow-hidden rounded-xl border border-line bg-base">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.08 }}
        nodesDraggable={false}
        nodesConnectable={false}
        zoomOnScroll={false}
        panOnDrag
        minZoom={0.3}
        onNodeClick={(_, n) => n.data.agentId && onSelect?.(n.data.agentId)}
        proOptions={{ hideAttribution: true }}
      >
        <Background color="transparent" />
      </ReactFlow>
    </div>
  );
}

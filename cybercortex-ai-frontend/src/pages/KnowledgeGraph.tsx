import { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { Maximize2, Network, RefreshCw, ZoomIn, ZoomOut } from 'lucide-react';
import type { GraphNodeType } from '@/types';
import { useIncidents, useKnowledgeGraph } from '@/hooks/useApi';
import { api } from '@/services';
import { EventDrawer } from '@/components/events/EventDrawer';
import { formatDateTime } from '@/utils/format';
import { Card } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { ChipGroup, SearchInput, Select, Toggle, toggleIn } from '@/components/ui/Form';
import { DemoNotice, PageHeader } from '@/components/ui/Misc';
import { Badge } from '@/components/ui/Badge';
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/States';
import { CytoscapeGraph, NODE_STYLE, type GraphHandle } from '@/components/graphs/CytoscapeGraph';

const TYPES = Object.keys(NODE_STYLE) as GraphNodeType[];

export default function KnowledgeGraph() {
  const [params] = useSearchParams();
  const incidents = useIncidents();
  const [incident, setIncident] = useState(params.get('incident') ?? '');
  useEffect(() => {
    const first = incidents.data?.find((i) => !i.suppressed);
    if (!incident && first) setIncident(first.id);
  }, [incidents.data, incident]);
  const [rels, setRels] = useState<string[]>([]);
  const [start, setStart] = useState('');
  const [end, setEnd] = useState('');
  const graph = useKnowledgeGraph({
    incident_id: incident && incident !== 'all' ? incident : undefined,
    rel_types: rels,
    start: start ? new Date(start).toISOString() : undefined,
    end: end ? new Date(end).toISOString() : undefined,
  });
  const [types, setTypes] = useState<GraphNodeType[]>(TYPES.filter((t) => t !== 'Event'));
  const [q, setQ] = useState('');
  const [selected, setSelected] = useState<string | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<string | null>(null);
  const [eventId, setEventId] = useState<string | null>(null);
  const nodeDetail = useQuery({ queryKey: ['graph-node', selected], queryFn: () => api.graphNode(selected!), enabled: !!selected });
  const edgeDetail = useQuery({ queryKey: ['graph-edge', selectedEdge], queryFn: () => api.graphEdge(selectedEdge!), enabled: !!selectedEdge });
  const [neighbors, setNeighbors] = useState(true);
  const [labels, setLabels] = useState(false);
  const ref = useRef<GraphHandle>(null);

  const { nodes, edges } = useMemo(() => {
    const g = graph.data;
    if (!g) return { nodes: [], edges: [] };
    const ns = g.nodes.filter((n) => types.includes(n.type));
    const ids = new Set(ns.map((n) => n.id));
    return { nodes: ns, edges: g.edges.filter((e) => ids.has(e.source) && ids.has(e.target)) };
  }, [graph.data, types, incident]);

  const matches = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return [];
    return nodes.filter((n) => n.label.toLowerCase().includes(s) || Object.values(n.meta).some((v) => v.toLowerCase().includes(s))).slice(0, 8);
  }, [q, nodes]);

  const sel = nodes.find((n) => n.id === selected);
  const selEdge = edges.find((e) => e.id === selectedEdge);
  const related = useMemo(() => {
    if (!sel) return [];
    return edges
      .filter((e) => e.source === sel.id || e.target === sel.id)
      .map((e) => {
        const otherId = e.source === sel.id ? e.target : e.source;
        return { edge: e, other: nodes.find((n) => n.id === otherId)!, outgoing: e.source === sel.id };
      })
      .filter((r) => r.other);
  }, [sel, edges, nodes]);

  const pick = (id: string) => {
    setSelected(id);
    ref.current?.focus(id);
  };

  return (
    <div>
      <PageHeader icon={Network} title="Cybersecurity Knowledge Graph" description="Users, hosts, IPs, events, alerts, findings, incidents, assets and ATT&CK techniques with typed relationships. Every edge carries its evidence, method, time range and provenance." />
      <DemoNotice>Served by GET /api/knowledge-graph from the SQLite graph store (deterministic IDs, idempotent upserts). Solid edges are observed or inventory-enriched; dashed edges are inferred by correlation rules or agents. Event nodes are hidden by default (enable the type to show representative events).</DemoNotice>

      <div className="grid gap-4 xl:grid-cols-[1fr_340px]">
        <Card
          bodyClassName="p-0"
          title={
            <span className="flex items-center gap-2">
              Graph view <Badge tone="neutral">{nodes.length} nodes</Badge> <Badge tone="neutral">{edges.length} relationships</Badge>
              {graph.data?.truncated && <Badge tone="warn">truncated at {graph.data.limit}</Badge>}
            </span>
          }
          action={
            <div className="flex gap-1">
              <Button size="sm" variant="ghost" onClick={() => ref.current?.zoomIn()} aria-label="Zoom in" icon={<ZoomIn size={15} />} />
              <Button size="sm" variant="ghost" onClick={() => ref.current?.zoomOut()} aria-label="Zoom out" icon={<ZoomOut size={15} />} />
              <Button size="sm" variant="ghost" onClick={() => ref.current?.fit()} aria-label="Fit graph" icon={<Maximize2 size={15} />} />
              <Button size="sm" variant="ghost" onClick={() => ref.current?.relayout()} aria-label="Re-run layout" icon={<RefreshCw size={15} />} />
            </div>
          }
        >
          <div className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-3">
            <Select label="Incident view" value={incident} onChange={(e) => (setIncident(e.target.value), setSelected(null), setSelectedEdge(null))} className="w-64">
              <option value="all">All incidents (bounded)</option>
              {(incidents.data ?? []).map((i) => (
                <option key={i.id} value={i.id}>
                  {i.id} · {i.category}{i.suppressed ? ' (suppressed)' : ''}
                </option>
              ))}
            </Select>
            <label className="flex items-center gap-1 text-xs text-subtle">
              From <input type="datetime-local" className="input h-9 w-48" value={start} onChange={(e) => setStart(e.target.value)} aria-label="Start time" />
            </label>
            <label className="flex items-center gap-1 text-xs text-subtle">
              To <input type="datetime-local" className="input h-9 w-48" value={end} onChange={(e) => setEnd(e.target.value)} aria-label="End time" />
            </label>
            <div className="relative w-full sm:w-64">
              <SearchInput value={q} onChange={setQ} placeholder="Find entity (user, IP, host…)" />
              {matches.length > 0 && (
                <ul className="absolute left-0 right-0 top-full z-20 mt-1 overflow-hidden rounded-lg border border-line bg-sidebar shadow-xl">
                  {matches.map((m) => (
                    <li key={m.id}>
                      <button onClick={() => (pick(m.id), setQ(''))} className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-sm hover:bg-card-2">
                        <span className="truncate">{m.label}</span>
                        <span className="text-[11px] text-subtle">{m.type}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
          <div className="h-[560px]">
            {graph.isLoading ? <Skeleton className="h-full rounded-none" /> : graph.isError ? <ErrorState error={graph.error} onRetry={() => graph.refetch()} /> : nodes.length === 0 ? <EmptyState hint="No entities match the current filters." /> : <CytoscapeGraph ref={ref} nodes={nodes} edges={edges} selectedId={selected} selectedEdgeId={selectedEdge} highlightNeighbors={neighbors} showEdgeLabels={labels} onSelect={setSelected} onSelectEdge={setSelectedEdge} />}
          </div>
          <div className="flex flex-wrap gap-x-4 gap-y-2 border-t border-line px-4 py-3">
            {TYPES.map((t) => (
              <span key={t} className="flex items-center gap-1.5 text-xs text-muted">
                <span className="h-3 w-3 rounded-sm" style={{ background: NODE_STYLE[t].color }} /> {t}
              </span>
            ))}
          </div>
        </Card>

        <div className="space-y-4">
          <Card title="Filters">
            <p className="label mb-2">Entity types</p>
            <ChipGroup label="Entity types" options={TYPES} selected={types} onToggle={(v) => setTypes((s) => toggleIn(s, v))} />
            <p className="label mb-2 mt-4">Relationship types (server filter)</p>
            <ChipGroup label="Relationship types" options={graph.data?.relTypes ?? []} selected={rels} onToggle={(v) => setRels((s) => toggleIn(s, v))} />
            {rels.length > 0 && <button className="mt-1 text-xs text-accent hover:underline" onClick={() => setRels([])}>Show all relationship types</button>}
            <div className="mt-3 divide-y divide-line">
              <Toggle label="Highlight related entities" description="Fade everything outside the selected node's neighbourhood" checked={neighbors} onChange={setNeighbors} />
              <Toggle label="Show relationship labels" checked={labels} onChange={setLabels} />
            </div>
          </Card>

          {selEdge && (
            <Card title="Relationship evidence">
              <div className="space-y-2 text-sm">
                <Badge tone={selEdge.basis === 'inferred' || selEdge.basis === 'agent' ? 'violet' : 'neutral'}>{selEdge.relType} · {selEdge.basis}</Badge>
                <p className="break-words font-mono text-xs text-fg">{selEdge.source} → {selEdge.target}</p>
                <KeyRow k="Method" v={selEdge.method ?? '—'} />
                <KeyRow k="Time range" v={selEdge.firstSeen ? `${formatDateTime(selEdge.firstSeen)} – ${formatDateTime(selEdge.lastSeen ?? selEdge.firstSeen)}` : '—'} />
                <KeyRow k="Provenance" v={`${selEdge.provenance?.dataset_id ?? ''} · ${selEdge.provenance?.analysis_run ?? ''}`} />
                <p className="label mt-3">Supporting events ({selEdge.evidenceCount ?? 0})</p>
                <EvidenceList loading={edgeDetail.isLoading} events={edgeDetail.data?.supportingEvents} onOpen={setEventId} />
              </div>
            </Card>
          )}
          <Card title="Node details">
            {!sel ? (
              <p className="text-sm text-subtle">Select a node or an edge in the graph, or use search to inspect an entity.</p>
            ) : (
              <div className="space-y-4">
                <div>
                  <Badge tone="neutral" icon={<span className="h-2 w-2 rounded-sm" style={{ background: NODE_STYLE[sel.type].color }} />}>
                    {sel.type}
                  </Badge>
                  <p className="mt-1.5 break-words font-medium text-fg">{sel.label}</p>
                </div>
                <dl className="space-y-1.5 text-sm">
                  {Object.entries(sel.meta).map(([k, v]) => (
                    <div key={k} className="flex justify-between gap-3">
                      <dt className="text-subtle">{k}</dt>
                      <dd className="truncate text-right font-mono text-xs text-fg" title={v}>
                        {v}
                      </dd>
                    </div>
                  ))}
                </dl>
                <div className="flex flex-wrap gap-1.5">
                  {sel.incidentIds.map((i) => (
                    <Link key={i} to={`/incidents/${i}`} className="font-mono text-xs text-accent hover:underline">
                      {i}
                    </Link>
                  ))}
                </div>
                <div>
                  <p className="label mb-2">Supporting events</p>
                  <EvidenceList loading={nodeDetail.isLoading} events={nodeDetail.data?.supportingEvents} onOpen={setEventId} />
                </div>
                <div>
                  <p className="label mb-2">Relationships ({related.length})</p>
                  <ul className="max-h-64 space-y-1 overflow-y-auto">
                    {related.map(({ edge, other, outgoing }) => (
                      <li key={edge.id}>
                        <button onClick={() => (pick(other.id), setSelectedEdge(edge.id))} className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs hover:bg-card-2">
                          <span className="shrink-0 text-subtle">{outgoing ? `— ${edge.label} →` : `← ${edge.label} —`}</span>
                          <span className="h-2 w-2 shrink-0 rounded-sm" style={{ background: NODE_STYLE[other.type].color }} />
                          <span className="truncate text-fg">{other.label}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
          </Card>
        </div>
      </div>
      <EventDrawer eventId={eventId} onClose={() => setEventId(null)} />
    </div>
  );
}

function KeyRow({ k, v }: { k: string; v: string }) {
  return (
    <div className="flex justify-between gap-3 text-xs">
      <span className="text-subtle">{k}</span>
      <span className="text-right text-fg">{v}</span>
    </div>
  );
}

function EvidenceList({ events, loading, onOpen }: { events?: { id: string; timestamp: string; eventType: string; description: string }[]; loading: boolean; onOpen: (id: string) => void }) {
  if (loading) return <p className="text-xs text-subtle">Loading evidence…</p>;
  if (!events?.length) return <p className="text-xs text-subtle">No event evidence (inventory or structural relationship).</p>;
  return (
    <ul className="max-h-56 space-y-1 overflow-y-auto">
      {events.map((e) => (
        <li key={e.id}>
          <button onClick={() => onOpen(e.id)} className="w-full rounded-md px-2 py-1 text-left text-xs hover:bg-card-2">
            <span className="font-mono text-accent">{e.id}</span> <span className="text-subtle">{formatDateTime(e.timestamp)}</span>
            <span className="block truncate text-muted">{e.eventType} — {e.description}</span>
          </button>
        </li>
      ))}
    </ul>
  );
}

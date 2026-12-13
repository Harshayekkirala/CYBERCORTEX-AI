import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import { BrainCircuit, Clock, FlaskConical, Play, RotateCcw, Square } from 'lucide-react';
import type { AgentId } from '@/types';
import { useAgents, useIncidents } from '@/hooks/useApi';
import { useQueryClient } from '@tanstack/react-query';
import { agentView, startInvestigation, stopInvestigation } from '@/hooks/agentRunner';
import { useAppStore } from '@/store/useAppStore';
import { Card } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Select } from '@/components/ui/Form';
import { KeyValue, PageHeader, ProgressBar } from '@/components/ui/Misc';
import { Badge, StatusBadge } from '@/components/ui/Badge';
import { ErrorState, Skeleton } from '@/components/ui/States';
import { AgentWorkflow } from '@/components/agents/AgentWorkflow';
import { AGENT_ICON, AGENT_ORDER } from '@/components/agents/agentMeta';
import { formatDateTime, timeAgo } from '@/utils/format';
import { cn } from '@/utils/cn';

const DATA = ['agents', 'incidents', 'incident', 'overview', 'graph', 'attack-path', 'explanation', 'events', 'threats'];

export default function AgentCenter() {
  const agents = useAgents();
  const incidents = useIncidents();
  const run = useAppStore((s) => s.agentRun);
  const qc = useQueryClient();
  const [incidentId, setIncidentId] = useState(run.incidentId);
  const firstOpen = (incidents.data ?? []).find((i) => !i.suppressed)?.id ?? incidents.data?.[0]?.id ?? '';
  const target = incidentId || firstOpen;
  const [selectedId, setSelectedId] = useState<AgentId>('investigation');

  const view = useMemo(() => (agents.data ?? []).map((a) => agentView(a, run)), [agents.data, run]);
  const selected = view.find((a) => a.id === selectedId);
  const running = run.status === 'running';
  const progress = run.status === 'completed' ? 100 : running ? Math.max(0, (run.step / AGENT_ORDER.length) * 100) : 0;
  const selectedLog = run.log.filter((l) => l.agentId === selectedId);

  return (
    <div>
      <PageHeader
        icon={BrainCircuit}
        title="Multi-Agent AI Center"
        description="Six specialised agents share incident context to triage, analyse and summarise investigations."
        actions={
          <>
            <Select label="Incident to investigate" value={target} onChange={(e) => setIncidentId(e.target.value)} disabled={running} className="w-56">
              {(incidents.data ?? []).map((i) => (
                <option key={i.id} value={i.id}>
                  {i.id} · {i.category}{i.suppressed ? ' (suppressed)' : ''}
                </option>
              ))}
            </Select>
            {running ? (
              <Button variant="danger" icon={<Square size={14} />} onClick={stopInvestigation}>
                Stop
              </Button>
            ) : (
              <Button
                variant="primary"
                icon={run.status === 'completed' ? <RotateCcw size={15} /> : <Play size={15} />}
                disabled={!target}
                onClick={() => startInvestigation(target, () => DATA.forEach((k) => qc.invalidateQueries({ queryKey: [k] })))}
              >
                {run.status === 'completed' ? 'Run again' : 'Run Investigation'}
              </Button>
            )}
          </>
        }
      />

      <div className="mb-4 flex items-start gap-2 rounded-lg border border-accent-2/40 bg-accent-2/10 px-3 py-2 text-xs text-violet-200">
        <FlaskConical size={14} className="mt-0.5 shrink-0" />
        <span>
          <strong>Backend agent execution.</strong> "Run Investigation" calls POST /api/agents/investigate, which re-runs rules → correlation → the six agents → graph for the dataset and records every agent run. The workflow view then steps through the recorded outputs (paced for readability; measured durations are shown in each log line). Agents are deterministic analysis code; no LLM is required.
        </span>
      </div>

      <Card
        title="Multi-agent workflow"
        subtitle="How agents pass shared incident context · click an agent to inspect it"
        action={
          run.status !== 'idle' && (
            <span className="flex items-center gap-2 text-xs text-subtle">
              {running ? <Badge tone="accent">Running · {run.incidentId}</Badge> : <Badge tone="ok">Completed · {run.incidentId}</Badge>}
            </span>
          )
        }
      >
        <AgentWorkflow run={run} onSelect={setSelectedId} />
        <div className="mt-3">
          <ProgressBar value={progress} label="Investigation progress" />
        </div>
      </Card>

      <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {agents.isLoading &&
          Array.from({ length: 6 }, (_, i) => (
            <Skeleton key={i} className="h-44" />
          ))}
        {agents.isError && (
          <Card className="sm:col-span-2 xl:col-span-3">
            <ErrorState error={agents.error} onRetry={() => agents.refetch()} />
          </Card>
        )}
        {view.map((a) => {
          const Icon = AGENT_ICON[a.id];
          const isSel = a.id === selectedId;
          return (
            <motion.button
              key={a.id}
              layout
              onClick={() => setSelectedId(a.id)}
              className={cn('card p-4 text-left transition', isSel ? 'glow-border' : 'hover:border-line-strong', a.status === 'Processing' && 'border-accent/60')}
              aria-pressed={isSel}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-3">
                  <span className={cn('grid h-10 w-10 place-items-center rounded-xl border', a.status === 'Processing' ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line bg-card-2 text-accent')}>
                    <Icon size={18} />
                  </span>
                  <div>
                    <p className="font-medium text-fg">{a.name}</p>
                    <p className="text-xs text-subtle">{a.role}</p>
                  </div>
                </div>
                <span className="flex items-center gap-1.5">
                  {a.status === 'Processing' && <span className="live-dot text-accent" />}
                  <StatusBadge status={a.status} />
                </span>
              </div>
              <p className="mt-3 line-clamp-1 text-sm text-muted">{a.currentTask}</p>
              <dl className="mt-3 grid grid-cols-3 gap-2 border-t border-line pt-3 text-xs">
                <div>
                  <dt className="text-subtle">Incident</dt>
                  <dd className="font-mono text-fg">{a.assignedIncident ?? '—'}</dd>
                </div>
                <div>
                  <dt className="text-subtle">Last run</dt>
                  <dd className="text-fg">{a.lastExecution ? timeAgo(a.lastExecution) : '—'}</dd>
                </div>
                <div>
                  <dt className="text-subtle">Findings</dt>
                  <dd className="font-mono text-fg">{a.findingsCount}</dd>
                </div>
              </dl>
            </motion.button>
          );
        })}
      </div>

      {selected && (
        <div className="mt-4 grid gap-4 xl:grid-cols-3">
          <Card className="xl:col-span-2" title={`${selected.name} · execution detail`} subtitle={selected.description} action={<Badge tone="ok">Recorded runs</Badge>}>
            <KeyValue
              items={[
                ['Capabilities', selected.capabilities.join(' · ')],
                ['Data sources', selected.dataSources.join(', ')],
                ['Current status', <StatusBadge status={selected.status} />],
                ['Last execution', selected.lastExecution ? formatDateTime(selected.lastExecution) : '—'],
              ]}
            />
            <p className="label mb-2 mt-5">Current run output {run.status !== 'idle' && `· ${run.incidentId}`}</p>
            {selectedLog.length === 0 ? (
              <p className="rounded-lg border border-dashed border-line p-3 text-xs text-subtle">{running ? 'Waiting for this agent’s turn in the workflow…' : 'Run an investigation to see this agent’s output for the selected incident.'}</p>
            ) : (
              selectedLog.map((l) => (
                <div key={l.at} className="rounded-lg border border-line bg-base p-3">
                  <p className="text-[11px] font-semibold uppercase tracking-wide text-subtle">Result summary</p>
                  <p className="mt-1 text-sm text-fg">{l.text}</p>
                  {l.evidenceRefs.length > 0 && (
                    <p className="mt-2 flex flex-wrap gap-1.5 text-[11px]">
                      <span className="text-subtle">Evidence:</span>
                      {l.evidenceRefs.map((r) => (
                        <Link key={r} to={r.startsWith('EVT') ? `/events?q=${r}` : `/threat-intel?q=${r}`} className="font-mono text-accent hover:underline">
                          {r}
                        </Link>
                      ))}
                    </p>
                  )}
                </div>
              ))
            )}

            <p className="label mb-2 mt-5">Execution history</p>
            <ul className="space-y-2">
              {selected.executions.map((ex) => (
                <li key={ex.id} className="rounded-lg border border-line p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="flex items-center gap-2">
                      <span className="font-mono text-subtle">{ex.id}</span>
                      <Link to={`/incidents/${ex.incidentId}`} className="font-mono text-accent hover:underline">
                        {ex.incidentId}
                      </Link>
                    </span>
                    <span className="flex items-center gap-2 text-subtle">
                      <Clock size={11} /> {formatDateTime(ex.startedAt)} · {ex.durationMs < 1000 ? `${ex.durationMs.toFixed(1)} ms` : `${(ex.durationMs / 1000).toFixed(1)} s`} <StatusBadge status={ex.outcome} />
                    </span>
                  </div>
                  <p className="mt-1 text-sm text-muted">{ex.summary}</p>
                  <p className="mt-1 font-mono text-[11px] text-subtle">findings: {ex.evidenceRefs.join(', ') || 'none'}</p>
                  {ex.error && <p className="mt-1 text-[11px] text-red-300">{ex.error}</p>}
                </li>
              ))}
            </ul>
          </Card>
          <Card title="Shared context log" subtitle="Messages passed between agents in the current run">
            {run.log.length === 0 ? (
              <p className="text-xs text-subtle">No run in progress.</p>
            ) : (
              <ol className="space-y-3">
                {run.log.map((l) => {
                  const Icon = AGENT_ICON[l.agentId];
                  return (
                    <motion.li key={l.at + l.agentId} initial={{ opacity: 0, x: 8 }} animate={{ opacity: 1, x: 0 }} className="flex gap-2">
                      <span className="mt-0.5 grid h-6 w-6 shrink-0 place-items-center rounded-md bg-card-2 text-accent">
                        <Icon size={12} />
                      </span>
                      <div className="min-w-0">
                        <p className="text-xs font-medium text-fg">{view.find((a) => a.id === l.agentId)?.name}</p>
                        <p className="text-xs text-muted">{l.text}</p>
                      </div>
                    </motion.li>
                  );
                })}
              </ol>
            )}
            {run.status === 'completed' && (
              <div className="mt-4 flex flex-wrap gap-2">
                <Link to={`/incidents/${run.incidentId}`}>
                  <Button size="sm">Open incident</Button>
                </Link>
                <Link to={`/reports?incident=${run.incidentId}`}>
                  <Button size="sm" variant="primary">
                    Generate report
                  </Button>
                </Link>
              </div>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}

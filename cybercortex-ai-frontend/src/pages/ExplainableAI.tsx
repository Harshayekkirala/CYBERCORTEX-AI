import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { AlertCircle, CheckCircle2, Eye, Lightbulb, ShieldCheck, Sparkles } from 'lucide-react';
import { useAttackPath, useExplanation, useIncident, useIncidents, useReview } from '@/hooks/useApi';
import { useAppStore } from '@/store/useAppStore';
import { Card } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Select } from '@/components/ui/Form';
import { PageHeader, ProgressBar } from '@/components/ui/Misc';
import { Badge, MitreTag, SeverityBadge } from '@/components/ui/Badge';
import { ErrorState, LoadingBlock, Skeleton } from '@/components/ui/States';
import { Segmented } from '@/components/ui/Tabs';
import { RankedBarChart } from '@/components/charts/Charts';
import { IncidentTimeline } from '@/components/incidents/IncidentTimeline';
import { EventDrawer } from '@/components/events/EventDrawer';
import { CHART_COLORS } from '@/utils/severity';
import { cn } from '@/utils/cn';

const CRITERIA = [
  { id: 'correctness', label: 'Correctness', hint: '1 = contradicts the evidence · 5 = every statement supported by cited events' },
  { id: 'clarity', label: 'Clarity', hint: '1 = hard to follow · 5 = actionable immediately' },
  { id: 'usefulness', label: 'Usefulness', hint: '1 = no investigative value · 5 = directly guides next steps' },
] as const;
type Crit = (typeof CRITERIA)[number]['id'];

function Refs({ ids, onOpen }: { ids: string[]; onOpen: (id: string) => void }) {
  if (!ids.length) return null;
  return (
    <span className="ml-1 inline-flex flex-wrap gap-1 align-middle">
      {ids.slice(0, 4).map((r) => (
        <button key={r} onClick={() => onOpen(r)} className="rounded border border-line px-1 font-mono text-[10px] text-accent hover:border-accent/50">
          {r}
        </button>
      ))}
      {ids.length > 4 && <span className="text-[10px] text-subtle">+{ids.length - 4}</span>}
    </span>
  );
}

export default function ExplainableAI() {
  const [params] = useSearchParams();
  const incidents = useIncidents();
  const [id, setId] = useState(params.get('incident') ?? '');
  useEffect(() => {
    const first = incidents.data?.find((i) => !i.suppressed);
    if (!id && first) setId(first.id);
  }, [incidents.data, id]);
  const [engine, setEngine] = useState<'template' | 'llm'>('template');
  const exp = useExplanation(id, engine);
  const incident = useIncident(id || undefined);
  const path = useAttackPath(id);
  const review = useReview();
  const reviewer = useAppStore((s) => s.settings.analystName);
  const [scores, setScores] = useState<Record<Crit, number>>({ correctness: 3, clarity: 3, usefulness: 3 });
  const [comment, setComment] = useState('');
  const [eventId, setEventId] = useState<string | null>(null);

  useEffect(() => {
    review.reset();
    setComment('');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  const e = exp.data;
  const uncertaintyPct = e ? 100 - e.confidence : 0;

  return (
    <div>
      <PageHeader
        icon={Sparkles}
        title="Explainable AI"
        description="Why an incident was flagged: observations from the logs, inferences with their basis, and recommendations — each tied to cited events."
        actions={
          <>
            <Segmented label="Explanation engine" options={[{ id: 'template' as const, label: 'Template (default)' }, { id: 'llm' as const, label: 'LLM (validated)' }]} value={engine} onChange={setEngine} />
            <Select label="Incident" value={id} onChange={(ev) => setId(ev.target.value)} className="w-64">
              {(incidents.data ?? []).map((i) => (
                <option key={i.id} value={i.id}>
                  {i.id} · {i.category}{i.suppressed ? ' (suppressed)' : ''}
                </option>
              ))}
            </Select>
          </>
        }
      />
      <div className="mb-4 flex items-start gap-2 rounded-lg border border-warn/30 bg-warn/5 px-3 py-2 text-xs text-amber-200">
        <AlertCircle size={14} className="mt-0.5 shrink-0" />
        <span>
          Method <span className="font-mono">{e?.method ?? 'template-evidence-v1'}</span>: deterministic templates over agent findings and cited events. {e?.disclaimer ?? ''}
        </span>
      </div>

      {!id || exp.isLoading ? (
        <LoadingBlock rows={10} />
      ) : exp.isError || !e ? (
        <Card><ErrorState error={exp.error} onRetry={() => exp.refetch()} /></Card>
      ) : (
        <>
          {engine === 'llm' && e.llm && (
            <Card className="mb-4" title="LLM summary" subtitle="Generated only from verified findings and the incident's own events; rejected if it cites unknown events or adds unsupported facts">
              {e.llm.used && e.llm.result ? (
                <div className="space-y-2 text-sm">
                  <p className="text-fg">{e.llm.result.summary}</p>
                  <ul className="space-y-1 text-muted">
                    {e.llm.result.statements.map((st, i) => (
                      <li key={i}>{st.text}<Refs ids={st.event_ids} onOpen={setEventId} /></li>
                    ))}
                  </ul>
                </div>
              ) : (
                <div className="text-sm text-muted">
                  <p>{e.llm.error ?? e.llm.fallback ?? 'The model output was not used.'}</p>
                  {e.llm.rejectedBecause && e.llm.rejectedBecause.length > 0 && (
                    <ul className="mt-2 list-inside list-disc text-xs text-amber-200/80">
                      {e.llm.rejectedBecause.map((r) => <li key={r}>{r}</li>)}
                    </ul>
                  )}
                  <p className="mt-2 text-xs text-subtle">The deterministic explanation below is shown instead.</p>
                </div>
              )}
            </Card>
          )}
          <div className="grid gap-4 xl:grid-cols-3">
            <Card className="xl:col-span-2" title="Explanation summary" glow>
              <p className="text-sm leading-relaxed text-fg">{e.summary}</p>
              <p className="label mb-2 mt-5">Why this incident was flagged</p>
              <ul className="space-y-2">
                {e.whyFlagged.map((w) => (
                  <li key={w} className="flex gap-2 text-sm text-muted">
                    <CheckCircle2 size={15} className="mt-0.5 shrink-0 text-accent" /> {w}
                  </li>
                ))}
              </ul>
            </Card>
            <Card title="Risk, confidence & uncertainty">
              <div className="flex items-end justify-between">
                <div>
                  <p className="label">Risk score</p>
                  <p className="font-mono text-3xl font-semibold">{e.riskScore}</p>
                </div>
                {incident.data && <SeverityBadge severity={incident.data.severity} />}
              </div>
              <div className="mt-4 space-y-3 text-sm">
                <div>
                  <div className="mb-1 flex justify-between"><span className="text-muted">Confidence (heuristic)</span><span className="font-mono">{e.confidence}%</span></div>
                  <ProgressBar value={e.confidence} color={CHART_COLORS[0]} label="Confidence" />
                </div>
                <div>
                  <div className="mb-1 flex justify-between"><span className="text-muted">Residual uncertainty</span><span className="font-mono">{uncertaintyPct}%</span></div>
                  <ProgressBar value={uncertaintyPct} color={CHART_COLORS[1]} label="Uncertainty" />
                </div>
              </div>
              {e.scoringMethod && <p className="mt-3 text-[11px] text-subtle">Scoring: {e.scoringMethod}</p>}
              <p className="label mb-2 mt-5">Known uncertainties &amp; missing evidence</p>
              <ul className="list-inside list-disc space-y-1 text-xs text-muted">
                {e.uncertainty.map((u) => (
                  <li key={u}>{u}</li>
                ))}
              </ul>
            </Card>
          </div>

          <div className="mt-4 grid gap-4 xl:grid-cols-3">
            <Card title={<span className="flex items-center gap-2"><Eye size={15} className="text-accent" /> Observations</span>} subtitle="What the logs directly show">
              <ul className="space-y-2 text-xs text-muted">
                {(e.observations ?? []).map((o, i) => (
                  <li key={i}>{o.text}<Refs ids={o.event_ids} onOpen={setEventId} /></li>
                ))}
              </ul>
            </Card>
            <Card title={<span className="flex items-center gap-2"><Lightbulb size={15} className="text-violet-300" /> Inferences</span>} subtitle="Conclusions of agents and correlation rules, with their basis">
              <ul className="space-y-2 text-xs text-muted">
                {(e.inferences ?? []).map((o, i) => (
                  <li key={i}>
                    <Badge tone={o.basis === 'observed' ? 'neutral' : 'violet'}>{o.agent ?? 'rule'} · {o.basis}</Badge> {o.text}
                    <Refs ids={o.event_ids} onOpen={setEventId} />
                  </li>
                ))}
              </ul>
            </Card>
            <Card title={<span className="flex items-center gap-2"><ShieldCheck size={15} className="text-emerald-300" /> Benign context considered</span>} subtitle="Evidence that lowers suspicion">
              {(e.benignContext ?? []).length === 0 ? (
                <p className="text-xs text-subtle">No benign context was found for this incident.</p>
              ) : (
                <ul className="space-y-2 text-xs text-muted">
                  {e.benignContext!.map((o, i) => (
                    <li key={i}>{o.text}<Refs ids={o.event_ids} onOpen={setEventId} /></li>
                  ))}
                </ul>
              )}
            </Card>
          </div>

          <div className="mt-4 grid gap-4 xl:grid-cols-2">
            <Card title="Finding contribution" subtitle="Each suspicious finding's share of total finding confidence (heuristic — not a model attribution)">
              {e.contributions.length === 0 ? (
                <p className="text-xs text-subtle">No suspicious findings (incident suppressed).</p>
              ) : (
                <>
                  <RankedBarChart data={e.contributions.map((c) => ({ name: c.factor.length > 24 ? `${c.factor.slice(0, 23)}…` : c.factor, value: c.weight }))} color={CHART_COLORS[0]} valueLabel="Share %" />
                  <ul className="mt-3 space-y-1.5">
                    {e.contributions.map((c, i) => (
                      <li key={i} className="flex items-start justify-between gap-3 text-xs">
                        <span className="text-muted">
                          <span className="text-fg">{c.factor}</span> ({c.agent}) — {c.detail}
                        </span>
                        {c.eventId && (
                          <button onClick={() => setEventId(c.eventId!)} className="shrink-0 font-mono text-accent hover:underline">
                            {c.eventId}
                          </button>
                        )}
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </Card>
            <Card title="Risk factors" subtitle="Each factor scored 0–10; weighted sum ×10 = risk before benign-context reduction">
              <RankedBarChart data={e.riskFactors.map((f) => ({ name: f.name, value: f.score }))} color={CHART_COLORS[2]} valueLabel="Score (0–10)" />
              <ul className="mt-3 space-y-1.5 text-xs">
                {e.riskFactors.map((f) => (
                  <li key={f.name} className="flex justify-between gap-3">
                    <span className="text-muted">
                      <span className="text-fg">{f.name}</span>{f.weight ? ` (weight ${f.weight})` : ''} — {f.detail}
                    </span>
                    <span className="font-mono text-fg">{Number(f.score).toFixed(1)}</span>
                  </li>
                ))}
              </ul>
            </Card>
          </div>

          <div className="mt-4 grid gap-4 xl:grid-cols-3">
            <Card title="Related attack techniques">
              <ul className="space-y-2">
                {e.techniques.map((t) => (
                  <li key={t.id} className="rounded-lg border border-line p-2.5">
                    <p className="flex items-center gap-2 text-sm"><MitreTag id={t.id} /> <span className="truncate">{t.name}</span></p>
                    <p className="mt-0.5 text-[11px] text-subtle">{t.tactic}</p>
                  </li>
                ))}
              </ul>
            </Card>
            <Card title="Observed progression" action={<Link to={`/attack-paths?incident=${id}`} className="text-xs text-accent hover:underline">Attack path →</Link>}>
              {path.data ? (
                <ol className="space-y-2">
                  {path.data.stages.map((s, i) => {
                    const t = path.data!.transitions?.find((x) => x.to === s.id);
                    return (
                      <li key={s.id} className="flex items-center gap-3 text-sm">
                        <span className="grid h-6 w-6 shrink-0 place-items-center rounded-full border border-high/50 bg-high/10 font-mono text-[11px] text-orange-300">{i + 1}</span>
                        <span className="text-fg">{s.tactic}</span>
                        {t?.basis === 'inferred' && <Badge tone="neutral">inferred link</Badge>}
                      </li>
                    );
                  })}
                </ol>
              ) : (
                <Skeleton className="h-40" />
              )}
            </Card>
            <Card title="Recommended investigation steps" subtitle="Advisory only — no automatic containment">
              <ol className="space-y-2.5">
                {e.recommendations.map((r) => (
                  <li key={r.action} className="text-sm">
                    <Badge tone={r.priority === 'Immediate' ? 'crit' : r.priority === 'Short-term' ? 'warn' : 'neutral'}>{r.priority}</Badge>
                    <p className="mt-1 text-fg">{r.action}</p>
                    <p className="text-xs text-subtle">{r.rationale}</p>
                  </li>
                ))}
              </ol>
            </Card>
          </div>

          <div className="mt-4 grid gap-4 xl:grid-cols-3">
            <Card className="xl:col-span-2" title="Incident timeline">
              {incident.data && <IncidentTimeline entries={incident.data.timeline} onEvent={setEventId} />}
            </Card>
            <Card title="Analyst review rubric" subtitle="Stored in the backend and summarised on the Evaluation page">
              <p className="mb-3 text-[11px] text-subtle">Valid evidence references do not prove the reasoning is correct; this rubric records an analyst's judgement.</p>
              <div className="space-y-3">
                {CRITERIA.map((c) => (
                  <div key={c.id}>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-fg">{c.label}</span>
                      <span className="flex gap-1" role="radiogroup" aria-label={c.label}>
                        {[1, 2, 3, 4, 5].map((v) => (
                          <button key={v} role="radio" aria-checked={scores[c.id] === v} onClick={() => setScores((s) => ({ ...s, [c.id]: v }))}
                            className={cn('h-7 w-7 rounded-md border font-mono text-xs', scores[c.id] === v ? 'border-accent/60 bg-accent/15 text-fg' : 'border-line text-muted hover:border-line-strong')}>
                            {v}
                          </button>
                        ))}
                      </span>
                    </div>
                    <p className="text-[11px] text-subtle">{c.hint}</p>
                  </div>
                ))}
              </div>
              <label htmlFor="fb" className="sr-only">Review comment</label>
              <textarea id="fb" className="input mt-3 min-h-20" placeholder="What was missing, wrong or especially useful?" value={comment} onChange={(ev) => setComment(ev.target.value)} />
              <Button className="mt-2" variant="primary" size="sm" disabled={review.isPending} onClick={() => review.mutate({ id, body: { reviewer, comment, ...scores } })}>
                Submit review as {reviewer}
              </Button>
              {review.isSuccess && <p className="mt-2 text-xs text-emerald-300">Review {review.data.id} saved.</p>}
              {review.isError && <p className="mt-2 text-xs text-red-300">{(review.error as Error).message}</p>}
            </Card>
          </div>
        </>
      )}
      <EventDrawer eventId={eventId} onClose={() => setEventId(null)} />
    </div>
  );
}

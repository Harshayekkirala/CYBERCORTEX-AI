import { useEffect, useState } from 'react';
import { FlaskConical, Loader2, Play } from 'lucide-react';
import { useQuery } from '@tanstack/react-query';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useEvaluationRuns, useStartEvaluation } from '@/hooks/useApi';
import { api } from '@/services';
import { Card } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { JsonViewer, PageHeader } from '@/components/ui/Misc';
import { Badge, StatusBadge } from '@/components/ui/Badge';
import { EmptyState, ErrorState, LoadingBlock } from '@/components/ui/States';
import { ChartTooltip } from '@/components/charts/Charts';
import { CHART_COLORS, chartTheme } from '@/utils/severity';
import { formatDateTime } from '@/utils/format';
import { cn } from '@/utils/cn';

/* eslint-disable @typescript-eslint/no-explicit-any */
const pct = (v: number | null | undefined, d = 1) => (v === null || v === undefined ? '—' : `${(v * 100).toFixed(d)}%`);
const num = (v: number | null | undefined, d = 3) => (v === null || v === undefined ? '—' : v.toFixed(d));

function Table({ head, rows }: { head: string[]; rows: React.ReactNode[][] }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[640px] text-xs">
        <thead>
          <tr className="border-b border-line text-left">{head.map((h) => <th key={h} className="label px-2 py-1.5">{h}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className="border-b border-line/50">{r.map((c, j) => <td key={j} className="px-2 py-1.5 align-top text-muted">{c}</td>)}</tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Synthetic({ r }: { r: any }) {
  const agg = r.aggregate as Record<string, any>;
  const chart = Object.entries(agg).map(([k, a]) => ({ name: k === 'rules' ? 'A rules' : k === 'correlation' ? 'B correlation' : k === 'full' ? 'C full' : k === 'no_graph' ? 'C − graph' : 'C − fusion', Precision: a.incident_micro.precision, Recall: a.incident_micro.recall, F1: a.incident_micro.f1 }));
  return (
    <div className="space-y-4">
      <p className="text-xs text-subtle">Seeds {r.seeds.join(', ')} ({r.split}). Synthetic healthcare scenarios only — not comparable with public-dataset results. Duration {r.duration_s}s.</p>
      <Card title="Incident-level comparison" subtitle="Micro-averaged over seeds; suppressed incidents are negative predictions">
        <Table
          head={['System', 'Precision', 'Recall', 'F1', 'F1 mean±sd', 'Alerts', 'Predicted', 'Alert reduction', 'Event FPR', 'Stage coverage', 'Path-edge P/R/F1', 'Median detection delay', 'Expl. ref. validity', 'Events/s']}
          rows={Object.entries(agg).map(([k, a]) => [
            <span className={cn(k === 'full' && 'font-semibold text-fg')}>{a.label}</span>,
            num(a.incident_micro.precision), num(a.incident_micro.recall), <span className="text-fg">{num(a.incident_micro.f1)}</span>,
            a.incident_f1 ? `${num(a.incident_f1.mean)}±${num(a.incident_f1.std)}` : '—',
            a.alerts, a.predicted_incidents, pct(a.alert_reduction?.mean), pct(a.event_fpr?.mean, 3), pct(a.stage_coverage?.mean),
            `${num(a.path_edges_micro.precision, 2)} / ${num(a.path_edges_micro.recall, 2)} / ${num(a.path_edges_micro.f1, 2)}`,
            a.median_detection_delay_s ? `${Math.round(a.median_detection_delay_s.mean / 60)} min` : '—',
            a.explanation_reference_validity ?? '—', a.events_per_second ? Math.round(a.events_per_second.mean).toLocaleString() : '—',
          ])}
        />
        <p className="mt-2 text-[11px] text-subtle">Alert reduction must be read together with recall. Reference validity only shows cited events exist and belong to the incident — not that the reasoning is correct (see analyst rubric).</p>
      </Card>
      <Card title="Precision / recall / F1 by system">
        <ResponsiveContainer width="100%" height={260}>
          <BarChart data={chart} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
            <CartesianGrid stroke={chartTheme.grid} strokeDasharray="3 3" vertical={false} />
            <XAxis dataKey="name" stroke={chartTheme.axis} tick={{ fill: chartTheme.axis, fontSize: 11 }} tickLine={false} />
            <YAxis domain={[0, 1]} stroke={chartTheme.axis} tick={{ fill: chartTheme.axis, fontSize: 11 }} tickLine={false} />
            <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgba(255,255,255,0.04)' }} />
            <Legend formatter={(v) => <span style={{ color: '#A3B3C9', fontSize: 12 }}>{v}</span>} />
            {['Precision', 'Recall', 'F1'].map((k, i) => <Bar key={k} dataKey={k} fill={CHART_COLORS[i]} isAnimationActive={false} maxBarSize={28} />)}
          </BarChart>
        </ResponsiveContainer>
      </Card>
      <Card title="Per seed" subtitle="Incident-level TP / FP / FN per system and scenarios missed by C">
        <Table
          head={['Seed', 'Events', 'GT incidents', ...Object.keys(agg).map((k) => `${k} TP/FP/FN`), 'Missed by C']}
          rows={r.per_seed.map((s: any) => [s.seed, s.events.toLocaleString(), s.gt_incidents, ...Object.keys(agg).map((k) => { const x = s.modes[k].incident; return `${x.tp}/${x.fp}/${x.fn}`; }),
            (s.modes.full?.per_gt ?? []).filter((g: any) => !g.matched).map((g: any) => g.scenario_id).join(', ') || 'none'])}
        />
      </Card>
      <Card title="Definitions">
        <ul className="space-y-1 text-xs text-muted">{Object.entries(r.definitions).map(([k, v]) => <li key={k}><span className="font-mono text-fg">{k}</span>: {String(v)}</li>)}</ul>
      </Card>
    </div>
  );
}

function Cic({ r }: { r: any }) {
  return (
    <div className="space-y-4">
      <p className="text-xs text-subtle">{r.dataset.name} · {r.dataset.version_used} · licence {r.dataset.license}. Split: {r.split}. Network flows only; evaluated separately.</p>
      <Card title="Calibration on Monday (benign only)">
        <p className="text-xs text-muted">NET-SERVICE-BURST min_flows chosen: <span className="font-mono text-fg">{r.calibration.chosen_min_flows}</span> (false-alert budget {r.calibration.budget}).</p>
        <Table head={['min_flows', 'False alerts on benign day']} rows={r.calibration.candidates.map((c: any) => [c.min_flows, c.false_alerts_on_benign_day])} />
      </Card>
      {r.days.map((d: any) => (
        <Card key={d.file} title={d.file.replace('.pcap_ISCX.csv', '')} subtitle={`${d.flows.toLocaleString()} flows · ${d.episodes} attack episodes · ${d.pm_adjusted_flows.toLocaleString()} timestamps PM-adjusted`}>
          <Table
            head={['System', 'Alerts', 'Incidents', 'Flow precision', 'Flow recall', 'Flow FPR', 'Episode P/R/F1', 'Seconds']}
            rows={Object.entries(d.modes).map(([k, m]: [string, any]) => [k, m.alerts, m.predicted_incidents, num(m.flow.precision), num(m.flow.recall), num(m.flow.fpr, 5),
              `${num(m.episode_incident.precision, 2)} / ${num(m.episode_incident.recall, 2)} / ${num(m.episode_incident.f1, 2)}`, m.seconds])}
          />
          <p className="label mb-1 mt-3">Per class (full system)</p>
          <Table head={['Class', 'Flows', 'Flow recall', 'Episodes detected']} rows={Object.entries(d.modes.full.per_class).map(([c, x]: [string, any]) => [c, x.flows.toLocaleString(), num(x.flow_recall), `${x.episodes_detected}/${x.episodes}`])} />
        </Card>
      ))}
      <ul className="list-inside list-disc text-xs text-subtle">{r.notes.map((n: string) => <li key={n}>{n}</li>)}</ul>
    </div>
  );
}

function Mscad({ r }: { r: any }) {
  return (
    <div className="space-y-4">
      <p className="text-xs text-subtle">{r.dataset.name} · {r.rows.toLocaleString()} rows · {r.features} features · {r.protocol}</p>
      <Card title="Data quality">
        <p className="text-xs text-muted">{Object.entries(r.data_quality).map(([k, v]) => `${k.replace(/_/g, ' ')}: ${v}`).join(' · ')}</p>
      </Card>
      <Card title="Classification results (cross-validated)">
        <Table head={['Model', 'Accuracy', 'Macro precision', 'Macro recall', 'Macro F1']} rows={Object.entries(r.models).map(([k, m]: [string, any]) => [k, num(m.accuracy), num(m.macro_precision), num(m.macro_recall), num(m.macro_f1)])} />
        <p className="label mb-1 mt-3">Per class (random forest)</p>
        <Table head={['Class', 'Precision', 'Recall', 'F1', 'Support']} rows={Object.entries(r.models.random_forest.per_class).map(([c, x]: [string, any]) => [c, num(x.precision), num(x.recall), num(x.f1), x.support])} />
      </Card>
      <ul className="list-inside list-disc text-xs text-subtle">{r.notes.map((n: string) => <li key={n}>{n}</li>)}</ul>
    </div>
  );
}

export default function Evaluation() {
  const runs = useEvaluationRuns();
  const start = useStartEvaluation();
  const reviews = useQuery({ queryKey: ['reviews'], queryFn: api.reviews });
  const [selected, setSelected] = useState<string | null>(null);
  useEffect(() => {
    if (!selected && runs.data?.length) setSelected((runs.data.find((r) => r.status === 'completed' && r.split === 'held-out') ?? runs.data.find((r) => r.status === 'completed') ?? runs.data[0]).runId);
  }, [runs.data, selected]);
  const detail = useQuery({
    queryKey: ['evaluation-run', selected],
    queryFn: () => api.evaluationRun(selected!),
    enabled: !!selected,
    refetchInterval: (q) => (q.state.data?.status === 'running' ? 3000 : false),
  });
  const d = detail.data;

  return (
    <div>
      <PageHeader icon={FlaskConical} title="Research Evaluation" description="A (individual rules) vs B (correlation only) vs C (full CyberCortex) with ablations on held-out synthetic seeds, plus separate public-dataset evaluations. Every number below comes from an executed run." />
      <div className="mb-4 flex flex-wrap gap-2">
        <Button variant="primary" icon={<Play size={15} />} disabled={start.isPending} onClick={() => start.mutate({ kind: 'synthetic' })}>Run synthetic (held-out seeds)</Button>
        <Button icon={<Play size={15} />} disabled={start.isPending} onClick={() => start.mutate({ kind: 'cicids2017', max_rows_per_file: 100000 })}>Run CIC-IDS2017 (≤100k rows/day)</Button>
        <Button icon={<Play size={15} />} disabled={start.isPending} onClick={() => start.mutate({ kind: 'mscad' })}>Run MSCAD classification</Button>
        {start.isError && <span className="text-xs text-red-300">{(start.error as Error).message}</span>}
      </div>

      <div className="grid gap-4 xl:grid-cols-[300px_1fr]">
        <div className="space-y-4">
          <Card title="Runs" bodyClassName="p-3">
            {runs.isLoading ? <LoadingBlock rows={4} /> : runs.isError ? <ErrorState error={runs.error} /> : !runs.data?.length ? <EmptyState title="No evaluation runs" hint="Start one above, or run `cybercortex evaluate synthetic --store`." /> : (
              <ul className="space-y-1.5">
                {runs.data.map((r) => (
                  <li key={r.runId}>
                    <button onClick={() => setSelected(r.runId)} className={cn('w-full rounded-lg border p-2.5 text-left', r.runId === selected ? 'border-accent/60 bg-accent/10' : 'border-line hover:border-line-strong')}>
                      <span className="flex items-center justify-between gap-2">
                        <span className="flex items-center gap-1.5">
                          <Badge tone="neutral">{r.kind}</Badge>
                          {r.split && <Badge tone={r.split === 'held-out' ? 'accent' : 'warn'}>{r.split === 'held-out' ? 'held-out' : 'dev seeds'}</Badge>}
                        </span>
                        {r.status === 'running' ? <span className="flex items-center gap-1 text-xs text-accent"><Loader2 size={12} className="animate-spin" /> running</span> : <StatusBadge status={r.status === 'completed' ? 'Completed' : 'Failed'} />}
                      </span>
                      <span className="mt-1 block font-mono text-[11px] text-subtle">{r.runId}</span>
                      <span className="block text-[11px] text-subtle">{formatDateTime(r.startedAt)}</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </Card>
          <Card title="Analyst rubric" subtitle="Explanation reviews (1–5) from the Explainable AI page">
            {reviews.data && reviews.data.count > 0 ? (
              <div className="space-y-1 text-sm">
                <p className="text-xs text-subtle">{reviews.data.count} review(s)</p>
                {Object.entries(reviews.data.means).map(([k, v]) => <p key={k} className="flex justify-between"><span className="capitalize text-muted">{k}</span><span className="font-mono text-fg">{v ?? '—'}</span></p>)}
              </div>
            ) : (
              <p className="text-xs text-subtle">No reviews yet. Reference validity alone does not establish correctness; ask an analyst to score explanations.</p>
            )}
          </Card>
        </div>
        <div className="min-w-0">
          {!selected ? <Card><EmptyState title="Select a run" /></Card> : detail.isLoading || !d ? <LoadingBlock rows={10} /> : d.status === 'running' ? (
            <Card><p className="flex items-center gap-2 text-sm text-muted"><Loader2 size={15} className="animate-spin" /> Evaluation running… results appear when it finishes.</p></Card>
          ) : d.status === 'failed' ? <Card><ErrorState error={new Error(d.error ?? 'Evaluation failed')} /></Card> : (
            <>
              {d.kind === 'synthetic' && <Synthetic r={d.results} />}
              {d.kind === 'cicids2017' && <Cic r={d.results} />}
              {d.kind === 'mscad' && <Mscad r={d.results} />}
              <Card className="mt-4" title="Reproducibility record" subtitle="Configuration versions, dataset hashes, seeds, software and hardware">
                <JsonViewer data={{ run_id: d.results.run_id, config: d.results.config, environment: d.results.environment, dataset: d.results.dataset, seeds: d.results.seeds, files_sha256: d.results.files_sha256 ?? d.results.file_sha256 ?? d.results.per_seed?.map((s: any) => ({ seed: s.seed, files: s.dataset_files_sha256 })) }} />
              </Card>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

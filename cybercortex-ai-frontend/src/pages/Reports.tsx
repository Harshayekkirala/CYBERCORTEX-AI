import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Braces, FilePlus2, FileText, Loader2, Printer } from 'lucide-react';
import { useQuery } from '@tanstack/react-query';
import type { Severity } from '@/types';
import { useGenerateReport, useIncidents, useReports } from '@/hooks/useApi';
import { api, API_BASE_URL } from '@/services';
import { Card } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { ChipGroup, SearchInput, Select, toggleIn } from '@/components/ui/Form';
import { DemoNotice, PageHeader } from '@/components/ui/Misc';
import { Badge, MitreTag, SeverityBadge, StatusBadge } from '@/components/ui/Badge';
import { EmptyState, ErrorState, LoadingBlock } from '@/components/ui/States';
import { toReport } from '@/utils/report';
import { exportReportPdf } from '@/utils/pdf';
import { formatDateTime } from '@/utils/format';
import { SEVERITIES } from '@/utils/severity';
import { cn } from '@/utils/cn';

function Section({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <section className="break-inside-avoid">
      <h3 className="mb-2 flex items-center gap-2 border-b border-line pb-1.5 text-sm font-semibold text-fg">
        <span className="font-mono text-xs text-accent">{String(n).padStart(2, '0')}</span> {title}
      </h3>
      <div className="text-sm text-muted">{children}</div>
    </section>
  );
}

function SimpleTable({ head, rows }: { head: string[]; rows: ReactNode[][] }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[480px] text-xs">
        <thead>
          <tr className="border-b border-line text-left">
            {head.map((h) => (
              <th key={h} className="label px-2 py-1.5">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className="border-b border-line/50 align-top">
              {r.map((c, j) => (
                <td key={j} className="px-2 py-1.5">
                  {c}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function Reports() {
  const [params] = useSearchParams();
  const reports = useReports();
  const incidents = useIncidents();
  const generate = useGenerateReport();
  const [q, setQ] = useState('');
  const [sev, setSev] = useState<Severity[]>([]);
  const [status, setStatus] = useState('all');
  const [selectedId, setSelectedId] = useState<string | null>(params.get('report'));
  const [newIncident, setNewIncident] = useState(params.get('incident') ?? '');
  useEffect(() => {
    const first = incidents.data?.find((i) => !i.suppressed);
    if (!newIncident && first) setNewIncident(first.id);
  }, [incidents.data, newIncident]);
  const [pdfBusy, setPdfBusy] = useState(false);

  const list = reports.data ?? [];
  useEffect(() => {
    if (!list.length || selectedId) return;
    const fromParam = params.get('incident');
    setSelectedId((fromParam && list.find((r) => r.incidentId === fromParam)?.id) || list[0].id);
  }, [list, selectedId, params]);

  const filtered = useMemo(() => {
    const s = q.toLowerCase();
    return list.filter((r) => (!sev.length || sev.includes(r.severity)) && (status === 'all' || r.status === status) && (!s || [r.id, r.incidentId, r.title, r.author].some((f) => f.toLowerCase().includes(s))));
  }, [list, q, sev, status]);

  const paramIncident = params.get('incident');
  const missingReport = !!paramIncident && list.length > 0 && !list.some((r) => r.incidentId === paramIncident);
  const detail = useQuery({ queryKey: ['report', selectedId], queryFn: () => api.report(selectedId!), enabled: !!selectedId });
  const report = detail.data ? toReport(detail.data.content) : null;

  const onGenerate = () =>
    generate.mutate(newIncident, {
      onSuccess: (r) => setSelectedId(r.id),
    });

  return (
    <div>
      <PageHeader
        icon={FileText}
        title="Investigation Reports"
        description="Generate, preview and export evidence-based incident reports."
        actions={
          <>
            <Select label="Incident for new report" value={newIncident} onChange={(e) => setNewIncident(e.target.value)} className="w-56 no-print">
              {(incidents.data ?? []).map((i) => (
                <option key={i.id} value={i.id}>
                  {i.id} · {i.category}{i.suppressed ? ' (suppressed)' : ''}
                </option>
              ))}
            </Select>
            <Button variant="primary" icon={generate.isPending ? <Loader2 size={15} className="animate-spin" /> : <FilePlus2 size={15} />} onClick={onGenerate} disabled={generate.isPending || !newIncident} className="no-print">
              Generate report
            </Button>
          </>
        }
      />
      <div className="no-print">
        <DemoNotice>Reports are generated by the backend as JSON snapshots (POST /api/reports/generate) and can be exported as JSON, printable HTML or PDF.</DemoNotice>
        {generate.isError && <p className="mb-3 text-xs text-red-300">{(generate.error as Error).message}</p>}
      </div>

      <div className="grid gap-4 xl:grid-cols-[340px_1fr]">
        <Card title="Previous reports" className="no-print" bodyClassName="p-3">
          <div className="space-y-2.5">
            <SearchInput value={q} onChange={setQ} placeholder="Filter reports…" />
            <Select label="Report status" value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="all">All statuses</option>
              <option>Draft</option>
              <option>Final</option>
            </Select>
            <ChipGroup label="Severity" options={SEVERITIES} selected={sev} onToggle={(v) => setSev((s) => toggleIn(s, v))} />
          </div>
          <ul className="mt-3 space-y-1.5">
            {reports.isLoading && <LoadingBlock rows={5} />}
            {reports.isError && <ErrorState error={reports.error} onRetry={() => reports.refetch()} />}
            {!reports.isLoading && filtered.length === 0 && <EmptyState title="No reports" hint="Adjust filters or generate a new report." />}
            {filtered.map((r) => (
              <li key={r.id}>
                <button onClick={() => setSelectedId(r.id)} className={cn('w-full rounded-lg border p-3 text-left transition', r.id === selectedId ? 'border-accent/60 bg-accent/10' : 'border-line hover:border-line-strong')}>
                  <span className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs text-accent">{r.id}</span>
                    <StatusBadge status={r.status} />
                  </span>
                  <span className="mt-1 line-clamp-2 block text-sm text-fg">{r.title}</span>
                  <span className="mt-1 flex items-center justify-between gap-2 text-[11px] text-subtle">
                    <span>{formatDateTime(r.generatedAt)}</span>
                    <SeverityBadge severity={r.severity} />
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </Card>

        <div className="min-w-0">
          {missingReport && (
            <div className="no-print mb-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-accent/40 bg-accent/5 px-4 py-3 text-sm">
              <span>
                No report exists yet for <span className="font-mono text-accent">{paramIncident}</span>. The preview below shows the most recent report.
              </span>
              <Button size="sm" variant="primary" icon={<FilePlus2 size={14} />} disabled={generate.isPending} onClick={() => generate.mutate(paramIncident!, { onSuccess: (r) => setSelectedId(r.id) })}>
                Generate for {paramIncident}
              </Button>
            </div>
          )}
          {!report ? (
            <Card>{detail.isLoading || reports.isLoading ? <LoadingBlock rows={10} /> : detail.isError ? <ErrorState error={detail.error} /> : <EmptyState title="Select a report to preview" hint="Generate a report for an incident to create the first one." />}</Card>
          ) : (
            <>
              <div className="no-print mb-3 flex flex-wrap justify-end gap-2">
                <Button icon={<Printer size={15} />} onClick={() => window.print()}>
                  Print
                </Button>
                <a href={`${API_BASE_URL}/api/reports/${report.reportId}/export.json`}>
                  <Button icon={<Braces size={15} />}>Download JSON</Button>
                </a>
                <a href={`${API_BASE_URL}/api/reports/${report.reportId}/export.html`} target="_blank" rel="noreferrer">
                  <Button icon={<FileText size={15} />}>Printable HTML</Button>
                </a>
                <Button
                  variant="primary"
                  icon={pdfBusy ? <Loader2 size={15} className="animate-spin" /> : <FileText size={15} />}
                  disabled={pdfBusy}
                  onClick={async () => {
                    setPdfBusy(true);
                    try {
                      await exportReportPdf(report);
                    } finally {
                      setPdfBusy(false);
                    }
                  }}
                >
                  Export PDF
                </Button>
              </div>
              <article className="print-area card space-y-6 p-5 sm:p-8">
                <header className="flex flex-wrap items-start justify-between gap-3 border-b border-line pb-4">
                  <div>
                    <p className="label">CyberCortex AI · Investigation report</p>
                    <h2 className="mt-1 text-xl font-semibold text-fg">{report.title}</h2>
                    <p className="mt-1 text-xs text-subtle">
                      {report.reportId} · generated {formatDateTime(report.generatedAt)} · {report.author}
                    </p>
                  </div>
                  <div className="flex flex-col items-end gap-1.5">
                    <Badge tone="warn">{report.dataClassification}</Badge>
                    <StatusBadge status={report.status} />
                  </div>
                </header>

                <Section n={1} title="Incident">
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    <div><p className="label">Incident ID</p><p className="font-mono text-fg">{report.incidentId}</p></div>
                    <div><p className="label">Severity</p><SeverityBadge severity={report.severity} /></div>
                    <div><p className="label">Risk score</p><p className="font-mono text-fg">{report.riskScore}/100</p></div>
                    <div><p className="label">Detection time</p><p className="font-mono text-xs text-fg">{formatDateTime(report.detectionTime)}</p></div>
                  </div>
                </Section>
                <Section n={2} title="Executive Summary"><p className="leading-relaxed">{report.executiveSummary}</p></Section>
                <Section n={3} title="Affected Assets"><div className="flex flex-wrap gap-1.5">{report.affectedAssets.map((a) => <Badge key={a} tone="neutral">{a}</Badge>)}</div></Section>
                <Section n={4} title="Observations (what the logs show)">
                  <ul className="list-inside list-disc space-y-1">{report.observations.map((o, i) => <li key={i}>{o.text} <span className="font-mono text-[11px] text-accent">{o.event_ids.slice(0, 4).join(', ')}</span></li>)}</ul>
                </Section>
                <Section n={5} title="Inferences (conclusions and their basis)">
                  <ul className="list-inside list-disc space-y-1">{report.inferences.map((o, i) => <li key={i}><span className="text-subtle">[{o.basis}]</span> {o.text}</li>)}</ul>
                </Section>
                <Section n={6} title="Attack Path (time-ordered)">
                  <SimpleTable head={['Time', 'Tactic', 'Detail']} rows={report.timeline.map((t) => [<span className="whitespace-nowrap font-mono">{t.time ? formatDateTime(t.time) : '—'}</span>, t.title, t.detail])} />
                  {report.hypotheses.length > 0 && (
                    <p className="mt-2 text-xs text-subtle">Hypothetical next steps (topology-based, not observed): {report.hypotheses.map((h) => `${h.tactic} ${h.technique} → ${h.targets.join(', ')}`).join('; ')}</p>
                  )}
                </Section>
                <Section n={7} title="Agent Findings">
                  <SimpleTable head={['Agent', 'Finding', 'Confidence']} rows={report.agentFindings.map((f) => [f.agent, f.finding, `${f.confidence}%`])} />
                </Section>
                <Section n={8} title="MITRE ATT&CK Mapping">
                  <SimpleTable head={['Technique', 'Name', 'Tactic']} rows={report.mitre.map((m) => [<MitreTag id={m.id} />, m.name, m.tactic])} />
                </Section>
                <Section n={9} title="Risk Assessment (heuristic factors)">
                  <SimpleTable head={['Factor', 'Score', 'Detail']} rows={report.riskAssessment.map((f) => [f.factor, Number(f.score).toFixed(1), f.detail])} />
                </Section>
                <Section n={10} title="Recommended Actions (advisory)">
                  <SimpleTable head={['Priority', 'Action', 'Rationale']} rows={report.recommendations.map((r) => [r.priority, r.action, r.rationale])} />
                </Section>
                <Section n={11} title="Missing Evidence & Limitations">
                  <ul className="list-inside list-disc space-y-1">{report.missingEvidence.map((m) => <li key={m}>{m}</li>)}</ul>
                </Section>
                <Section n={12} title={`Correlated Events (${report.correlatedEventsTotal})`}>
                  <SimpleTable head={['Event', 'Time', 'Source', 'Type', 'Device']} rows={report.correlatedEvents.slice(0, 60).map((e) => [<span className="font-mono">{e.id}</span>, formatDateTime(e.timestamp), e.source, e.type, e.device])} />
                </Section>
                <Section n={13} title="Analyst Notes">
                  {report.analystNotes.length === 0 ? <p className="text-subtle">No analyst notes recorded. Add notes on the incident page.</p> : (
                    <ul className="space-y-2">{report.analystNotes.map((n) => <li key={n.createdAt}><span className="text-fg">{n.text}</span> <span className="text-xs text-subtle">— {n.author}, {formatDateTime(n.createdAt)}</span></li>)}</ul>
                  )}
                </Section>
                <footer className="border-t border-line pt-3 text-[11px] text-subtle">{report.disclaimer} Provenance: dataset {report.provenance.dataset}, run {report.provenance.analysisRun}, {report.provenance.explanationMethod}.</footer>
              </article>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

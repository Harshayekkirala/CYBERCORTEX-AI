import { useState } from 'react';
import { CheckCircle2, Database, FileUp, Loader2, Play, RefreshCw, Trash2, Wand2 } from 'lucide-react';
import { useQuery } from '@tanstack/react-query';
import type { Dataset, ImportJob } from '@/types';
import { useDatasetMutations, useDatasets, useImports } from '@/hooks/useApi';
import { api } from '@/services';
import { Card } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Select } from '@/components/ui/Form';
import { KeyValue, PageHeader } from '@/components/ui/Misc';
import { Badge, StatusBadge } from '@/components/ui/Badge';
import { Drawer } from '@/components/ui/Drawer';
import { EmptyState, ErrorState, LoadingBlock } from '@/components/ui/States';
import { formatDateTime } from '@/utils/format';
import { cn } from '@/utils/cn';

const CIC_FILES = [
  'Bruteforce-Tuesday-WorkingHours.pcap_ISCX.csv',
  'DoS-Wednesday-WorkingHours.pcap_ISCX.csv',
  'WebAttacks-Thursday-WorkingHours-Morning.pcap_ISCX.csv',
  'Infiltration-Thursday-WorkingHours-Afternoon.pcap_ISCX.csv',
  'Botnet-Friday-WorkingHours-Morning.pcap_ISCX.csv',
  'Portscan-Friday-WorkingHours-Afternoon.pcap_ISCX.csv',
  'DDoS-Friday-WorkingHours-Afternoon.pcap_ISCX.csv',
];
const SOURCE_TYPES = ['authentication', 'network', 'endpoint', 'application', 'database'];
const EXAMPLE_MAPPING = JSON.stringify(
  { timestamp: 'time', timestamp_format: 'auto', source_type: 'network', event_type_value: 'flow', source_ip: 'src', destination_ip: 'dst', user_id: 'user', host_id: 'host', label_column: 'label' },
  null,
  2,
);

function err(e: unknown) {
  return e ? <p className="mt-2 text-xs text-red-300" role="alert">{(e as Error).message}</p> : null;
}

export default function DataSources() {
  const datasets = useDatasets();
  const imports = useImports();
  const mut = useDatasetMutations();
  const [seed, setSeed] = useState(7);
  const [cicFile, setCicFile] = useState(CIC_FILES[5]);
  const [cicRows, setCicRows] = useState(60000);
  const [file, setFile] = useState<File | null>(null);
  const [uploadId, setUploadId] = useState('upload-1');
  const [format, setFormat] = useState('csv');
  const [mapping, setMapping] = useState(EXAMPLE_MAPPING);
  const [jobId, setJobId] = useState<string | null>(null);
  const job = useQuery({ queryKey: ['import-job', jobId], queryFn: () => api.importJob(jobId!), enabled: !!jobId });
  const active = datasets.data?.active;
  const busy = Object.values(mut).some((m) => m.isPending);

  const upload = () => {
    if (!file) return;
    const fd = new FormData();
    fd.append('file', file);
    fd.append('dataset_id', uploadId);
    fd.append('file_format', format);
    fd.append('mapping', mapping);
    fd.append('analyze', 'true');
    mut.upload.mutate(fd, { onSuccess: (r) => setJobId(r.job.id) });
  };

  return (
    <div>
      <PageHeader icon={Database} title="Data Sources & Imports" description="Datasets, provenance, import jobs and rejected rows. Synthetic demonstration data and public evaluation datasets are kept separate and are never joined." />

      <Card title="Datasets" subtitle="The active dataset drives every investigation page" bodyClassName="p-3">
        {datasets.isLoading ? (
          <LoadingBlock rows={4} />
        ) : datasets.isError ? (
          <ErrorState error={datasets.error} onRetry={() => datasets.refetch()} />
        ) : !datasets.data?.items.length ? (
          <EmptyState title="No datasets yet" hint="Generate the synthetic demonstration dataset below." />
        ) : (
          <div className="grid gap-3 lg:grid-cols-2">
            {datasets.data.items.map((d) => (
              <DatasetCard key={d.id} d={d} active={d.id === active} busy={busy} onActivate={() => mut.setActive.mutate(d.id)} onAnalyze={() => mut.analyze.mutate(d.id)} onDelete={() => window.confirm(`Delete dataset ${d.id} and everything derived from it?`) && mut.remove.mutate(d.id)} />
            ))}
          </div>
        )}
        {err(mut.setActive.error || mut.analyze.error || mut.remove.error)}
      </Card>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card title="Synthetic healthcare dataset" subtitle="Reproducible generator (seeded): linked auth, network, endpoint, application and database logs + separate ground truth">
          <label className="block text-sm">
            <span className="label mb-1 block">Seed</span>
            <input type="number" className="input" value={seed} min={0} onChange={(e) => setSeed(Number(e.target.value))} />
          </label>
          <p className="mt-2 text-[11px] text-subtle">Demo seed 7 · development seeds 101–103 (rule tuning) · held-out seeds 201–205 (evaluation only).</p>
          <Button className="mt-3" variant="primary" icon={mut.createSynthetic.isPending ? <Loader2 size={15} className="animate-spin" /> : <Wand2 size={15} />} disabled={busy} onClick={() => mut.createSynthetic.mutate({ seed, days: 7 })}>
            Generate, import &amp; analyse
          </Button>
          {mut.createSynthetic.isSuccess && <p className="mt-2 text-xs text-emerald-300">Dataset {mut.createSynthetic.data.dataset.id}: {mut.createSynthetic.data.dataset.events.toLocaleString()} events imported and analysed.</p>}
          {err(mut.createSynthetic.error)}
        </Card>

        <Card title="Public datasets" subtitle="Downloaded from Kaggle into data/raw (see backend README for licence and citation)">
          <p className="label mb-1">CIC-IDS2017 (network flows)</p>
          <Select label="CIC-IDS2017 day file" value={cicFile} onChange={(e) => setCicFile(e.target.value)}>
            {CIC_FILES.map((f) => <option key={f} value={f}>{f.replace('.pcap_ISCX.csv', '')}</option>)}
          </Select>
          <label className="mt-2 block text-sm">
            <span className="label mb-1 block">Max rows (bounded import)</span>
            <input type="number" className="input" value={cicRows} min={1000} max={1000000} step={10000} onChange={(e) => setCicRows(Number(e.target.value))} />
          </label>
          <Button className="mt-3" icon={mut.loadCic.isPending ? <Loader2 size={15} className="animate-spin" /> : <Play size={15} />} disabled={busy} onClick={() => mut.loadCic.mutate({ files: [cicFile], maxRows: cicRows })}>
            Import &amp; analyse
          </Button>
          {err(mut.loadCic.error)}
          <p className="label mb-1 mt-5">MSCAD</p>
          <p className="text-xs text-subtle">No timestamps, IPs or ports in MSCAD.csv: registered for classification evaluation only (not loaded as events).</p>
          <Button className="mt-2" icon={<CheckCircle2 size={15} />} disabled={busy} onClick={() => mut.loadMscad.mutate()}>
            Register MSCAD
          </Button>
          {err(mut.loadMscad.error)}
        </Card>

        <Card title="Upload CSV / JSON" subtitle="Column mapping onto the canonical schema; missing fields stay empty">
          <input type="file" accept=".csv,.json,.jsonl" onChange={(e) => setFile(e.target.files?.[0] ?? null)} className="text-xs text-muted file:mr-2 file:rounded-md file:border file:border-line file:bg-card-2 file:px-2 file:py-1 file:text-fg" />
          <div className="mt-2 grid grid-cols-2 gap-2">
            <label className="text-sm">
              <span className="label mb-1 block">Dataset ID</span>
              <input className="input" value={uploadId} onChange={(e) => setUploadId(e.target.value)} />
            </label>
            <Select label="Format" value={format} onChange={(e) => setFormat(e.target.value)}>
              <option value="csv">CSV</option>
              <option value="jsonl">JSON lines</option>
              <option value="json">JSON array</option>
            </Select>
          </div>
          <label className="mt-2 block text-sm">
            <span className="label mb-1 block">Column mapping (JSON) · source_type ∈ {SOURCE_TYPES.join(', ')}</span>
            <textarea className="input min-h-36 font-mono text-[11px]" value={mapping} onChange={(e) => setMapping(e.target.value)} spellCheck={false} />
          </label>
          <Button className="mt-2" variant="primary" icon={mut.upload.isPending ? <Loader2 size={15} className="animate-spin" /> : <FileUp size={15} />} disabled={busy || !file} onClick={upload}>
            Upload &amp; import
          </Button>
          <p className="mt-1 text-[11px] text-subtle">label_column (optional) is moved to the evaluation store and never reaches detectors. Max upload size is set on the backend.</p>
          {err(mut.upload.error)}
        </Card>
      </div>

      <Card className="mt-4" title="Import jobs" subtitle="Click a job for its summary and rejected rows" bodyClassName="p-2 sm:p-3">
        {imports.isLoading ? (
          <LoadingBlock rows={5} />
        ) : imports.isError ? (
          <ErrorState error={imports.error} onRetry={() => imports.refetch()} />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-sm">
              <thead>
                <tr className="border-b border-line text-left">
                  {['Job', 'Dataset', 'File', 'Adapter', 'Rows', 'Accepted', 'Rejected', 'Duplicates', 'Finished'].map((h) => <th key={h} className="label px-3 py-2">{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {(imports.data ?? []).map((j) => (
                  <tr key={j.id} tabIndex={0} onClick={() => setJobId(j.id)} onKeyDown={(e) => e.key === 'Enter' && setJobId(j.id)} className="cursor-pointer border-b border-line/60 hover:bg-card-2">
                    <td className="px-3 py-2 font-mono text-xs text-accent">{j.id}</td>
                    <td className="px-3 py-2 text-xs">{j.datasetId}</td>
                    <td className="px-3 py-2 text-xs text-fg">{j.filename}</td>
                    <td className="px-3 py-2 font-mono text-[11px] text-muted">{j.adapter}</td>
                    <td className="px-3 py-2 font-mono text-xs">{j.totalRows.toLocaleString()}</td>
                    <td className="px-3 py-2 font-mono text-xs text-emerald-300">{j.accepted.toLocaleString()}</td>
                    <td className={cn('px-3 py-2 font-mono text-xs', j.rejected ? 'text-red-300' : 'text-subtle')}>{j.rejected}</td>
                    <td className="px-3 py-2 font-mono text-xs">{j.duplicates}</td>
                    <td className="px-3 py-2 font-mono text-[11px] text-subtle">{j.finishedAt ? formatDateTime(j.finishedAt) : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <JobDrawer job={job.data} loading={job.isLoading} open={!!jobId} onClose={() => setJobId(null)} />
    </div>
  );
}

function DatasetCard({ d, active, busy, onActivate, onAnalyze, onDelete }: { d: Dataset; active: boolean; busy: boolean; onActivate: () => void; onAnalyze: () => void; onDelete: () => void }) {
  const eventStore = d.capabilities.event_store !== false;
  return (
    <div className={cn('rounded-xl border p-4', active ? 'border-accent/60 bg-accent/5' : 'border-line')}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="font-medium text-fg">{d.name}</p>
          <p className="font-mono text-xs text-subtle">{d.id}</p>
        </div>
        <span className="flex flex-wrap gap-1.5">
          {active && <Badge tone="accent">Active</Badge>}
          <Badge tone={d.kind === 'synthetic' ? 'warn' : 'neutral'}>{d.kind}</Badge>
          <StatusBadge status={d.status} />
        </span>
      </div>
      <p className="mt-2 text-xs text-muted">{d.description}</p>
      <div className="mt-3">
        <KeyValue
          items={[
            ['Events', d.events.toLocaleString()],
            ['Alerts / incidents', `${d.alerts} / ${d.incidents} (+${d.suppressedIncidents} suppressed)`],
            ['Time range', d.timeRange[0] ? `${formatDateTime(d.timeRange[0])} → ${formatDateTime(d.timeRange[1]!)}` : '—'],
            ['Version', d.version ?? '—'],
            ['Licence', d.license ?? '—'],
            ['Source', d.sourceUrl ? <a className="text-accent hover:underline" href={d.sourceUrl} target="_blank" rel="noreferrer">{d.sourceUrl}</a> : 'generated locally'],
          ]}
        />
      </div>
      {d.citation && <p className="mt-2 text-[11px] text-subtle">Citation: {d.citation}</p>}
      {d.notes.length > 0 && (
        <ul className="mt-2 list-inside list-disc space-y-0.5 text-[11px] text-subtle">
          {d.notes.map((n) => <li key={n}>{n}</li>)}
        </ul>
      )}
      <details className="mt-2 text-[11px] text-subtle">
        <summary className="cursor-pointer">File SHA-256 ({Object.keys(d.fileHashes).length})</summary>
        <ul className="mt-1 space-y-0.5 font-mono">
          {Object.entries(d.fileHashes).map(([f, h]) => <li key={f} className="break-all">{f}: {h}</li>)}
        </ul>
      </details>
      <div className="mt-3 flex flex-wrap gap-2">
        <Button size="sm" variant={active ? 'secondary' : 'primary'} disabled={busy || active || !eventStore} onClick={onActivate} title={!eventStore ? 'Classification-only dataset (no events)' : undefined}>
          {active ? 'Active' : 'Set active'}
        </Button>
        <Button size="sm" icon={<RefreshCw size={13} />} disabled={busy || !eventStore} onClick={onAnalyze}>
          Re-run analysis
        </Button>
        <Button size="sm" variant="ghost" icon={<Trash2 size={13} />} disabled={busy} onClick={onDelete}>
          Delete
        </Button>
      </div>
    </div>
  );
}

function JobDrawer({ job, loading, open, onClose }: { job?: ImportJob; loading: boolean; open: boolean; onClose: () => void }) {
  return (
    <Drawer open={open} onClose={onClose} title={job ? `${job.id} · ${job.filename}` : 'Import job'} subtitle={job && `${job.adapter} · sha256 ${job.fileSha256.slice(0, 16)}…`}>
      {loading || !job ? (
        <LoadingBlock rows={6} />
      ) : (
        <div className="space-y-4 text-sm">
          <KeyValue
            items={[
              ['Rows read', job.totalRows.toLocaleString()],
              ['Accepted', job.accepted.toLocaleString()],
              ['Rejected', job.rejected.toLocaleString()],
              ['Duplicates dropped', job.duplicates.toLocaleString()],
              ['Time range', job.summary.time_range?.[0] ? `${formatDateTime(job.summary.time_range[0])} → ${formatDateTime(job.summary.time_range[1]!)}` : '—'],
              ['Labels moved to evaluation store', job.summary.labels_moved_to_evaluation_store ? 'yes' : 'no label column'],
            ]}
          />
          <div>
            <p className="label mb-1">Missing values (kept empty, never filled)</p>
            <p className="font-mono text-xs text-muted">{Object.entries(job.summary.missing_fields ?? {}).map(([k, v]) => `${k}: ${v.toLocaleString()}`).join(' · ') || 'none'}</p>
          </div>
          <div>
            <p className="label mb-1">Event types</p>
            <p className="font-mono text-xs text-muted">{Object.entries(job.summary.event_types ?? {}).slice(0, 20).map(([k, v]) => `${k}: ${v}`).join(' · ')}</p>
          </div>
          <div>
            <p className="label mb-1">Rejected rows {job.rejectedRows && `(${job.rejectedRows.length} shown)`}</p>
            {!job.rejectedRows?.length ? (
              <p className="text-xs text-subtle">None.</p>
            ) : (
              <ul className="space-y-2">
                {job.rejectedRows.map((r) => (
                  <li key={r.row} className="rounded-lg border border-line bg-base p-2 text-xs">
                    <p className="text-red-300">Row {r.row}: {r.reason}</p>
                    <p className="mt-1 break-all font-mono text-[10px] text-subtle">{r.raw.slice(0, 300)}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </Drawer>
  );
}

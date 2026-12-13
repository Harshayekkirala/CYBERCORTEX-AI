import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Globe2, PlugZap } from 'lucide-react';
import type { IndicatorType, ThreatIndicator } from '@/types';
import { useQueryClient } from '@tanstack/react-query';
import { useIncidents, useIntel, useMitre, useTechnique } from '@/hooks/useApi';
import { api } from '@/services';
import { useDebounce } from '@/hooks/useDebounce';
import { Card } from '@/components/ui/Card';
import { DataTable } from '@/components/ui/DataTable';
import { Drawer } from '@/components/ui/Drawer';
import { SearchInput, Select } from '@/components/ui/Form';
import { DemoNotice, KeyValue, PageHeader, ProgressBar } from '@/components/ui/Misc';
import { Badge, MitreTag, SeverityBadge, StatusBadge } from '@/components/ui/Badge';
import { ErrorState, LoadingBlock } from '@/components/ui/States';
import { Segmented } from '@/components/ui/Tabs';
import { CategoryBarChart } from '@/components/charts/Charts';
import { formatDateTime } from '@/utils/format';
import { API_BASE_URL } from '@/services/api';

const TYPES: (IndicatorType | 'All')[] = ['All', 'IP', 'Domain', 'File Hash', 'URL', 'Email'];

export default function ThreatIntelligence() {
  const intel = useIntel();
  const incidents = useIncidents();
  const mitre = useMitre();
  const getTechnique = useTechnique();
  const qc = useQueryClient();
  const [importMsg, setImportMsg] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);
  const onImport = async (file: File) => {
    setImporting(true);
    setImportMsg(null);
    try {
      const fd = new FormData();
      fd.append('file', file);
      const r = await api.importIntel(fd, `Imported: ${file.name}`);
      setImportMsg(`Imported ${r.imported} indicator(s) as ${r.feedVersion}.${r.errors.length ? ` ${r.errors.length} row(s) rejected: ${r.errors.slice(0, 3).join('; ')}` : ''} ${r.note}`);
      qc.invalidateQueries({ queryKey: ['intel'] });
    } catch (e) {
      setImportMsg((e as Error).message);
    } finally {
      setImporting(false);
    }
  };
  const [params] = useSearchParams();
  const [q, setQ] = useState(params.get('q') ?? '');
  const query = useDebounce(q);
  const [type, setType] = useState<IndicatorType | 'All'>('All');
  const [source, setSource] = useState('all');
  const [minConf, setMinConf] = useState(0);
  const [open, setOpen] = useState<ThreatIndicator | null>(null);
  const [technique, setTechnique] = useState<string | null>(null);

  useEffect(() => {
    const p = params.get('q');
    if (p) setQ(p);
  }, [params]);

  const list = intel.data ?? [];
  const INTEL_SOURCES = useMemo(() => [...new Set(list.map((i) => i.source))], [list]);
  const rows = useMemo(() => {
    const s = query.trim().toLowerCase();
    return list.filter(
      (i) =>
        (type === 'All' || i.type === type) &&
        (source === 'all' || i.source === source) &&
        i.confidence >= minConf &&
        (!technique || i.mitre.includes(technique)) &&
        (!s || [i.id, i.value, i.description, ...i.tags, ...i.mitre, ...i.relatedIncidents].some((f) => f.toLowerCase().includes(s))),
    );
  }, [list, type, source, minConf, query, technique]);

  const techniqueStats = useMemo(
    () =>
      (mitre.data?.techniques ?? []).map((t) => ({
        t,
        indicators: list.filter((i) => i.mitre.includes(t.id)).length,
        incidents: (incidents.data ?? []).filter((i) => i.mitre.includes(t.id)).length,
      }))
        .filter((x) => x.indicators || x.incidents)
        .sort((a, b) => b.indicators + b.incidents - (a.indicators + a.incidents)),
    [list, incidents.data, mitre.data],
  );

  return (
    <div>
      <PageHeader icon={Globe2} title="Threat Intelligence" description="Indicators of compromise, their provenance and links to incidents and ATT&CK techniques." />
      <DemoNotice>The bundled feed (“CyberCortex Demonstration Feed”, version demo-1.0) contains DEMONSTRATION indicators only: documentation IP ranges and .example domains authored for the synthetic dataset. Imported indicator files are labelled with their own source and version. Matches never establish attribution.</DemoNotice>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Indicators by type">
          <CategoryBarChart data={TYPES.slice(1).map((t) => ({ name: t, value: list.filter((i) => i.type === t).length }))} height={200} />
        </Card>
        <Card title="Indicators by source" subtitle="Intelligence provenance">
          <ul className="space-y-3">
            {INTEL_SOURCES.map((s) => {
              const n = list.filter((i) => i.source === s).length;
              return (
                <li key={s}>
                  <div className="mb-1 flex justify-between text-sm">
                    <span className="text-muted">{s}</span>
                    <span className="font-mono text-fg">{n}</span>
                  </div>
                  <ProgressBar value={n} max={Math.max(1, list.length)} label={s} />
                </li>
              );
            })}
          </ul>
        </Card>
        <Card title="Feed integrations" subtitle="Prepared API layer for external intelligence" action={<PlugZap size={15} className="text-accent" />}>
          <ul className="space-y-2 text-sm">
            {['STIX/TAXII 2.1 collection', 'Commercial reputation API', 'Internal sandbox verdicts', 'MISP instance'].map((f) => (
              <li key={f} className="flex items-center justify-between gap-2">
                <span className="text-muted">{f}</span>
                <Badge tone="neutral">Not connected</Badge>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-xs text-subtle">
            Reads <span className="font-mono">GET {API_BASE_URL}/api/threat-intelligence</span>. No live feed service is required; external feeds should be proxied by the backend and no API keys are stored in the frontend.
          </p>
          <label className="mt-3 block text-xs">
            <span className="label mb-1 block">Import indicator file (CSV: type,value,severity,confidence,tags,description · or JSON)</span>
            <input type="file" accept=".csv,.json" disabled={importing} onChange={(e) => e.target.files?.[0] && onImport(e.target.files[0])} className="text-xs text-muted file:mr-2 file:rounded-md file:border file:border-line file:bg-card-2 file:px-2 file:py-1 file:text-fg" />
          </label>
          {importMsg && <p className="mt-2 text-xs text-muted" role="status">{importMsg}</p>}
        </Card>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-[1fr_340px]">
        <Card bodyClassName="p-2 sm:p-3">
          <div className="mb-3 flex flex-wrap items-center gap-3 px-1">
            <SearchInput value={q} onChange={setQ} placeholder="Search value, tag, technique, incident…" className="w-full sm:w-72" />
            <Segmented label="Indicator type" options={TYPES.map((t) => ({ id: t, label: t }))} value={type} onChange={setType} />
            <Select label="Source" value={source} onChange={(e) => setSource(e.target.value)} className="w-56">
              <option value="all">All sources</option>
              {INTEL_SOURCES.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </Select>
            <Select label="Minimum confidence" value={minConf} onChange={(e) => setMinConf(Number(e.target.value))} className="w-40">
              {[0, 50, 70, 85].map((c) => (
                <option key={c} value={c}>
                  {c ? `Confidence ≥ ${c}%` : 'Any confidence'}
                </option>
              ))}
            </Select>
            {technique && (
              <button onClick={() => setTechnique(null)} className="text-xs text-accent hover:underline">
                Clear technique filter ({technique}) ×
              </button>
            )}
          </div>
          {intel.isLoading ? (
            <LoadingBlock rows={8} />
          ) : intel.isError ? (
            <ErrorState error={intel.error} onRetry={() => intel.refetch()} />
          ) : (
            <DataTable
              rows={rows}
              rowKey={(i) => i.id}
              onRowClick={setOpen}
              initialSort={{ key: 'confidence', dir: 'desc' }}
              columns={[
                { key: 'type', header: 'Type', render: (i) => <Badge tone="neutral">{i.type}</Badge> },
                { key: 'value', header: 'Indicator', render: (i) => <span className="block max-w-[260px] truncate font-mono text-xs text-fg" title={i.value}>{i.value}</span> },
                { key: 'severity', header: 'Severity', render: (i) => <SeverityBadge severity={i.severity} />, hideBelow: 'sm' },
                { key: 'confidence', header: 'Confidence', render: (i) => <span className="flex items-center gap-2"><span className="w-14"><ProgressBar value={i.confidence} label="Confidence" /></span><span className="font-mono text-xs">{i.confidence}%</span></span> },
                { key: 'source', header: 'Source', hideBelow: 'lg', render: (i) => <span className="text-xs">{i.source}</span> },
                { key: 'relatedIncidents', header: 'Incidents', sortable: false, hideBelow: 'md', render: (i) => <span className="font-mono text-xs text-accent">{i.relatedIncidents.join(', ') || '—'}</span> },
                { key: 'source', header: 'Feed', hideBelow: 'xl', render: (i) => <span className="text-xs">{i.feedVersion}{i.demo ? ' · demo' : ''}</span> },
              ]}
            />
          )}
        </Card>

        <Card title="MITRE ATT&CK techniques" subtitle="Click to filter indicators">
          <ul className="max-h-[520px] space-y-1 overflow-y-auto">
            {techniqueStats.map(({ t, indicators, incidents: n }) => (
              <li key={t.id}>
                <button onClick={() => setTechnique(technique === t.id ? null : t.id)} className={`w-full rounded-lg px-2.5 py-2 text-left hover:bg-card-2 ${technique === t.id ? 'bg-accent/10' : ''}`}>
                  <span className="flex items-center justify-between gap-2">
                    <span className="flex min-w-0 items-center gap-2">
                      <MitreTag id={t.id} />
                      <span className="truncate text-xs text-fg">{t.name}</span>
                    </span>
                    <span className="shrink-0 font-mono text-[11px] text-subtle">
                      {indicators} IOC · {n} INC
                    </span>
                  </span>
                  <span className="mt-0.5 block text-[11px] text-subtle">{t.tactic}</span>
                </button>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <Drawer open={!!open} onClose={() => setOpen(null)} title={open?.value ?? ''} subtitle={open && <span className="flex items-center gap-2">{open.id} · {open.type} <SeverityBadge severity={open.severity} /></span>}>
        {open && (
          <div className="space-y-5">
            <p className="text-sm text-muted">{open.description}</p>
            <KeyValue
              items={[
                ['Confidence', `${open.confidence}%`],
                ['Intelligence source', <Badge tone="warn">{open.source}</Badge>],
                ['Feed version', `${open.feedVersion ?? '—'}${open.demo ? ' (demonstration indicator)' : ''}`],
                ['Last seen', open.lastSeen ? formatDateTime(open.lastSeen) : 'Not recorded by the feed'],
                ['Tags', open.tags.join(', ')],
              ]}
            />
            <section>
              <p className="label mb-2">Linked incidents</p>
              {open.relatedIncidents.length === 0 ? (
                <p className="text-sm text-subtle">No internal sightings linked to incidents.</p>
              ) : (
                <ul className="space-y-2">
                  {open.relatedIncidents.map((id) => {
                    const inc = incidents.data?.find((i) => i.id === id);
                    return (
                      <li key={id}>
                        <Link to={`/incidents/${id}`} className="block rounded-lg border border-line p-3 hover:border-accent/50">
                          <span className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs text-accent">{id}</span>
                            {inc && <StatusBadge status={inc.status} />}
                          </span>
                          <span className="mt-1 block text-sm text-fg">{inc?.title}</span>
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>
            <section>
              <p className="label mb-2">MITRE ATT&CK</p>
              <ul className="space-y-2">
                {open.mitre.map((m) => {
                  const t = getTechnique(m);
                  return (
                    <li key={m} className="rounded-lg border border-line p-3">
                      <p className="flex items-center gap-2 text-sm">
                        <MitreTag id={m} /> {t.name}
                      </p>
                      <p className="mt-1 text-xs text-subtle">
                        {t.tactic} — {t.description}
                      </p>
                    </li>
                  );
                })}
              </ul>
            </section>
          </div>
        )}
      </Drawer>
    </div>
  );
}

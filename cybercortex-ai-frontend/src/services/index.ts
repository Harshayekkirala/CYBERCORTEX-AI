import type {
  Agent,
  AnalyticsSummary,
  AnalystNote,
  AttackPath,
  CaseStudy,
  DashboardOverview,
  Dataset,
  EvaluationRunDetail,
  EvaluationRunMeta,
  EventDetail,
  Explanation,
  GraphElementDetail,
  ImportJob,
  Incident,
  IncidentPatch,
  IncidentSummary,
  InvestigationRunResult,
  KnowledgeGraph,
  LogSource,
  MitreCatalog,
  Paginated,
  ReportMeta,
  SearchResults,
  SecurityEvent,
  Severity,
  Threat,
  ThreatIndicator,
  TimeRange,
} from '@/types';
import { clean, del, get, http, patch, post, put } from './api';

export interface EventQuery {
  q?: string;
  severity?: Severity[];
  source?: LogSource[];
  correlation?: string[];
  range?: TimeRange | 'all';
  start?: string;
  end?: string;
  incident_id?: string;
  sort?: 'asc' | 'desc';
  page?: number;
  page_size?: number;
}

export const api = {
  // datasets & imports
  datasets: () => get<{ active: string | null; items: Dataset[] }>('/api/datasets'),
  setActive: (dataset_id: string) => put<{ active: string }>('/api/datasets/active', { dataset_id }),
  createSynthetic: (seed: number, days = 7) => post<{ dataset: Dataset; manifest: Record<string, unknown>; analysis: Record<string, unknown> | null }>('/api/datasets/synthetic', { seed, days }),
  deleteDataset: (id: string) => del<{ deleted: string }>(`/api/datasets/${id}`),
  upload: (form: FormData) => http.post<{ job: ImportJob; analysis: Record<string, unknown> | null }>('/api/datasets/upload', form, { headers: { 'Content-Type': 'multipart/form-data' } }).then((r) => r.data),
  loadCic: (files: string[], max_rows_per_file: number | null) => post<{ dataset: Dataset; analysis: Record<string, unknown> | null }>('/api/datasets/public/cicids2017', { files, max_rows_per_file }),
  loadMscad: () => post<{ dataset: Dataset }>('/api/datasets/public/mscad'),
  imports: (dataset_id?: string) => get<ImportJob[]>('/api/imports', clean({ dataset_id })),
  importJob: (id: string) => get<ImportJob>(`/api/imports/${id}`),
  runAnalysis: (dataset_id?: string, mode = 'full') => post<{ runId: string; stats: Record<string, unknown> }>('/api/analysis/run', undefined, clean({ dataset_id, mode })),
  // dashboard & analytics
  overview: () => get<DashboardOverview>('/api/dashboard/overview'),
  analytics: (range: TimeRange, sources?: LogSource[], severities?: Severity[]) => get<AnalyticsSummary>('/api/analytics/summary', clean({ range, sources, severities })),
  search: (q: string) => get<SearchResults>('/api/search', { q }),
  caseStudy: () => get<CaseStudy>('/api/case-study'),
  settingsInfo: () => get<Record<string, unknown>>('/api/settings/info'),
  ready: () => get<Record<string, unknown>>('/api/ready'),
  // events
  events: (q: EventQuery) => get<Paginated<SecurityEvent>>('/api/events', clean(q as Record<string, unknown>)),
  event: (id: string) => get<EventDetail>(`/api/events/${id}`),
  // alerts & incidents
  threats: () => get<Threat[]>('/api/threats'),
  incidents: () => get<IncidentSummary[]>('/api/incidents'),
  incident: (id: string) => get<Incident>(`/api/incidents/${id}`),
  patchIncident: (id: string, p: IncidentPatch) => patch<Incident>(`/api/incidents/${id}`, p),
  addNote: (id: string, text: string, author: string) => post<AnalystNote>(`/api/incidents/${id}/notes`, { text, author }),
  // agents
  agents: () => get<Agent[]>('/api/agents'),
  investigate: (incident_id: string) => post<InvestigationRunResult>('/api/agents/investigate', { incident_id }),
  // graph, paths, explanations
  graph: (p: { incident_id?: string; node_types?: string[]; rel_types?: string[]; start?: string; end?: string; limit?: number }) =>
    get<KnowledgeGraph>('/api/knowledge-graph', clean(p as Record<string, unknown>)),
  graphNode: (id: string) => get<GraphElementDetail>(`/api/knowledge-graph/nodes/${encodeURIComponent(id)}`),
  graphEdge: (id: string) => get<GraphElementDetail>(`/api/knowledge-graph/edges/${id}`),
  attackPath: (id: string) => get<AttackPath>(`/api/attack-paths/${id}`),
  explanation: (id: string, engine: 'template' | 'llm' = 'template') => get<Explanation>(`/api/explanations/${id}`, { engine }),
  review: (id: string, body: { reviewer: string; correctness: number; clarity: number; usefulness: number; comment: string }) => post<{ id: string }>(`/api/explanations/${id}/review`, body),
  reviews: () => get<{ count: number; means: Record<string, number | null>; items: { id: string; incidentId: string; reviewer: string; correctness: number; clarity: number; usefulness: number; comment: string; createdAt: string }[] }>('/api/explanations/reviews/all'),
  // intel
  intel: () => get<ThreatIndicator[]>('/api/threat-intelligence'),
  importIntel: (form: FormData, source: string) => http.post<{ imported: number; errors: string[]; feedVersion: string; note: string }>('/api/threat-intelligence/import', form, { params: { source }, headers: { 'Content-Type': 'multipart/form-data' } }).then((r) => r.data),
  mitre: () => get<MitreCatalog>('/api/mitre'),
  assets: () => get<{ datasetId: string; assets: { hostname: string; ip: string; kind: string; criticality: string; service: string; owner: string }[]; users: number; hasInventory: boolean }>('/api/assets'),
  // reports
  reports: () => get<ReportMeta[]>('/api/reports'),
  generateReport: (incident_id: string, author: string) => post<ReportMeta>('/api/reports/generate', { incident_id, author }),
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  report: (id: string) => get<ReportMeta & { content: any }>(`/api/reports/${id}`),
  // evaluation
  evaluationRuns: () => get<EvaluationRunMeta[]>('/api/evaluation/runs'),
  evaluationRun: (id: string) => get<EvaluationRunDetail>(`/api/evaluation/runs/${id}`),
  startEvaluation: (body: { kind: string; seeds?: number[]; files?: string[]; max_rows_per_file?: number | null }) => post<{ runId: string }>('/api/evaluation/run', body),
};

export { API_BASE_URL } from './api';

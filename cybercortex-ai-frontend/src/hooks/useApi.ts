import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import type { IncidentPatch, LogSource, MitreTechnique, Severity, TimeRange } from '@/types';
import { api, type EventQuery } from '@/services';
import { useAppStore } from '@/store/useAppStore';

export const qk = {
  overview: ['overview'] as const,
  analytics: (r: string, s?: string[], v?: string[]) => ['analytics', r, s ?? [], v ?? []] as const,
  events: (q: EventQuery) => ['events', q] as const,
  event: (id: string) => ['event', id] as const,
  threats: ['threats'] as const,
  intel: ['intel'] as const,
  mitre: ['mitre'] as const,
  incidents: ['incidents'] as const,
  incident: (id: string) => ['incident', id] as const,
  agents: ['agents'] as const,
  graph: (p: object) => ['graph', p] as const,
  attackPath: (id: string) => ['attack-path', id] as const,
  explanation: (id: string, e: string) => ['explanation', id, e] as const,
  reports: ['reports'] as const,
  datasets: ['datasets'] as const,
  imports: ['imports'] as const,
  evalRuns: ['evaluation-runs'] as const,
  caseStudy: ['case-study'] as const,
};

/** Everything derived from the active dataset; invalidated together when the dataset or analysis changes. */
const DATA_KEYS = ['overview', 'analytics', 'events', 'event', 'threats', 'intel', 'incidents', 'incident', 'agents', 'graph', 'attack-path', 'explanation', 'reports', 'case-study', 'datasets', 'imports'];

export function useInvalidateAll() {
  const qc = useQueryClient();
  return () => DATA_KEYS.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
}

export const useOverview = () => useQuery({ queryKey: qk.overview, queryFn: api.overview });
export const useAnalytics = (range: TimeRange, sources?: LogSource[], severities?: Severity[]) =>
  useQuery({ queryKey: qk.analytics(range, sources, severities), queryFn: () => api.analytics(range, sources, severities), placeholderData: keepPreviousData });
export const useEvents = (q: EventQuery, enabled = true) => useQuery({ queryKey: qk.events(q), queryFn: () => api.events(q), placeholderData: keepPreviousData, enabled });
export const useEvent = (id: string | null | undefined) => useQuery({ queryKey: qk.event(id ?? ''), queryFn: () => api.event(id!), enabled: !!id });
export const useThreats = () => useQuery({ queryKey: qk.threats, queryFn: api.threats });
export const useIntel = () => useQuery({ queryKey: qk.intel, queryFn: api.intel });
export const useMitre = () => useQuery({ queryKey: qk.mitre, queryFn: api.mitre, staleTime: Infinity });
export const useIncidents = () => useQuery({ queryKey: qk.incidents, queryFn: api.incidents });
export const useIncident = (id: string | undefined) => useQuery({ queryKey: qk.incident(id ?? ''), queryFn: () => api.incident(id!), enabled: !!id });
export const useAgents = () => useQuery({ queryKey: qk.agents, queryFn: api.agents });
export const useKnowledgeGraph = (p: { incident_id?: string; node_types?: string[]; rel_types?: string[]; start?: string; end?: string }) =>
  useQuery({ queryKey: qk.graph(p), queryFn: () => api.graph(p), placeholderData: keepPreviousData });
export const useAttackPath = (id: string) => useQuery({ queryKey: qk.attackPath(id), queryFn: () => api.attackPath(id), enabled: !!id });
export const useExplanation = (id: string, engine: 'template' | 'llm' = 'template') =>
  useQuery({ queryKey: qk.explanation(id, engine), queryFn: () => api.explanation(id, engine), enabled: !!id });
export const useReports = () => useQuery({ queryKey: qk.reports, queryFn: api.reports });
export const useDatasets = () => useQuery({ queryKey: qk.datasets, queryFn: api.datasets });
export const useImports = () => useQuery({ queryKey: qk.imports, queryFn: () => api.imports() });
export const useCaseStudy = () => useQuery({ queryKey: qk.caseStudy, queryFn: api.caseStudy, staleTime: 60_000 });
export const useEvaluationRuns = () =>
  useQuery({ queryKey: qk.evalRuns, queryFn: api.evaluationRuns, refetchInterval: (q) => (q.state.data?.some((r) => r.status === 'running') ? 3000 : false) });

/** Reference time of the active dataset (latest event), used instead of "now" for relative time ranges. */
export function useAnchor(): number {
  const o = useOverview();
  return o.data?.anchorTime ? new Date(o.data.anchorTime).getTime() : Date.now();
}

/** ATT&CK lookup backed by the versioned mapping file served by the API. */
export function useTechnique() {
  const m = useMitre();
  return (id: string): MitreTechnique =>
    m.data?.techniques.find((t) => t.id === id) ?? { id, name: m.isLoading ? 'Loading…' : 'Not in mapping file', tactic: 'Unknown', description: '' };
}

export function usePatchIncident() {
  const qc = useQueryClient();
  const author = useAppStore((s) => s.settings.analystName);
  return useMutation({
    mutationFn: ({ id, patch }: { id: string; patch: IncidentPatch }) => api.patchIncident(id, { ...patch, author }),
    onSuccess: (incident) => {
      qc.setQueryData(qk.incident(incident.id), incident);
      qc.invalidateQueries({ queryKey: qk.incidents });
      qc.invalidateQueries({ queryKey: qk.overview });
    },
  });
}

export function useAddNote() {
  const qc = useQueryClient();
  const author = useAppStore((s) => s.settings.analystName);
  return useMutation({
    mutationFn: ({ id, text }: { id: string; text: string }) => api.addNote(id, text, author),
    onSuccess: (n) => qc.invalidateQueries({ queryKey: qk.incident(n.incidentId) }),
  });
}

export function useGenerateReport() {
  const qc = useQueryClient();
  const author = useAppStore((s) => s.settings.analystName);
  return useMutation({ mutationFn: (incidentId: string) => api.generateReport(incidentId, author), onSuccess: () => qc.invalidateQueries({ queryKey: qk.reports }) });
}

export function useInvestigate() {
  const invalidate = useInvalidateAll();
  return useMutation({ mutationFn: (incidentId: string) => api.investigate(incidentId), onSuccess: invalidate });
}

export function useDatasetMutations() {
  const invalidate = useInvalidateAll();
  return {
    setActive: useMutation({ mutationFn: api.setActive, onSuccess: invalidate }),
    createSynthetic: useMutation({ mutationFn: ({ seed, days }: { seed: number; days: number }) => api.createSynthetic(seed, days), onSuccess: invalidate }),
    remove: useMutation({ mutationFn: api.deleteDataset, onSuccess: invalidate }),
    upload: useMutation({ mutationFn: api.upload, onSuccess: invalidate }),
    loadCic: useMutation({ mutationFn: ({ files, maxRows }: { files: string[]; maxRows: number | null }) => api.loadCic(files, maxRows), onSuccess: invalidate }),
    loadMscad: useMutation({ mutationFn: api.loadMscad, onSuccess: invalidate }),
    analyze: useMutation({ mutationFn: (datasetId?: string) => api.runAnalysis(datasetId), onSuccess: invalidate }),
  };
}

export function useStartEvaluation() {
  const qc = useQueryClient();
  return useMutation({ mutationFn: api.startEvaluation, onSuccess: () => qc.invalidateQueries({ queryKey: qk.evalRuns }) });
}

export function useReview() {
  return useMutation({ mutationFn: ({ id, body }: { id: string; body: { reviewer: string; correctness: number; clarity: number; usefulness: number; comment: string } }) => api.review(id, body) });
}

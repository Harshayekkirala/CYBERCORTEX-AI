export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';
export type LogSource = 'Authentication' | 'Network' | 'Endpoint' | 'Application' | 'Database';
export type CorrelationStatus = 'Correlated' | 'Pending' | 'Uncorrelated';
/** Escalated = part of an open incident; Suppressed = part of an incident explained by benign context; Informational = no rule fired. */
export type EventStatus = 'New' | 'Triaged' | 'Escalated' | 'Suppressed' | 'Informational';
export type IncidentStatus = 'New' | 'Investigating' | 'Contained' | 'Resolved' | 'Closed';
export type TimeRange = '24h' | '7d' | '30d';

export interface Paginated<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
}

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  description: string;
  url?: string | null;
}

/** Canonical event as listed by the backend. Missing values stay null; nothing is invented. */
export interface SecurityEvent {
  id: string;
  timestamp: string; // ISO-8601 UTC
  source: LogSource;
  eventType: string;
  rawEventType: string;
  severity: Severity;
  status: EventStatus;
  username: string | null;
  sourceIp: string | null;
  destinationIp: string | null;
  sourcePort?: number | null;
  destinationPort?: number | null;
  /** host_id, or a host resolved from the asset inventory (then deviceFromInventory = true) */
  device: string | null;
  deviceFromInventory?: boolean;
  description: string;
  correlation: CorrelationStatus;
  incidentId?: string | null;
  mitre?: string | null;
  alertIds?: string[];
  datasetId?: string;
  action?: string | null;
  outcome?: string | null;
  assetId?: string | null;
}

export interface EventDetail extends SecurityEvent {
  normalized: Record<string, unknown>;
  raw: Record<string, unknown> | null;
  rawNote: string;
  incidents: { id: string; title: string; severity: Severity; riskScore: number; eventCount: number; suppressed: boolean }[];
  alerts: { id: string; rule: string; name: string; severity: Severity }[];
}

export interface Threat {
  id: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: number; // rule confidence heuristic, 0-100
  riskScore: number | null; // risk of the incident the alert belongs to
  affectedSystems: string[];
  detectedAt: string;
  mitre: string[];
  evidence: { eventId: string; summary: string }[];
  evidenceCount: number;
  status: 'Active' | 'Escalated' | 'Mitigated' | 'Suppressed' | 'False Positive';
  incidentId?: string | null;
  description: string;
  detector: string;
  suppressionReason?: string | null;
}

export interface TimelineEntry {
  time: string;
  title: string;
  detail: string;
  kind: 'event' | 'evidence' | 'detection' | 'agent' | 'analyst' | 'response';
  eventId?: string;
}

export interface Evidence {
  id: string;
  title: string;
  detail: string;
  eventId?: string | null;
  type: 'Log' | 'Process' | 'Network Flow' | 'Authentication' | 'File' | 'Intel Match';
  /** share of total suspicious-finding confidence (heuristic, not a model attribution) */
  weight: number;
  eventCount?: number;
  agent?: string;
}

export interface RelatedEntity {
  type: 'User' | 'Device' | 'IP' | 'Asset' | 'Domain' | 'File Hash' | string;
  value: string;
  role: string;
}

export type AgentId = 'triage' | 'identity' | 'network' | 'endpoint' | 'intel' | 'investigation';

export interface AgentFinding {
  findingId: string;
  agentId: AgentId;
  agentName: string;
  findingType: string;
  finding: string;
  summary: string;
  confidence: number;
  confidenceBasis: string;
  evidenceRefs: string[];
  affectedEntities: string[];
  method: string;
  limitations: string[];
  attackMappings: { technique: string; justification: string }[];
  kind: 'suspicious' | 'benign_context' | 'informational';
}

export interface Recommendation {
  priority: 'Immediate' | 'Short-term' | 'Long-term';
  action: string;
  rationale: string;
}

export interface RiskFactor {
  name: string;
  score: number; // 0-10
  detail: string;
  weight?: number | null;
}

export interface IncidentSummary {
  id: string;
  title: string;
  category: string;
  severity: Severity;
  status: IncidentStatus;
  riskScore: number;
  confidence: number;
  priority: string;
  primaryAsset: string | null;
  affectedAssets: string[];
  assignee: string;
  detectedAt: string;
  updatedAt: string;
  firstSeen: string;
  lastSeen: string;
  mitre: string[];
  eventCount: number;
  supportingEventCount: number;
  alertCount: number;
  suppressed: boolean;
  suppressionReason: string | null;
  datasetId: string;
}

export interface Incident extends IncidentSummary {
  description: string;
  eventIds: string[];
  supportingEventIds: string[];
  timeline: TimelineEntry[];
  evidence: Evidence[];
  entities: RelatedEntity[];
  agentFindings: AgentFinding[];
  recommendations: Recommendation[];
  riskFactors: RiskFactor[];
  whyFlagged: string[];
  uncertainty: string[];
  correlationBasis: { rule: string; key?: string; gap_minutes?: number; description?: string; detail?: string }[];
  scoring: Record<string, unknown>;
  missingEvidence: string[];
  agentNotes: { agent: string; text: string; refs: string[] }[];
  notes: AnalystNote[];
}

export interface IncidentPatch {
  status?: IncidentStatus;
  assignee?: string;
  author?: string;
}

export interface AnalystNote {
  id: string;
  incidentId: string;
  author: string;
  text: string;
  createdAt: string;
}

export type AgentStatus = 'Active' | 'Processing' | 'Idle' | 'Offline';

export interface AgentExecution {
  id: string;
  incidentId: string;
  startedAt: string;
  durationMs: number;
  summary: string;
  evidenceRefs: string[];
  findings: string[];
  outcome: 'Completed' | 'Escalated' | 'No Findings' | 'Failed';
  inputs?: Record<string, unknown>;
  error?: string | null;
}

export interface Agent {
  id: AgentId;
  name: string;
  role: string;
  description: string;
  status: AgentStatus;
  assignedIncident?: string | null;
  currentTask: string;
  lastExecution: string | null;
  findingsCount: number;
  capabilities: string[];
  dataSources: LogSource[];
  executions: AgentExecution[];
}

export interface AgentRunRecord {
  id: string;
  agentId: AgentId;
  agentName: string;
  status: string;
  startedAt: string;
  durationMs: number;
  inputs: Record<string, unknown>;
  outputs: { finding_ids?: string[]; finding_types?: string[]; suspicious?: number; benign_context?: number };
  error: string | null;
}

export interface InvestigationRunResult {
  run_id: string;
  incident_id: string;
  mode: 'backend';
  stats: Record<string, unknown>;
  notes: { agent: AgentId; text: string; refs: string[] }[];
  runs: AgentRunRecord[];
}

export type GraphNodeType = 'User' | 'Device' | 'IP' | 'Event' | 'Alert' | 'Finding' | 'Incident' | 'Asset' | 'Technique';

export interface GraphNode {
  id: string;
  label: string;
  type: GraphNodeType;
  incidentIds: string[];
  meta: Record<string, string>;
  firstSeen?: string | null;
  lastSeen?: string | null;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  relType?: string;
  basis?: 'observed' | 'enriched' | 'inferred' | 'inventory' | 'rule' | 'agent';
  method?: string;
  evidenceCount?: number;
  evidence?: string[];
  firstSeen?: string | null;
  lastSeen?: string | null;
  provenance?: Record<string, string>;
}

export interface KnowledgeGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated?: boolean;
  limit?: number;
  relTypes?: string[];
}

export interface GraphElementDetail {
  id: string;
  type?: GraphNodeType;
  label?: string;
  meta?: Record<string, unknown>;
  relType?: string;
  basis?: string;
  method?: string;
  source?: string;
  target?: string;
  evidenceCount?: number;
  provenance?: Record<string, string>;
  edges?: { id: string; source: string; target: string; relType: string; basis: string; method: string; evidenceCount: number }[];
  supportingEvents: SecurityEvent[];
}

export interface AttackStage {
  id: string;
  order?: number;
  tactic: string;
  label: string;
  mitre: string[];
  timestamp?: string;
  end?: string;
  assets: string[];
  entities?: { users: string[]; hosts: string[]; ips: string[] };
  risk: Severity;
  evidence: string[];
  evidenceCount?: number;
  observed: boolean;
  basis?: 'observed';
  description: string;
  confidenceBasis?: string;
  missingEvidence?: string[];
}

export interface StageTransition {
  from: string;
  to: string;
  basis: 'observed' | 'inferred';
  gap_minutes: number;
  reasoning: string;
}

export interface StagePrediction {
  tactic: string;
  technique: string;
  likelihood: 'Likely' | 'Possible' | 'Less likely';
  rationale: string;
  watchFor: string[];
  targets?: string[];
  ruleId?: string;
  basis?: string;
}

export interface AttackPath {
  incidentId: string;
  title: string;
  stages: AttackStage[];
  transitions?: StageTransition[];
  predictions: StagePrediction[];
  pathEdges?: [string, string][];
  limitations?: string[];
  note?: string;
}

export type IndicatorType = 'IP' | 'Domain' | 'File Hash' | 'URL' | 'Email';

export interface ThreatIndicator {
  id: string;
  type: IndicatorType;
  value: string;
  confidence: number;
  severity: Severity;
  source: string;
  feedVersion?: string;
  demo?: boolean;
  firstSeen: string | null;
  lastSeen: string | null;
  tags: string[];
  mitre: string[];
  relatedIncidents: string[];
  description: string;
}

export interface Explanation {
  incidentId: string;
  summary: string;
  whyFlagged: string[];
  contributions: { factor: string; weight: number; eventId?: string | null; detail: string; agent?: string }[];
  riskFactors: RiskFactor[];
  riskScore: number;
  confidence: number;
  uncertainty: string[];
  techniques: MitreTechnique[];
  recommendations: Recommendation[];
  method: string;
  observations?: { text: string; event_ids: string[] }[];
  inferences?: { text: string; event_ids: string[]; agent?: string; basis?: string }[];
  benignContext?: { text: string; event_ids: string[]; agent?: string }[];
  scoringMethod?: string | null;
  citedEventIds?: string[];
  disclaimer?: string;
  llm?: { configured: boolean; used: boolean; result?: { summary: string; statements: { text: string; event_ids: string[] }[] } | null; rejectedBecause?: string[]; error?: string; fallback?: string };
}

export interface ReportMeta {
  id: string;
  incidentId: string;
  title: string;
  generatedAt: string;
  author: string;
  status: 'Draft' | 'Final';
  severity: Severity;
}

export interface DashboardOverview {
  datasetId: string;
  datasetName: string;
  datasetKind: string;
  anchorTime: string | null;
  totalEvents: number;
  totalAlerts: number;
  activeThreats: number;
  openIncidents: number;
  criticalIncidents: number;
  resolvedIncidents: number;
  suppressedIncidents: number;
  monitoredAssets: number;
  agentsOnline: number;
  agentsTotal: number;
  agentRuns: number;
}

export interface AnalyticsBucket {
  start: string;
  label: string;
  total: number;
  Critical: number;
  High: number;
  Medium: number;
  Low: number;
}

export interface NameValue {
  name: string;
  value: number;
}

export interface AnalyticsSummary {
  anchorTime: string | null;
  range: TimeRange;
  bucketHours: number;
  buckets: AnalyticsBucket[];
  severity: NameValue[];
  bySource: NameValue[];
  techniques: { id: string; name: string; value: number }[];
  topHosts: NameValue[];
  topUsers: NameValue[];
  incidentStatus: NameValue[];
  incidentsBySeverity: NameValue[];
  suppressedIncidents: number;
  alertsByRule: NameValue[];
}

export interface Dataset {
  id: string;
  name: string;
  kind: 'synthetic' | 'public' | 'upload';
  mode: 'demo' | 'public_eval';
  description: string;
  sourceUrl: string | null;
  version: string | null;
  license: string | null;
  citation: string | null;
  seed: number | null;
  fileHashes: Record<string, string>;
  capabilities: Record<string, unknown>;
  notes: string[];
  status: string;
  createdAt: string;
  events: number;
  incidents: number;
  suppressedIncidents: number;
  alerts: number;
  timeRange: [string | null, string | null];
}

export interface ImportJob {
  id: string;
  datasetId: string;
  filename: string;
  sourceType: string;
  adapter: string;
  fileSha256: string;
  status: string;
  totalRows: number;
  accepted: number;
  rejected: number;
  duplicates: number;
  summary: {
    event_types?: Record<string, number>;
    rejection_reasons?: Record<string, number>;
    missing_fields?: Record<string, number>;
    time_range?: [string | null, string | null];
    labels_moved_to_evaluation_store?: boolean;
    seconds?: number;
  };
  columnMapping: Record<string, unknown>;
  startedAt: string;
  finishedAt: string | null;
  rejectedRows?: { row: number; reason: string; raw: string }[];
}

export interface EvaluationRunMeta {
  runId: string;
  kind: 'synthetic' | 'cicids2017' | 'mscad';
  status: 'running' | 'completed' | 'failed';
  startedAt: string;
  finishedAt: string | null;
  error: string | null;
  headline: Record<string, unknown> | null;
  /** Synthetic runs only: 'held-out' or a note that development seeds were included */
  split?: string | null;
}

export interface EvaluationRunDetail extends EvaluationRunMeta {
  config: Record<string, unknown>;
  environment: Record<string, unknown>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  results: any;
}

export interface CaseStudyStep {
  id: number;
  phase: 'Detection' | 'Correlation' | 'Investigation' | 'Reporting';
  title: string;
  description: string;
  eventIds: string[];
  agent?: AgentId | null;
  agentOutput?: string | null;
  risk: number;
  severity?: Severity | null;
  time?: string;
  tactic?: string;
  techniques?: string[];
  assets?: string[];
  incidentAtThisPoint?: string | null;
  riskBasis?: string;
}

export interface CaseStudy {
  available: boolean;
  disclaimer: string;
  reason?: string;
  incidentId?: string;
  title?: string;
  finalRisk?: number;
  severity?: Severity;
  scoring?: string;
  steps: CaseStudyStep[];
}

export interface SearchResults {
  incidents: IncidentSummary[];
  events: SecurityEvent[];
  threats: { id: string; title: string; severity: Severity; category: string }[];
  indicators: { id: string; type: string; value: string; severity: Severity }[];
  techniques: MitreTechnique[];
}

export interface MitreCatalog {
  version: string;
  release: string;
  source: string;
  policy: string;
  tacticOrder: string[];
  techniques: MitreTechnique[];
}

export interface Notification {
  id: string;
  title: string;
  body: string;
  severity: Severity;
  createdAt: string;
  read: boolean;
  link?: string;
}

import type { ReportMeta, Severity } from '@/types';

/** Report shape used by the preview and the client-side PDF export, adapted from the backend's stored report JSON. */
export interface InvestigationReport {
  reportId: string;
  generatedAt: string;
  author: string;
  status: ReportMeta['status'];
  dataClassification: string;
  incidentId: string;
  title: string;
  executiveSummary: string;
  severity: Severity;
  riskScore: number;
  detectionTime: string;
  affectedAssets: string[];
  correlatedEvents: { id: string; timestamp: string; source: string; type: string; severity: string; device: string }[];
  correlatedEventsTotal: number;
  timeline: { time: string; title: string; detail: string }[];
  observations: { text: string; event_ids: string[] }[];
  inferences: { text: string; basis?: string; event_ids?: string[] }[];
  agentFindings: { agent: string; finding: string; confidence: number }[];
  mitre: { id: string; name: string; tactic: string }[];
  attackPath: { tactic: string; observed: boolean; techniques: string[] }[];
  hypotheses: { tactic: string; technique: string; likelihood: string; targets: string[]; rationale: string }[];
  evidence: { title: string; detail: string; eventId?: string; weight: number }[];
  riskAssessment: { factor: string; score: number; detail: string }[];
  recommendations: { priority: string; action: string; rationale: string }[];
  missingEvidence: string[];
  analystNotes: { author: string; text: string; createdAt: string }[];
  provenance: Record<string, string | null>;
  disclaimer: string;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function toReport(c: any): InvestigationReport {
  return {
    reportId: c.reportId,
    generatedAt: c.generatedAt,
    author: c.author,
    status: c.status,
    dataClassification: c.dataClassification,
    incidentId: c.incidentId,
    title: c.title,
    executiveSummary: c.executiveSummary,
    severity: c.severity,
    riskScore: c.riskScore,
    detectionTime: c.detectionTime,
    affectedAssets: c.affectedAssets ?? [],
    correlatedEvents: (c.correlatedEvents ?? []).map((e: { id: string; timestamp: string; source: string; type: string; device: string | null }) => ({ ...e, severity: '', device: e.device ?? '—' })),
    correlatedEventsTotal: c.correlatedEventsTotal ?? 0,
    timeline: (c.attackPath ?? []).map((s: { time: string; tactic: string; techniques: string[]; assets: string[] }) => ({ time: s.time, title: s.tactic, detail: `${s.techniques.join(', ')} on ${s.assets.join(', ') || 'unknown host'}` })),
    observations: c.observations ?? [],
    inferences: c.inferences ?? [],
    agentFindings: (c.agentFindings ?? []).map((f: { agent: string; finding: string; confidence: number }) => ({ agent: f.agent, finding: f.finding, confidence: f.confidence })),
    mitre: c.mitre ?? [],
    attackPath: (c.attackPath ?? []).map((s: { tactic: string; techniques: string[] }) => ({ tactic: s.tactic, observed: true, techniques: s.techniques })),
    hypotheses: c.hypotheses ?? [],
    evidence: (c.agentFindings ?? [])
      .filter((f: { type: string }) => !['triage_assessment', 'incident_narrative'].includes(f.type))
      .map((f: { type: string; finding: string; evidence: string[]; confidence: number }) => ({ title: f.type.replace(/_/g, ' '), detail: f.finding, eventId: f.evidence?.[0], weight: f.confidence / 100 })),
    riskAssessment: c.riskAssessment ?? [],
    recommendations: c.recommendations ?? [],
    missingEvidence: [...(c.missingEvidence ?? []), ...(c.uncertainty ?? [])],
    analystNotes: c.analystNotes ?? [],
    provenance: c.provenance ?? {},
    disclaimer: c.disclaimer ?? '',
  };
}

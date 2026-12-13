import type { IncidentStatus, Severity } from '@/types';

export const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low'];
export const INCIDENT_STATUSES: IncidentStatus[] = ['New', 'Investigating', 'Contained', 'Resolved', 'Closed'];

export const severityRank: Record<Severity, number> = { Critical: 4, High: 3, Medium: 2, Low: 1 };

/** Status colors: reserved for severity and never reused as a categorical series color. */
export const severityColor: Record<Severity, string> = {
  Critical: '#EF4444',
  High: '#F97316',
  Medium: '#EAB308',
  Low: '#38BDF8',
};

export const severityFromScore = (score: number): Severity =>
  score >= 85 ? 'Critical' : score >= 65 ? 'High' : score >= 40 ? 'Medium' : 'Low';

/** Categorical chart palette, validated for CVD separation on the #111E32 card surface. Fixed order. */
export const CHART_COLORS = ['#0891B2', '#D97706', '#8B5CF6', '#059669', '#3B82F6', '#DB2777'];

export const chartTheme = {
  grid: '#1F2F4A',
  axis: '#7488A6',
  tooltipBg: '#0D1729',
  tooltipBorder: '#2B4066',
};

import { Fingerprint, Globe2, Monitor, Network, ScanSearch, Siren, type LucideIcon } from 'lucide-react';
import type { AgentId } from '@/types';

export const AGENT_ICON: Record<AgentId, LucideIcon> = {
  triage: Siren,
  identity: Fingerprint,
  network: Network,
  endpoint: Monitor,
  intel: Globe2,
  investigation: ScanSearch,
};

export const AGENT_SHORT: Record<AgentId, string> = {
  triage: 'Triage',
  identity: 'Identity',
  network: 'Network',
  endpoint: 'Endpoint',
  intel: 'Threat Intel',
  investigation: 'Investigation',
};

/** Execution order in the backend coordinator (app/agents/coordinator.py). */
export const AGENT_ORDER: AgentId[] = ['identity', 'network', 'endpoint', 'intel', 'triage', 'investigation'];

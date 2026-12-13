import type { Agent, AgentId } from '@/types';
import { AGENT_ORDER } from '@/components/agents/agentMeta';
import { api } from '@/services';
import { useAppStore, type AgentRun } from '@/store/useAppStore';

let timers: ReturnType<typeof setTimeout>[] = [];

/**
 * Requests a real investigation from the backend (POST /api/agents/investigate re-runs rules → correlation →
 * six agents → graph for the incident's dataset), then steps through the *recorded* agent runs and
 * shared-context messages so the workflow view shows which agent produced what. Step timing in the view is
 * paced for readability; the measured duration of each agent is shown in its log entry.
 */
export async function startInvestigation(incidentId: string, onDone?: () => void) {
  stopInvestigation();
  const store = useAppStore.getState();
  store.setAgentRun({ status: 'running', incidentId, step: -1, log: [] });
  let res;
  try {
    res = await api.investigate(incidentId);
  } catch (e) {
    store.appendAgentLog({ agentId: 'triage', text: `Investigation request failed: ${(e as Error).message}`, at: new Date().toISOString(), evidenceRefs: [] });
    store.setAgentRun({ status: 'completed', step: AGENT_ORDER.length });
    return;
  }
  const stepMs = () => 900 / useAppStore.getState().settings.simulationSpeed;
  let t = 0;
  AGENT_ORDER.forEach((agentId, i) => {
    timers.push(setTimeout(() => useAppStore.getState().setAgentRun({ step: i }), t));
    t += stepMs();
    timers.push(
      setTimeout(() => {
        const run = res.runs.find((r) => r.agentId === agentId);
        const notes = res.notes.filter((n) => n.agent === agentId);
        const text =
          (notes.map((n) => n.text).join(' ') || 'No message posted.') +
          (run ? ` [${run.status}, ${run.durationMs.toFixed(1)} ms, ${run.outputs.finding_ids?.length ?? 0} finding(s)]` : '');
        useAppStore.getState().appendAgentLog({ agentId, text, at: new Date().toISOString(), evidenceRefs: notes.flatMap((n) => n.refs).slice(0, 8) });
      }, t - 80),
    );
  });
  timers.push(
    setTimeout(() => {
      const s = useAppStore.getState();
      s.setAgentRun({ status: 'completed', step: AGENT_ORDER.length });
      if (s.settings.notifyAgents) {
        s.pushNotification({ title: `Investigation complete · ${incidentId}`, body: `Run ${res.run_id}: ${res.runs.length} agent runs recorded.`, severity: 'Medium', link: `/incidents/${incidentId}` });
      }
      onDone?.();
    }, t),
  );
}

export function stopInvestigation() {
  timers.forEach(clearTimeout);
  timers = [];
  const s = useAppStore.getState();
  if (s.agentRun.status === 'running') s.setAgentRun({ status: 'idle', step: -1 });
}

/** Overlay the run state onto the agent roster for display. */
export function agentView(agent: Agent, run: AgentRun): Agent {
  if (run.status === 'idle') return agent;
  const idx = AGENT_ORDER.indexOf(agent.id as AgentId);
  if (run.status === 'completed') return { ...agent, status: 'Active', assignedIncident: run.incidentId, currentTask: `Findings recorded for ${run.incidentId}` };
  if (idx === run.step) return { ...agent, status: 'Processing', assignedIncident: run.incidentId, currentTask: `Analysing ${run.incidentId}…` };
  if (idx < run.step) return { ...agent, status: 'Active', assignedIncident: run.incidentId, currentTask: `Completed analysis of ${run.incidentId}` };
  return { ...agent, status: 'Idle', assignedIncident: run.incidentId, currentTask: 'Queued — waiting for shared context' };
}

import type { AgentEventAge } from '../../src/api/client';

export function observedEventAge(agentId: string, revision: number, observed: string): AgentEventAge {
  return { state: 'ok', checked_at_utc: observed, items: [{
    agent_id: agentId, policy_revision: revision, state: 'observed', pending_limit_reached: false,
    newer_pending_packets: 0, last_received_at_utc: observed, last_event_at_utc: observed,
  }] };
}

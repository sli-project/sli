import { useQuery } from "@tanstack/react-query";
import { api, type AgentCollectionHealth, type AgentItem } from "../../api/client";

export type AgentObservation = AgentCollectionHealth["items"][number];
export type AgentAvailability =
  | { state: "disabled" }
  | { state: "online" }
  | { state: "unknown" }
  | { state: "offline"; since?: string | null }
  | { state: "silent"; since?: string | null };

export function useAgentSetup(enabled = true) {
  return useQuery({ queryKey: ["setup-status"], queryFn: api.setupStatus,
    enabled, staleTime: 5_000, retry: false, refetchInterval: 30_000 });
}

export function newestAgentTime(times: Array<string | null | undefined>) {
  return times.filter((time): time is string => Number.isFinite(Date.parse(time ?? "")))
    .sort((left, right) => Date.parse(right) - Date.parse(left))[0] ?? null;
}

export function parseAgentTime(value?: string | null): number | null {
  if (typeof value !== "string") return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function isPendingPolicy(agent: AgentItem) {
  return agent.collection_policy !== undefined && agent.applied_policy_revision < agent.policy_revision
    && agent.windows_audit?.policy_revision !== agent.policy_revision;
}

function observationDeliveryOutage(agent: AgentObservation, extraLastPacketAt?: string | null): { state: "silent"; since: string | null } | null {
  const channels = agent.modules.flatMap((module) => module.channels)
    .filter((channel) => channel.state !== "disabled" && channel.state !== "paused");
  const stopped = channels.filter((channel) => channel.state === "error" &&
    (channel.failure_reason === "packet_stale" || channel.failure_reason === "packet_missing"));
  if (!stopped.length || stopped.length !== channels.length) return null;
  // Heartbeats measure contact. Only accepted collection packets can clear a delivery outage.
  const lastData = newestAgentTime(stopped.map((channel) => channel.last_packet_at));
  const boundary = lastData ?? newestAgentTime(stopped.map((channel) => channel.issue_since_utc));
  const latestPacket = newestAgentTime([agent.last_packet_at, extraLastPacketAt]);
  if (!latestPacket || boundary && Date.parse(latestPacket) <= Date.parse(boundary))
    return { state: "silent", since: boundary };
  return null;
}

function inventoryContactAvailability(agent: AgentItem): AgentAvailability {
  if (agent.status !== "active") return { state: "disabled" };
  if (agent.last_seen === null) return { state: "offline", since: null };
  const lastSeen = parseAgentTime(agent.last_seen);
  const checkedAt = parseAgentTime(agent.checked_at_utc);
  if (lastSeen === null || checkedAt === null) return { state: "unknown" };
  const ageMs = checkedAt - lastSeen;
  if (ageMs < 0) return { state: "offline" };
  const rawInterval = agent.collection_policy?.interval_seconds;
  const interval = typeof rawInterval === "number" && Number.isFinite(rawInterval) && rawInterval >= 0 ? rawInterval : 60;
  return Math.floor(ageMs / 1000) > Math.max(300, interval * 3)
    ? { state: "offline", since: agent.last_seen } : { state: "online" };
}

export function inventoryProvesNewerHeartbeat(agent: AgentItem, observation?: AgentObservation, setupCheckedAtUtc?: string | null) {
  if (!observation || observation.id !== agent.id) return false;
  const setupChecked = parseAgentTime(setupCheckedAtUtc);
  const invLastSeen = parseAgentTime(agent.last_seen);
  const invChecked = parseAgentTime(agent.checked_at_utc);
  return setupChecked !== null && invLastSeen !== null && invLastSeen > setupChecked && invChecked !== null;
}

export function agentObservationFor(agent: Pick<AgentItem, "id" | "host_id">, observations: Map<string, AgentObservation>) {
  const candidate = observations.get(agent.host_id || agent.id);
  return candidate && candidate.id === agent.id ? candidate : undefined;
}

export function agentAvailability(
  agent: AgentObservation | AgentItem,
  observation?: AgentObservation,
  setupCheckedAtUtc?: string | null,
): AgentAvailability {
  if ("connection" in agent) {
    if (agent.state === "disabled") return { state: "disabled" };
    if (agent.connection === "never_seen" || agent.connection === "offline")
      return { state: "offline", since: agent.last_seen };
    if (agent.connection === "online" && agent.applied_policy_revision < agent.policy_revision &&
        agent.windows_audit?.policy_revision !== agent.policy_revision) return { state: "online" };
    const outage = observationDeliveryOutage(agent);
    if (outage) return outage;
    return { state: agent.connection === "online" ? "online" : "unknown" };
  }
  if (agent.status !== "active") return { state: "disabled" };
  const match = observation && observation.id === agent.id ? observation : undefined;
  if (match && !inventoryProvesNewerHeartbeat(agent, match, setupCheckedAtUtc)) {
    if (match.connection === "online" && isPendingPolicy(agent)) return { state: "online" };
    return agentAvailability(match);
  }
  const contact = inventoryContactAvailability(agent);
  if (contact.state === "online" && match && !isPendingPolicy(agent)) {
    const outage = observationDeliveryOutage(match, agent.last_packet_at);
    if (outage) return outage;
  }
  return contact;
}

export function isSilentAgent(
  agent: AgentObservation | AgentItem,
  observation?: AgentObservation,
  setupCheckedAtUtc?: string | null,
) {
  const { state } = agentAvailability(agent, observation, setupCheckedAtUtc);
  return state === "offline" || state === "silent";
}

export function isApplyingCollectionPolicy(
  agent: AgentItem,
  observation?: AgentObservation,
  setupCheckedAtUtc?: string | null,
) {
  return isPendingPolicy(agent) && agentAvailability(agent, observation, setupCheckedAtUtc).state === "online";
}

export function agentObservations(health: AgentCollectionHealth | null | undefined) {
  const byHost = new Map<string, AgentObservation>();
  if (!health || health.state === "unavailable") return byHost;
  for (const agent of health.items) {
    if (agent.state === "disabled") continue;
    const key = agent.host_id || agent.id;
    const previous = byHost.get(key);
    if (!previous || Date.parse(agent.last_seen ?? "1970-01-01") > Date.parse(previous.last_seen ?? "1970-01-01"))
      byHost.set(key, agent);
  }
  return byHost;
}

export function agentCounts(health: AgentCollectionHealth | null | undefined) {
  if (!health || health.state === "unavailable") return null;
  const agents = [...agentObservations(health).values()];
  return { online: agents.filter((agent) => agentAvailability(agent).state === "online").length,
    total: agents.length, silent: agents.filter((agent) => isSilentAgent(agent)).length };
}

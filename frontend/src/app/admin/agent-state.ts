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

const ISO_TIMESTAMP_RE = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

export function parseAgentTimeNs(value?: string | null): bigint | null {
  if (typeof value !== "string") return null;
  const match = ISO_TIMESTAMP_RE.exec(value.trim());
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fracRaw = match[7] ?? "";
  const tz = match[8];
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) return null;
  const utcCheck = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  if (
    utcCheck.getUTCFullYear() !== year ||
    utcCheck.getUTCMonth() !== month - 1 ||
    utcCheck.getUTCDate() !== day ||
    utcCheck.getUTCHours() !== hour ||
    utcCheck.getUTCMinutes() !== minute ||
    utcCheck.getUTCSeconds() !== second
  ) {
    return null;
  }
  let offsetSeconds = 0n;
  if (tz !== "Z") {
    const sign = tz[0] === "+" ? 1n : -1n;
    const tzH = Number(tz.slice(1, 3));
    const tzM = Number(tz.slice(4, 6));
    if (tzH > 23 || tzM > 59) return null;
    offsetSeconds = sign * BigInt(tzH * 3600 + tzM * 60);
  }
  const epochSeconds = BigInt(Math.trunc(utcCheck.getTime() / 1000)) - offsetSeconds;
  const fracNs = BigInt(fracRaw.padEnd(9, "0"));
  return epochSeconds * 1_000_000_000n + fracNs;
}

export function newestAgentTime(times: Array<string | null | undefined>) {
  return times
    .map((time) => ({ time, ns: parseAgentTimeNs(time) }))
    .filter((entry): entry is { time: string; ns: bigint } => typeof entry.time === "string" && entry.ns !== null)
    .sort((left, right) => (right.ns > left.ns ? 1 : right.ns < left.ns ? -1 : 0))[0]?.time ?? null;
}

export function parseAgentTime(value?: string | null): number | null {
  const ns = parseAgentTimeNs(value);
  return ns === null ? null : Number(ns / 1_000_000n);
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
  const latestPacketNs = parseAgentTimeNs(latestPacket);
  const boundaryNs = parseAgentTimeNs(boundary);
  if (latestPacketNs === null || (boundaryNs !== null && latestPacketNs <= boundaryNs))
    return { state: "silent", since: boundary };
  return null;
}

function inventoryContactAvailability(agent: AgentItem): AgentAvailability {
  if (agent.status !== "active") return { state: "disabled" };
  if (agent.last_seen === null) return { state: "offline", since: null };
  const lastSeenNs = parseAgentTimeNs(agent.last_seen);
  const checkedAtNs = parseAgentTimeNs(agent.checked_at_utc);
  if (lastSeenNs === null || checkedAtNs === null) return { state: "unknown" };
  const ageNs = checkedAtNs - lastSeenNs;
  if (ageNs < 0n) return { state: "offline" };
  const rawInterval = agent.collection_policy?.interval_seconds;
  const interval = typeof rawInterval === "number" && Number.isFinite(rawInterval) && rawInterval >= 0 ? rawInterval : 60;
  return Number(ageNs / 1_000_000_000n) > Math.max(300, interval * 3)
    ? { state: "offline", since: agent.last_seen } : { state: "online" };
}

export function inventoryProvesNewerHeartbeat(agent: AgentItem, observation?: AgentObservation, setupCheckedAtUtc?: string | null) {
  if (!observation || observation.id !== agent.id) return false;
  const setupCheckedNs = parseAgentTimeNs(setupCheckedAtUtc);
  const invLastSeenNs = parseAgentTimeNs(agent.last_seen);
  const invCheckedNs = parseAgentTimeNs(agent.checked_at_utc);
  return setupCheckedNs !== null && invLastSeenNs !== null && invLastSeenNs > setupCheckedNs && invCheckedNs !== null;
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

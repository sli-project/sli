import type { AgentCollectionHealth, AgentEventAge, AgentItem } from "../../api/client";
import { t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { EMPTY_VALUE } from "../../shared/format";

export function securityEventAgeEligible(agent: AgentCollectionHealth["items"][number]) {
  return !agent.identity_conflict && !["disabled", "paused"].includes(agent.state)
    && agent.applied_policy_revision === agent.policy_revision
    && agent.modules.some((module) => module.module_id === "sli.windows.ad-dc" && module.channels.some((channel) =>
      channel.channel === "Security" && !["disabled", "paused"].includes(channel.state)));
}

export function securityEventAgeCardEligible(agent: AgentItem) {
  if (agent.status !== "active" || agent.dc_collection_suspended || agent.applied_policy_revision !== agent.policy_revision
    || agent.collection_policy && agent.collection_policy.state !== "active") return false;
  return agent.assigned_modules.some((module) => {
    if (typeof module === "string" || !module.enabled || module.error_code || module.module_id !== "sli.windows.ad-dc") return false;
    const channels = module.config.channels as Record<string, unknown> | undefined;
    return module.config.paused !== true && channels?.Security !== false;
  });
}

export function validSecurityEventAge(sample: AgentEventAge["items"][number] | undefined, checked?: string) {
  if (sample?.state === "not_assessed" && sample.pending_limit_reached) return sample;
  if (!sample || sample.pending_limit_reached || !["observed", "delayed"].includes(sample.state)) return;
  const pending = sample.newer_pending_packets;
  if (pending == null || !Number.isInteger(pending) || pending < 0 || pending > 8) return;
  const received = Date.parse(sample.last_received_at_utc ?? "");
  const event = Date.parse(sample.last_event_at_utc ?? "");
  const elapsed = Date.parse(checked ?? "") - received;
  if (elapsed >= 0 && elapsed <= 900_000 && event <= received + 300_000) return sample;
}

export function securityEventAgeFacts(sample: AgentEventAge["items"][number] | undefined, timeZone: string) {
  const received = formatDateTime(sample?.last_received_at_utc, timeZone, { seconds: true });
  const event = formatDateTime(sample?.last_event_at_utc, timeZone, { seconds: true });
  if (!sample || sample.state === "not_assessed" || received === EMPTY_VALUE || event === EMPTY_VALUE) {
    return [{ label: t("systemStatus.eventAge.title"), value: t(sample?.pending_limit_reached
      ? "systemStatus.eventAge.pendingLimitDetail" : "systemStatus.eventAge.notAssessed") }];
  }
  return [
    ...(sample.state === "delayed" ? [{
      label: t("systemStatus.eventAge.title"), value: t("systemStatus.eventAge.delayedDetail"),
    }] : []),
    ...(sample.newer_pending_packets ? [{
      label: t("systemStatus.eventAge.pending"), value: String(sample.newer_pending_packets),
    }] : []),
    { label: t("systemStatus.eventAge.received"), value: received },
    { label: t("systemStatus.eventAge.native"), value: event },
  ];
}

export function securityEventCardTime(sample: AgentEventAge["items"][number] | undefined, timeZone: string) {
  if (!sample || sample.state === "not_assessed") return EMPTY_VALUE;
  const event = formatDateTime(sample.last_event_at_utc, timeZone, { withYear: false });
  return event === EMPTY_VALUE ? EMPTY_VALUE : event;
}

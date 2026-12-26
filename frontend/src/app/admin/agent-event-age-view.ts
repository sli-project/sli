import type { AgentCollectionHealth, AgentEventAge, AgentItem } from "../../api/client";
import { pluralKey, t } from "../../i18n";
import { dayKey, formatDateTime } from "../../shared/date-time";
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

/** The current Security sample describes imported events, never a log cursor. */
export function securityEventStatus(agent: AgentCollectionHealth["items"][number], snapshot: AgentEventAge | undefined,
  sourceChecked: string | undefined, timeZone: string) {
  const checked = snapshot?.checked_at_utc ?? "";
  const checkedAt = Date.parse(checked);
  const sourceAt = Date.parse(sourceChecked ?? "");
  const matches = snapshot?.items.filter(item => item.agent_id === agent.id);
  const item = matches?.length === 1 ? matches[0] : undefined;
  const sample = item && item.policy_revision === agent.policy_revision && Math.abs(checkedAt - sourceAt) <= 900_000
    ? item : undefined;
  // Both responses refresh independently. An old sample must also be recent at the source check.
  const age = sample && (sample.state === "not_assessed" || sourceAt - Date.parse(sample.last_received_at_utc ?? "") <= 900_000)
    ? validSecurityEventAge(sample, checked) : undefined;
  const name = agent.name.trim().slice(0, 200) || t("agents.enrollmentReason.unknownComputer");
  const line = [t("systemStatus.eventAge.on", { name })];
  if (age?.pending_limit_reached) {
    line.push(t("systemStatus.eventAge.pendingLimit"));
  } else if (age?.last_event_at_utc) {
    const event = age.last_event_at_utc;
    const clock = formatDateTime(event, timeZone, { timeOnly: true });
    const time = dayKey(event, timeZone) === dayKey(checked, timeZone) ? clock
      : `${formatDateTime(event, timeZone, { withTime: false })} ${clock}`;
    line.push(t("systemStatus.eventAge.confirmed", { time }));
    if (age.state === "delayed")
      line.push(t(age.newer_pending_packets ? "systemStatus.eventAge.delayedPending" : "systemStatus.eventAge.delayed"));
    if (age.newer_pending_packets)
      line.push(pluralKey("systemStatus.eventAge.waiting", age.newer_pending_packets));
    if (agent.modules.some(module => module.module_id === "sli.windows.ad-dc-history"))
      line.push(t("systemStatus.eventAge.history"));
  } else {
    const quiet = agent.connection === "online" && sample?.state === "not_assessed" && !sample.pending_limit_reached;
    line.push(t(quiet ? "systemStatus.eventAge.quiet" : "systemStatus.eventAge.unconfirmed"));
  }
  return { line, age };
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

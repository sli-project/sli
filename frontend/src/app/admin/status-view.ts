import type { AgentCollectionHealth, PasswordDetectionStatus, RuntimeWorker, SetupDomain, SystemStatusProblem } from "../../api/client";
import { pluralKey, t, type MessageKey } from "../../i18n";
import { ru } from "../../i18n/ru";
import { formatDateTime } from "../../shared/date-time";
import { EMPTY_VALUE } from "../../shared/format";
import { auditDetectionName } from "./agent-audit-explanations";
import { auditPlanLabel } from "./agent-audit-plan";
import { agentAvailability, newestAgentTime } from "./agent-state";
import { securityEventAgeEligible } from "./agent-event-age-view";
import { collectionDiagnosis, missingAuditSetting } from "./collection-diagnosis";

const modules: Record<string, MessageKey> = {
  "sli.windows.ad-dc": "systemStatus.collect.events",
  "sli.ad-snapshot": "systemStatus.collect.ad",
  "sli.gpo-snapshot": "systemStatus.collect.gpo",
};

const gapMessages: Record<string, MessageKey> = {
  "sli.heartbeat": "systemStatus.dataGap.heartbeat",
  "sli.windows.ad-dc": "systemStatus.dataGap.events",
  "sli.windows.ad-dc-history": "systemStatus.dataGap.events",
  "sli.ad-snapshot": "systemStatus.dataGap.ad",
  "sli.gpo-snapshot": "systemStatus.dataGap.gpo",
};
const recordGapModules: Record<string, MessageKey> = {
  "sli.workstations": "plugins.sli.workstations.name",
  "sli.file-audit": "plugins.sli.file-audit.name",
};

type SourceAgent = AgentCollectionHealth["items"][number];
type SourceGap = { id: string; type: string; end: number } & (
  { channel: string; time: string } |
  { channel: null; recovered: string; from: string; to: string; duration: string }
);

function sourceGaps(agents: SourceAgent[], timeZone: string) {
  const gaps = agents.flatMap((agent) => (agent.data_gaps ?? []).flatMap<SourceGap>((gap) => {
    const start = Date.parse(gap.from_utc), end = Date.parse(gap.to_utc);
    const module = gap.module_id;
    if (gap.channel && module && Object.hasOwn(recordGapModules, module) && Number.isFinite(end)) {
      return [{
        id: [module, gap.channel, end].join(":"), type: t(recordGapModules[module]), end,
        channel: gap.channel, time: formatDateTime(gap.to_utc, timeZone, { seconds: true }),
      }];
    }
    if (!(end - start >= 5 * 60_000)) return [];
    const message = gap.module_id && Object.hasOwn(gapMessages, gap.module_id) ? gapMessages[gap.module_id] : "systemStatus.dataGap";
    const minutes = Math.round((end - start) / 60_000);
    return [{
      id: [message, start, end].join(":"),
      type: t(message), end, channel: null,
      recovered: t(message === "systemStatus.dataGap.heartbeat" ? "systemStatus.gap.contactRestored" : "systemStatus.gap.collectionRestored"),
      from: formatDateTime(gap.from_utc, timeZone),
      to: formatDateTime(gap.to_utc, timeZone),
      duration: minutes >= 60
        ? t("systemStatus.gap.hours", { hours: Math.floor(minutes / 60), minutes: minutes % 60 })
        : t("systemStatus.gap.minutes", { minutes }),
    }];
  }));
  return [...new Map(gaps.map((gap) => [gap.id, gap])).values()].sort((left, right) => right.end - left.end);
}

const gpoSources: Record<string, MessageKey> = {
  acl: "systemStatus.gpoSource.acl",
  gpc_directory: "systemStatus.gpoSource.directory",
  gpo_reports: "systemStatus.gpoSource.settings",
  links: "systemStatus.gpoSource.links",
  permissions: "systemStatus.gpoSource.permissions",
  sysvol_gpt: "systemStatus.gpoSource.sysvol",
  wmi_filters: "systemStatus.gpoSource.wmi",
};

function gpoSourceFailure(agents: SourceAgent[], timeZone: string) {
  const snapshots = agents.flatMap((agent) => agent.modules.filter((module) => module.module_id === "sli.gpo-snapshot")
    .flatMap((module) => module.channels.flatMap((channel) => {
      if (["paused", "disabled"].includes(channel.state)) return [];
      const failures = [...new Set(channel.gpo_failed_sources)];
      const observed = channel.gpo_observed_at;
      const stamp = Date.parse(observed ?? "");
      return Number.isFinite(stamp) ? [{ failures, observed, stamp, agentId: agent.id }] : [];
    })));
  const latest = snapshots.sort((left, right) => right.stamp - left.stamp || right.failures.length - left.failures.length)[0];
  if (!latest?.failures.length) return null;
  const checks = latest.failures.filter((source) => Object.hasOwn(gpoSources, source));
  return { agentId: latest.agentId, time: formatDateTime(latest.observed, timeZone),
    shortTime: formatDateTime(latest.observed, timeZone, { withYear: false }),
    reason: checks.length ? t("systemStatus.gpoSourceFailure", { source: checks.map((check) => t(gpoSources[check])).join(", ") })
      : t("systemStatus.gpoIncomplete") };
}

const services: Record<string, MessageKey> = {
  ad_snapshot_manifest_coordinator: "systemStatus.service.ad",
  storage_lifecycle: "systemStatus.service.storage",
  post_collection: "systemStatus.service.processing",
  entity_state: "systemStatus.service.entities",
  semantic: "systemStatus.service.detection",
  notification_delivery: "systemStatus.service.notifications",
  core_job_executor_light: "systemStatus.service.light",
  core_job_executor_heavy: "systemStatus.service.heavy",
  core_job_executor_long: "systemStatus.service.long",
};

const adDcImportIssues: Record<string, MessageKey> = {
  agent_ad_dc_catalog_unavailable: "systemStatus.adDcImport.catalog",
  agent_ad_dc_storage_connection_unconfigured: "systemStatus.adDcImport.connection",
  agent_ad_dc_storage_authorization_missing: "systemStatus.adDcImport.authorizationMissing",
  agent_ad_dc_storage_authorization_invalid: "systemStatus.adDcImport.authorizationInvalid",
  agent_ad_dc_storage_access_denied: "systemStatus.adDcImport.accessDenied",
};

export function statusAdDcImportIssue(workers: RuntimeWorker[]) {
  const issue = workers.find((worker) => worker.worker_name === "post_collection")?.details?.ad_dc_import_issue;
  return typeof issue === "string" && Object.hasOwn(adDcImportIssues, issue) ? t(adDcImportIssues[issue]) : null;
}

const adPublicationStages: Record<string, MessageKey> = {
  admission: "systemStatus.adPublication.admission",
  validation: "systemStatus.adPublication.validation",
  domain_binding: "systemStatus.adPublication.domainBinding",
  directory_import: "systemStatus.adPublication.directoryImport",
  inventory: "systemStatus.adPublication.inventory",
  manifest: "systemStatus.adPublication.manifest",
  report_updates: "systemStatus.adPublication.reportUpdates",
};

export function statusAdPublicationIssues(workers: RuntimeWorker[], timeZone: string) {
  const failures = workers.find((worker) => worker.worker_name === "post_collection")?.details?.ad_publication_failures;
  if (!Array.isArray(failures)) return [];
  return failures.flatMap((failure) => {
    const { domain, stage, observed_at_utc: observed } = failure ?? {};
    if (typeof domain !== "string" || typeof stage !== "string" || !Object.hasOwn(adPublicationStages, stage)) return [];
    return [{ id: `ad-publication-${domain}`, name: `${t("systemStatus.service.ad")} · ${domain}`, state: t(adPublicationStages[stage]),
      checked: formatDateTime(typeof observed === "string" ? observed : null, timeZone, { withYear: false }) }];
  });
}

function missingAudit(agent: AgentCollectionHealth["items"][number]) {
  const audit = agent.windows_audit;
  if (!audit || audit.policy_revision !== agent.policy_revision || ["disabled", "paused"].includes(agent.state)) return [];
  return (audit.families.domain_controller?.required ?? []).filter(missingAuditSetting);
}

const detectionNames: Record<string, MessageKey> = {
  "l1-dc-scheduled-task-created": "security.problems.presentation.dc_scheduled_task_title",
  "l1-dc-service-installed": "security.problems.presentation.dc_service_installed_title",
  "l1-audit-policy-changed": "security.problems.presentation.audit_title",
  "l1-eventlog-cleared": "security.problems.presentation.eventlog_cleared_title",
  "l1-privileged-group-member-added": "security.problems.presentation.privileged_group_title",
  "qw.account-watch": "security.problems.presentation.watch_title",
  "qw.account-decoy": "security.problems.presentation.decoy_title",
  "qw.disabled-account-logon": "reports.ad.checks.users.disabled_logon.title",
  "qw.logon-fanout": "security.problems.presentation.fanout_title",
  "qw.kerberoasting": "security.problems.presentation.kerberoasting_title",
  "qw.asrep-roasting": "security.problems.presentation.asrep_title",
  "qw.dcsync": "security.problems.presentation.dcsync_title",
  "qw.new-account-admin": "security.problems.presentation.new_admin_title",
  "qw.privileged-group-addition": "security.problems.presentation.privilege_title",
};

function detectionName(rule: string) {
  const key = detectionNames[rule] ?? `security.problems.presentation.${rule.replace(/^qw\.(?!password-)/, "t109.")}.title` as MessageKey;
  const title = Object.hasOwn(ru, key) ? t(key) : "";
  if (title && !/\{\w+\}/u.test(title)) return title;
  const name = key.replace(/\.title$/, ".name") as MessageKey;
  const label = Object.hasOwn(ru, name) ? t(name) : "";
  return label && !/\{\w+\}/u.test(label) ? label : t("systemStatus.auditChecks");
}

const auditCauses: Record<string, MessageKey> = {
  managed_by_gpo: "systemStatus.auditPolicy", missing: "systemStatus.auditOff",
  unavailable: "agents.auditPlan.unavailable", conflict: "agents.auditPlan.conflict",
  access_denied: "agents.auditPlan.access_denied", unsupported: "systemStatus.auditUnavailable",
  read_error: "systemStatus.auditReadError",
};

export function statusAuditChecks(health: AgentCollectionHealth | null | undefined, domains: SetupDomain[]) {
  return activeSourceAgents(health, domains).flatMap(agent => {
    if (["disabled", "paused"].includes(agent.state)) return [];
    const name = agent.name.trim().slice(0, 200) || t("agents.enrollmentReason.unknownComputer");
    const href = `/app/agents?agent_id=${encodeURIComponent(agent.id)}&configure=audit`;
    const groups = new Map<string, Map<string, string>>();
    const add = (cause: string, id: string, label: string) => {
      const checks = groups.get(cause) ?? new Map<string, string>();
      checks.set(id, label);
      groups.set(cause, checks);
    };
    const missing = missingAudit(agent);
    for (const row of missing) {
      const cause = row.state === "managed_by_gpo" ? row.state : "missing";
      if (!agent.dc_detection_gaps) for (const number of row.detections ?? []) {
        const label = auditDetectionName(number).replace(/^\d+\. /, "");
        add(cause, String(number), label === EMPTY_VALUE ? t("systemStatus.auditCheck") : label);
      }
      if (row.domain_changes) add(cause, "domain", t("agents.auditDomainChanges"));
    }
    const covered = new Set<string>();
    for (const gap of agent.dc_detection_gaps ?? []) {
      for (const input of gap.missing) {
        covered.add(input.name);
        const cause = input.cause ?? agent.audit_plan_issues?.find(issue => issue.name === input.name)?.state
          ?? missing.find(row => row.subcategory === input.name)?.state ?? "missing";
        add(cause, gap.rule, detectionName(gap.rule));
      }
    }
    for (const issue of agent.audit_plan_issues ?? []) {
      if (covered.has(issue.name)) continue;
      const label = auditPlanLabel(issue.name);
      add(issue.state, issue.name, label === issue.name && /[_/]/.test(label) ? auditPlanLabel(issue.group) : label);
    }
    return [...groups].map(([cause, checks]) => ({
      id: `${agent.id}:${cause}`, name, href, checks: [...checks.values()],
      state: [t(Object.hasOwn(auditCauses, cause) ? auditCauses[cause] : "systemStatus.auditUnavailable"),
        pluralKey("systemStatus.auditCount", checks.size)].join(" · "),
    }));
  });
}

export function overdueSnapshots(health: AgentCollectionHealth | null | undefined, domains: SetupDomain[], timeZone: string) {
  if (!health || health.diagnostics || health.state === "unavailable") return [];
  const now = Date.parse(health.checked_at_utc);
  return activeSourceAgents(health, domains).flatMap(agent => agent.modules.flatMap(module => {
    if (module.module_id !== "sli.ad-snapshot" && module.module_id !== "sli.gpo-snapshot") return [];
    const source = t(module.module_id === "sli.ad-snapshot" ? "systemStatus.directory" : "systemStatus.collect.gpo");
    return module.channels.flatMap(channel => {
      const period = channel.snapshot_period_seconds;
      const last = channel.gpo_observed_at ?? channel.last_packet_at;
      if (!last || !period || ["paused", "disabled", "unknown"].includes(channel.state)) return [];
      const elapsed = now - Date.parse(last);
      if (!Number.isFinite(elapsed) || elapsed <= period * 1000) return [];
      const minutes = Math.floor(elapsed / 60000);
      const age = t("systemStatus.gap.hours", { hours: Math.floor(minutes / 60), minutes: minutes % 60 });
      return [{ id: `${agent.id}:${module.module_id}`, name: agent.name.trim().slice(0, 200) || t("agents.enrollmentReason.unknownComputer"),
        state: t("systemStatus.snapshotAge", { module: source, age }), checked: formatDateTime(last, timeZone, { withYear: false }) }];
    });
  }));
}

function activeSourceAgents(health: AgentCollectionHealth | null | undefined, domains: SetupDomain[]) {
  const archived = new Set(domains.filter((domain) => domain.is_archived).map((domain) => domain.fqdn.toLowerCase()));
  return (health?.items ?? []).filter((agent) => !agent.domains.length || !agent.domains.every((domain) => archived.has(domain.toLowerCase())));
}

export function statusSources(health: AgentCollectionHealth | null | undefined, domains: SetupDomain[], timeZone: string) {
  const problems = new Map(health?.status_problems?.map((problem) => [problem.row_key, problem.title]));
  return activeSourceAgents(health, domains)
    .flatMap((agent) => {
      const collected = agent.modules.filter((module) => Object.hasOwn(modules, module.module_id));
      // Agents assigned only to hidden modules do not belong to this page.
      if (agent.modules.length && !collected.length) return [];
      const channels = collected.flatMap((module) => module.channels);
      const active = channels.filter((channel) => !["disabled", "paused"].includes(channel.state));
      const rejected = active.find((channel) => channel.import_failure_reason);
      const availability = agentAvailability(agent);
      const lastData = newestAgentTime((availability.state === "silent" ? active : channels).map((channel) => channel.last_packet_at));
      const name = agent.name.trim().slice(0, 200) || t("agents.enrollmentReason.unknownComputer");
      const diagnosis = availability.state === "online" && active.length
        ? collectionDiagnosis(agent, timeZone, agent.collection_interval_seconds)
        : null;
      const time = formatDateTime(lastData, timeZone, { withYear: false });
      // A stream the server expects but that never reported: the deadline time is its own, not another channel's packet.
      const missing = active.find((channel) => channel.channel && !channel.last_packet_at && channel.state === "error"
        && channel.failure_reason === "packet_missing" && Number.isFinite(Date.parse(channel.issue_since_utc ?? "")));
      const silentSince = availability.state === "silent" ? availability.since : null;
      const readError = active.find((channel) => channel.failure_reason === "read_error");
      const importError = active.find((channel) => channel.failure_reason === "import_overdue");
      let state: MessageKey = "systemStatus.source.receiving";
      let action: MessageKey | null = null;
      if (agent.state === "disabled" || agent.state === "paused" || (channels.length > 0 && !active.length)) {
        state = "systemStatus.source.paused"; action = "systemStatus.action.enable";
      } else if (rejected) {
        state = rejected.import_failure_reason === "short_event_attestation_failed" ? "systemStatus.source.originRejected"
          : rejected.import_failure_reason === "short_event_summary_conflict" ? "systemStatus.source.summaryRejected"
          : "systemStatus.source.eventRejected";
      } else if (availability.state === "offline" && availability.since) {
        state = "systemStatus.source.offline"; action = "systemStatus.action.agent";
      } else if (availability.state === "offline") {
        state = "systemStatus.source.notConnected"; action = "systemStatus.action.agent";
      } else if (!diagnosis) {
        if (readError) state = "systemStatus.source.readError";
        else if (importError) state = "systemStatus.source.importError";
        else if (silentSince) state = "systemStatus.source.silent";
        else if (missing) state = "systemStatus.source.channelSilent";
        else if (problems.get(agent.id) === "collection_failed") state = "systemStatus.source.collectionFailed";
        else if (!lastData) state = "systemStatus.source.waiting";
        else if (active.every((channel) => ["error", "unknown", "waiting"].includes(channel.state)) || agent.connection !== "online" || !active.length)
          state = "systemStatus.source.check";
        if (state !== "systemStatus.source.receiving")
          action = state === "systemStatus.source.importError" ? "systemStatus.action.import" : "systemStatus.action.agent";
      }
      const direct = state === "systemStatus.source.receiving" ? diagnosis : null;
      const observedAt = state === "systemStatus.source.readError" ? readError?.issue_observed_at_utc
        : state === "systemStatus.source.importError" ? importError?.issue_since_utc : null;
      const observation = observedAt
        ? ` · ${formatDateTime(observedAt, timeZone, { withYear: false })}` : "";
      return [{ id: agent.id, name, lastData, time, connected: availability.state === "online",
        receiving: state === "systemStatus.source.receiving" && !direct && !agent.delivery_fallback,
        domainController: agent.modules.some((module) => ["sli.windows.ad-dc", "sli.windows.ad-dc-history"].includes(module.module_id)),
        href: state !== "systemStatus.source.receiving" || direct || agent.delivery_fallback ? `/app/agents?agent_id=${encodeURIComponent(agent.id)}` : null,
        collection: collected.map((module) => t(modules[module.module_id])).join(", ") || EMPTY_VALUE,
        state: agent.delivery_fallback ? t("agents.deliveryFallback", { name, version: agent.agent_version || EMPTY_VALUE, since: formatDateTime(agent.delivery_fallback.since, timeZone, { withYear: false }), until: formatDateTime(agent.delivery_fallback.last_packet_at, timeZone, { withYear: false }) }) : direct?.state ?? t(state, { name, channel: missing?.channel ?? "", time: state === "systemStatus.source.offline" ? formatDateTime(agent.last_seen, timeZone, { withYear: false })
          : state === "systemStatus.source.silent" ? formatDateTime(silentSince, timeZone, { withYear: false })
          : rejected ? formatDateTime(rejected.import_failure_at, timeZone, { withYear: false })
          : state === "systemStatus.source.channelSilent" ? formatDateTime(missing?.issue_since_utc, timeZone, { withYear: false }) : time }) + observation,
        fallback: agent.delivery_fallback, currentAgent: agent.id,
        action: direct?.action ?? (action ? t(action, { name }) : EMPTY_VALUE),
      }];
    });
}

export function statusSourceHosts(health: AgentCollectionHealth | null | undefined, domains: SetupDomain[],
  sources: ReturnType<typeof statusSources>, timeZone: string) {
  const scope = (agent: SourceAgent) => [...new Set(agent.domains.map((domain) => domain.trim().toLowerCase()).filter(Boolean))].sort();
  const entries = activeSourceAgents(health, domains).map((agent) => {
    const domain = scope(agent);
    const host = agent.host_id?.trim().toLowerCase();
    const server = agent.server_id == null ? "" : String(agent.server_id).trim();
    return { agent,
      id: JSON.stringify(["agent", agent.id, domain]),
      host: host ? JSON.stringify(["host", host, domain]) : null,
      server: server ? JSON.stringify(["server", server, domain]) : null };
  });
  const serversByHost = new Map<string, Set<string>>();
  for (const { agent, server, host } of entries) {
    if (!agent.identity_conflict && server && host) {
      const matches = serversByHost.get(host) ?? new Set<string>();
      matches.add(server);
      serversByHost.set(host, matches);
    }
  }
  const groups = new Map<string, SourceAgent[]>();
  for (const { agent, id, host, server } of entries) {
    const servers = host ? serversByHost.get(host) : undefined;
    const key = agent.identity_conflict ? id : server ?? (servers?.size === 1 ? [...servers][0] : servers?.size ? id : host) ?? id;
    const agents = groups.get(key) ?? [];
    agents.push(agent);
    groups.set(key, agents);
  }
  const byAgent = new Map(sources.map((source) => [source.id, source]));
  return [...groups].flatMap(([id, agents]) => {
    const observations = agents.flatMap((agent) => byAgent.get(agent.id) ?? []);
    const gpo = gpoSourceFailure(agents, timeZone);
    const history = sourceGaps(agents, timeZone);
    if (!observations.length && !gpo && !history.length) return [];

    const primary = observations.find((source) => source.fallback) ?? observations.find((source) => source.receiving) ?? observations[0];
    const currentModules = new Map<string, string>();
    for (const agent of agents) {
      if (agent.connection !== "online" || ["disabled", "paused"].includes(agent.state)) continue;
      for (const module of agent.modules) {
        const moduleId = module.module_id;
        if (moduleId === "sli.gpo-snapshot" || !Object.hasOwn(modules, moduleId)) continue;
        const packet = newestAgentTime([currentModules.get(moduleId),
          ...module.channels.filter((channel) => channel.state === "current").map((channel) => channel.last_packet_at)]);
        if (packet) currentModules.set(moduleId, packet);
      }
    }
    const independentPacket = newestAgentTime([...currentModules.values()]);
    const delivery = gpo && independentPacket ? independentPacket : newestAgentTime(observations.map((source) => source.lastData));
    const issues = observations.filter((source) => !source.receiving);
    const state = gpo?.reason ?? primary?.state ?? t("systemStatus.unchecked");
    return [{ id,
      name: agents.find((agent) => agent.id === primary?.id && agent.name.trim())?.name.trim().slice(0, 200)
        ?? agents.find((agent) => agent.name.trim())?.name.trim().slice(0, 200) ?? t("agents.enrollmentReason.unknownComputer"),
      domains: scope(agents[0]), primary, agentId: primary?.id ?? gpo?.agentId ?? agents[0].id, state, gpo, history, issues,
      eventAgeAgent: agents.find((agent) => agent.id === primary?.id && securityEventAgeEligible(agent)),
      deliveryShort: delivery ? formatDateTime(delivery, timeZone, { withYear: false }) : undefined,
      currentModules: [...currentModules].map(([moduleId, time]) => ({
        moduleId, label: t(modules[moduleId]), time: formatDateTime(time, timeZone),
      })),
      collections: [...new Set(agents.flatMap((agent) => agent.modules.filter((module) => Object.hasOwn(modules, module.module_id))
        .map((module) => t(modules[module.module_id]))))],
    }];
  });
}

const passwordRules: Record<PasswordDetectionStatus["items"][number]["rule_id"], MessageKey> = {
  "qw.password-brute-force": "security.problems.presentation.qw.password-brute-force.title",
  "qw.password-spray": "security.problems.presentation.qw.password-spray.title",
};

export function statusPasswordRules(status: PasswordDetectionStatus | undefined, timeZone: string) {
  if (status?.status !== "ok") return [];
  return status.items.flatMap(({ rule_id, state, observed_at }) => {
    if (!Object.hasOwn(passwordRules, rule_id) || (state !== "failed" && state !== "stalled")) return [];
    return [{
      id: rule_id, name: t(passwordRules[rule_id]), state: t(`systemStatus.passwordDetection.${state}`),
      observed: formatDateTime(observed_at, timeZone, { withYear: false, seconds: true }),
    }];
  });
}

// A failed detection cycle does not establish that the process exited.
function serviceWarning(worker: RuntimeWorker): string {
  if (worker.worker_name !== "semantic") return t("systemStatus.service.failed");
  const stale = worker.state === "stale";
  let message: MessageKey | undefined;
  switch (worker.status) {
    case "partial": message = "systemStatus.service.partial"; break;
    case "error": message = "systemStatus.service.processingError"; break;
    case "blocked": message = "systemStatus.service.blocked"; break;
    case "failed":
    case "stopped": message = "systemStatus.service.failed"; break;
  }
  if (!stale) return t(message ?? "systemStatus.service.attention");
  return [t("systemStatus.service.stale"), message && t(message)].filter(Boolean).join(" · ");
}

export function statusServices(workers: RuntimeWorker[], timeZone: string, problems?: SystemStatusProblem[] | null) {
  const failed = problems && new Set(problems.map((problem) => problem.row_key));
  return workers.filter((worker) => Object.hasOwn(services, worker.worker_name)).map((worker) => {
    const stopped = worker.feature_enabled === false || worker.state === "disabled";
    const running = !stopped && worker.state === "active" && !["failed", "error", "blocked", "partial", "warning", "stopped"].includes(worker.status ?? "");
    const unobserved = worker.state === "unknown" || worker.state === "not_registered";
    const broken = failed?.has(worker.worker_name) ?? (!running && !stopped && !unobserved);
    return { id: worker.worker_name, name: t(services[worker.worker_name]), healthy: running && !broken,
      state: stopped ? t("systemStatus.service.disabled") : unobserved ? t("systemStatus.service.check")
        : broken ? serviceWarning(worker) : t("systemStatus.service.running"),
      checked: formatDateTime(worker.heartbeat_at, timeZone, { withYear: false }),
      started: formatDateTime(worker.started_at, timeZone, { withYear: false }),
    };
  });
}

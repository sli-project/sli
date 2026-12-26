import { FilterChips } from "../../design-system/FilterChips";
import { AccessRequestStateView, useAccessRequest } from "../access-request-state";
import { useState, type FormEvent } from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMatch, useRouter, useRouterState } from "@tanstack/react-router";
import { api, ApiResponseError, PASSWORD_DETECTION_DOMAIN_UNAVAILABLE, type AgentItem, type AgentEnrollmentToken, type AgentEnrollmentRejection, type AgentMachineRole } from "../../api/client";
import { Button, DataTable, DetailDrawer, FactList, FlagshipCard, PageHeader, SegmentedHealthBar, Select, StateView, Tabs, TabList, TabPanel, type TableColumn } from "../../design-system";
import { pluralKey, t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { EMPTY_VALUE, formatNumber } from "../../shared/format";
import { useEffectiveAccess, useTimeZone } from "../App";
import { Note } from "./gate";
import { AgentCollectionControls } from "./agent-collection-controls";
import { AgentActions, agentHasDcAudit, agentHostName, agentModuleName } from "./agent-actions";
import { AgentHistory, AgentTechnicalDetails } from "./agent-card-details";
import { templateFailure } from "./agent-audit-plan";
import { AgentAuditTable } from "./agent-audit-table";
import { WorkstationAuditPlanControls } from "./workstation-audit-plan";
import { CertificateAuthorityStatus } from "./certificate-authority-status";
import { AgentNpsAudit } from "./agent-nps-audit";
import { auditGroupPolicyStatus } from "./agent-windows-audit";
import { FirewallAuditPlanControls } from "./firewall-audit-plan";
import { AgentRemovalStatus, OldAgentsTable } from "./agent-removal-status";
import { AgentDeploymentPanel } from "./agent-deployment";
import { AgentDeliveryDiagnostics } from "./agent-delivery-diagnostics";
import { AgentEventlogDiagnostics } from "./agent-eventlog-diagnostics";
import { AgentDcGapHistory } from "./agent-dc-gap-history";
import { securityEventAgeCardEligible, securityEventCardTime, validSecurityEventAge } from "./agent-event-age-view";
import { AgentSequenceRecovery } from "./agent-sequence-recovery";
import { AgentConsoleEnrollment } from "./agent-console-enrollment";
import { AgentRegistrationKeys, AgentRegistrationLimits } from "./agent-registration-settings";
import { collectionDiagnosis, disabledDcSettings, missingAuditSetting } from "./collection-diagnosis";
import { agentAvailability, agentCounts, agentObservationFor, agentObservations, inventoryProvesNewerHeartbeat, isApplyingCollectionPolicy, isSilentAgent, useAgentSetup, type AgentAvailability, type AgentObservation } from "./agent-state";
import { statusSources } from "./status-view";
import "./status.css";

declare module "@tanstack/react-router" {
  interface HistoryState {
    fromAgentList?: boolean;
  }
}

export function AgentsPage() {
  const access = useEffectiveAccess();
  const accessRequest = useAccessRequest();
  if (!access || accessRequest?.error) return <section className="sli-ds-report"><PageHeader title={t("agents.title")}/><AccessRequestStateView/></section>;
  if (!access.platform_owner && !access.capabilities.includes("access.manage")) {
    return <section className="sli-ds-report"><PageHeader title={t("agents.title")}/><StateView state="denied"/></section>;
  }
  return <AgentsContent/>;
}

type AgentFilter = "all" | "silent" | "auditOff" | "disabled";
const machineRoles = { domain_controller: "agents.roleDc", file_server: "agents.fileServer.role", workstation: "agents.roleWorkstation" } as const;
const enrollmentReasons = {
  enrollment_token_rejected: "agents.enrollmentReason.keyRejected",
  enrollment_token_revoked: "agents.enrollmentReason.keyRevoked",
  enrollment_token_expired: "agents.enrollmentReason.keyExpired",
  enrollment_token_exhausted: "agents.enrollmentReason.limitReached",
  invalid_agent_registration_name: "agents.enrollmentReason.invalidName",
  agent_registration_name_mismatch: "agents.enrollmentReason.nameMismatch",
  agent_host_already_enrolled: "agents.enrollmentReason.alreadyEnrolled",
  agent_identity_computer_conflict: "agents.enrollmentReason.identityConflict",
} as const;
type InventoryRow = AgentItem | AgentEnrollmentRejection;

function computerRole(agent: AgentItem): AgentMachineRole | undefined {
  return agent.machine_role ?? (agentHasDcAudit(agent) ? "domain_controller"
    : agent.assigned_modules.some((module) => moduleId(module) === "sli.file-audit") ? "file_server"
    : agent.assigned_modules.some((module) => moduleId(module) === "sli.workstations") ? "workstation" : undefined);
}

function roleLabel(agent: AgentItem) {
  const role = computerRole(agent);
  if (agent.machine_role == null && agent.dc_role_confirmation) return t("agents.auditPlan.dcRoleRequired");
  if (role === "file_server" && agent.windows_product_type === "ServerNT") return t("agents.roleServer");
  return role ? t(machineRoles[role]) : EMPTY_VALUE;
}

const rolePlugins = { domain_controller: "sli.ad", file_server: "sli.file-audit", workstation: "sli.workstations" } as const;

const certificateRejectionActions = {
  untrusted_root: "agents.certificateRejection.untrustedRoot",
  unexpected_chain_length: "agents.certificateRejection.chainLength",
  wrong_eku: "agents.certificateRejection.wrongUsage",
  expired: "agents.certificateRejection.expired",
  not_yet_valid: "agents.certificateRejection.notYetValid",
  revoked: "agents.certificateRejection.revoked",
  invalid_chain: "agents.certificateRejection.invalidChain",
} as const satisfies Record<NonNullable<AgentItem["certificate_rejection_reason"]>, string>;
const updateFailureMessages = {
  agent_update_verification_failed: "agents.update.verificationFailed",
  agent_update_stage_failed: "agents.update.stageFailed",
  agent_update_start_failed: "agents.update.installFailed",
  agent_update_self_check_failed: "agents.update.installFailed",
  agent_update_timeout: "agents.update.timeout",
  agent_update_incompatible_version: "agents.update.incompatible",
  agent_update_incompatible_platform: "agents.update.incompatible",
  agent_update_incompatible_api: "agents.update.incompatible",
  agent_update_insufficient_disk: "agents.update.insufficientDisk",
  agent_update_download_failed: "agents.update.downloadFailed",
  agent_update_msi_required: "agents.update.msiRequired",
  agent_update_version_mismatch: "agents.update.versionMismatch",
} as const;

function agentUpdateState(update: NonNullable<AgentItem["update"]>): string {
  if (update.status === "updating") return t("agents.update.updating", { version: update.version });
  if (update.status === "updated") return t("agents.update.updated");
  const reason = update.reason;
  const message = reason && Object.hasOwn(updateFailureMessages, reason)
    ? updateFailureMessages[reason as keyof typeof updateFailureMessages] : "agents.update.installFailed";
  return t("agents.update.failed", { reason: t(message) });
}

function agentCollectionState(
  agent: AgentItem,
  timeZone: string,
  observed?: AgentObservation,
  source?: ReturnType<typeof statusSources>[number],
  setupCheckedAtUtc?: string | null,
):
  { state: string; action: string; href?: string } {
  if (agent.status !== "active") return { state: t("agents.disabled"), action: EMPTY_VALUE };
  if (isApplyingCollectionPolicy(agent, observed, setupCheckedAtUtc)) return { state: t("agents.collectionApplying"), action: EMPTY_VALUE };
  const availability = agentAvailability(agent, observed, setupCheckedAtUtc);
  if (availability.state === "unknown") return { state: EMPTY_VALUE, action: EMPTY_VALUE };
  if (availability.state === "offline") {
    const state = availability.since ? t("agents.silentSince", { date: formatDateTime(availability.since, timeZone, { withYear: false }) }) : t("agents.notConnected");
    return { state, action: t("systemStatus.action.agent") };
  }
  const newerInventory = inventoryProvesNewerHeartbeat(agent, observed, setupCheckedAtUtc);
  const staleOfflineObserved = newerInventory && Boolean(observed) && agentAvailability(observed!).state === "offline";
  const effectiveSource = staleOfflineObserved ? undefined : source;
  if (availability.state === "silent") {
    const state = availability.since ? t("systemStatus.source.silent", { name: agentHostName(agent),
      time: formatDateTime(availability.since, timeZone, { withYear: false }) }) : effectiveSource?.state ?? t("agents.notConnected");
    return { state, action: effectiveSource?.action ?? t("systemStatus.action.agent") };
  }
  if (!agent.assigned_modules.some((module) => typeof module === "string" || module.enabled)) {
    const role = computerRole(agent);
    return { state: t("agents.connectedWithoutCollection"), action: t("agents.enableCollection"),
      href: role ? `/app/admin/plugins/${rolePlugins[role]}` : "/app/plugins" };
  }
  if (effectiveSource?.href) return { state: effectiveSource.state, action: effectiveSource.action };
  if (agent.collection_policy && agent.collection_policy.state !== "active") {
    return { state: t("collectionDiagnosis.paused"), action: t("collectionDiagnosis.resume") };
  }
  const useObserved = Boolean(observed) && !staleOfflineObserved;
  const issue = effectiveSource ? null : collectionDiagnosis(
    useObserved ? observed! : agent,
    timeZone,
    agent.collection_policy?.interval_seconds,
    useObserved ? setupCheckedAtUtc : agent.checked_at_utc,
  );
  if (issue) return issue;
  const count = auditDisabled(agent);
  if (count && !dcAuditFailure(agent)) return { state: pluralKey("agents.auditOffStatus", count), action: t("collectionDiagnosis.auditAction") };
  return { state: t("agents.working"), action: EMPTY_VALUE };
}

function collectionAction(status: ReturnType<typeof agentCollectionState>) {
  return status.href ? <a href={status.href} onClick={(event) => event.stopPropagation()}>{status.action}</a> : status.action;
}
function dcConnectionValue(
  agent: AgentItem,
  availability: AgentAvailability | undefined,
  timeZone: string,
) {
  if (agent.status !== "active") return t("agents.disabled");
  if (!availability || availability.state === "unknown") return EMPTY_VALUE;
  const lastSeen = formatDateTime(agent.last_seen, timeZone, { withYear: false });
  if (availability.state === "online" || availability.state === "silent") {
    return lastSeen !== EMPTY_VALUE ? `${t("agents.online")} · ${lastSeen}` : t("agents.online");
  }
  if (!agent.last_seen) return t("agents.notConnected");
  return lastSeen !== EMPTY_VALUE ? `${t("agents.offline")} · ${lastSeen}` : t("agents.offline");
}
function auditDisabled(agent: AgentItem): number | null {
  const report = agent.windows_audit;
  if (report?.policy_revision !== agent.policy_revision) return null;
  if (agentHasDcAudit(agent) && agent.collection_policy?.dc_audit_groups?.length) {
    const disabled = disabledDcSettings(agent);
    if (!agent.audit_plan_ready) return disabled.length || null;
    const tasks = agent.audit_plan_tasks?.flatMap(task => task.checks) ?? [];
    const missing = new Set([...disabled.map(row => row.subcategory), ...tasks.filter(check =>
      check.confirmed !== true && (check.state === "missing" || check.state === "managed_by_gpo" && check.confirmed === false))
      .map(check => check.name)]).size;
    return missing || (tasks.length && tasks.every(check => check.confirmed === true || check.state === "ok") ? 0 : null);
  }
  const families = agentHasDcAudit(agent) ? [report.families?.domain_controller] : Object.values(report.families ?? {});
  const rows = [...new Map(families.flatMap((family) => family?.required ?? []).filter((row) =>
    row.subcategory !== "domain_root_sacl").map((row) => [row.guid, row])).values()];
  const count = rows.filter(missingAuditSetting).length;
  return count || (rows.length && rows.every((row) => row.actual_success !== null && row.actual_failure !== null) ? 0 : null);
}
const backupKeySteps = {
  bind: "agents.dpapi.bind", search: "agents.dpapi.search",
  "SACL read": "agents.dpapi.read", "SACL write": "agents.dpapi.write",
  privilege: "agents.dpapi.privilege", "helper start": "agents.dpapi.start", "helper exit": "agents.dpapi.exit",
} as const;
function backupKeyFailure(value: unknown) {
  if (typeof value !== "string" || value.length > 192) return null;
  const match = /^Windows audit read-back failed\. DPAPI backup key ([A-Za-z ]+) \((?:[A-Za-z]+Exception, |Exception, )?HRESULT (0x[A-F0-9]{8})\)\.$/.exec(value);
  if (!match || !Object.hasOwn(backupKeySteps, match[1])) return null;
  return t(backupKeySteps[match[1] as keyof typeof backupKeySteps], { code: match[2] });
}
function dcAuditFailure(agent: AgentItem) {
  if (agent.status !== "active" || !agent.collection_policy?.manage_windows_audit) return null;
  const report = agent.windows_audit;
  if (report?.policy_revision !== agent.policy_revision) return null;
  const policy = auditGroupPolicyStatus(report);
  if (policy || !agentHasDcAudit(agent)) return policy;
  const templateError = templateFailure(report.dc_settings?.find(item => item.name === "certificate_templates_sacl"));
  if (templateError) return templateError;
  const key = report.dc_settings?.find(item => item.name === "dpapi_backup_key_sacl");
  if (key && report.management_state === "blocked" && agent.collection_policy.audit_dpapi_backup_key_sacl) {
    if (key.state === "unavailable" && key.enabled === null) return t("agents.dpapi.notFound");
    if ("windows_audit_readback_error" in report && ["unknown", "access_denied"].includes(key.state)) {
      const failure = backupKeyFailure(report.windows_audit_readback_error);
      if (failure) return failure;
    }
  }
  const rows = report.families?.domain_controller?.required.filter((row) => row.subcategory !== "domain_root_sacl");
  if (!rows?.length) return null;
  const missing = rows.filter(missingAuditSetting);
  if (report.management_state === "blocked" || missing.length ||
      rows.some((row) => row.actual_success === null || row.actual_failure === null)) return t("agents.auditApplyFailed");
  return null;
}
const moduleId = (module: AgentItem["assigned_modules"][number]) => typeof module === "string" ? module : module.module_id;
const moduleEnabled = (agent: AgentItem, id: string) => agent.assigned_modules.some(module =>
  moduleId(module) === id && (typeof module === "string" || module.enabled));
function computers(items: AgentItem[], observations: Map<string, AgentObservation>) {
  const hosts = new Map<string, AgentItem>();
  for (const item of items) {
    const previous = hosts.get(item.host_id);
    const preferred = observations.get(item.host_id)?.id;
    if (previous && previous.id === preferred) continue;
    if (!previous || item.id === preferred || item.status === "active" && previous.status !== "active" ||
      item.status === previous.status && Date.parse(item.last_seen ?? item.created_at ?? "1970-01-01") >
        Date.parse(previous.last_seen ?? previous.created_at ?? "1970-01-01")) hosts.set(item.host_id, item);
  }
  return [...hosts.values()];
}

function AgentsContent() {
  const access = useEffectiveAccess();
  const { timeZone } = useTimeZone();
  const client = useQueryClient();
  const router = useRouter();
  const location = useRouterState({ select: (state) => state.location });
  const routeAgentId = useMatch({ from: "/agents/$agentId", shouldThrow: false, select: (match) => match.params.agentId });
  const params = new URLSearchParams(location.searchStr);
  const selectedId = routeAgentId ?? params.get("agent_id") ??
    (location.hash.startsWith("agent-") ? location.hash.slice(6) : undefined);
  const openPasswordDomain = params.get("configure") === "password-domain";
  const inventory = useInfiniteQuery({ queryKey: ["admin-agents", "pages"], initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) => api.agents(undefined, pageParam), getNextPageParam: (page) => page.next_cursor ?? undefined, refetchInterval: 15_000 });
  const inventoryItems = inventory.data?.pages.flatMap((page) => page.items) ?? [];
  const listed = inventoryItems.find((item) => item.id === selectedId);
  const card = useQuery({ queryKey: ["admin-agents", "card", selectedId], queryFn: () => api.agents(selectedId),
    enabled: !!selectedId && !listed && !inventory.isLoading, refetchInterval: 15_000 });
  const selected = listed ?? card.data?.items.find((item) => item.id === selectedId);
  const setup = useAgentSetup();
  const health = setup.isError ? null : setup.data?.agent_collection;
  const setupCheckedAt = health?.checked_at_utc;
  const observations = agentObservations(health);
  const sources = new Map(statusSources(health?.diagnostics ? null : health, setup.data?.domains ?? [], timeZone).map((row) => [row.id, row]));
  const observed = (agent: AgentItem) => agentObservationFor(agent, observations);
  const collectionState = (agent: AgentItem) => {
    const observation = observed(agent);
    return agentCollectionState(agent, timeZone, observation, observation ? sources.get(observation.id) : sources.get(agent.id), setupCheckedAt);
  };
  const rawCounts = agentCounts(health);
  const [probe, setProbe] = useState<{ id: string; previous?: string }>();
  const [cardView, setCardView] = useState<{ id: string | undefined; tab: string }>();
  const cardTab = cardView && cardView.id === selectedId ? cardView.tab
    : openPasswordDomain ? "collection" : params.get("configure") === "audit" ? "audit" : "status";
  const [enrollment, setEnrollment] = useState("keys");
  const subject = [access?.subject.type, access?.subject.id, access?.subject.username];
  const installerSession = JSON.stringify(subject);
  const sessionKey = JSON.stringify([...subject, access?.evaluated_at_utc]);
  const [consoleSession, setConsoleSession] = useState(() =>
    params.get("register") === "1" ? installerSession : undefined);
  const [registrationView, setRegistrationView] = useState<"installer" | "settings">("installer");
  // Returning from a card in a new tab may refresh access while the installer waits.
  const registrationOpen = consoleSession === (registrationView === "installer" ? installerSession : sessionKey);
  const filterParam = params.get("filter");
  const filter: AgentFilter = filterParam === "silent" || filterParam === "auditOff" || filterParam === "disabled" ? filterParam : "all";
  const listSearch = () => {
    const search = new URLSearchParams(location.searchStr);
    for (const key of ["agent_id", "configure", "enable", "register"]) search.delete(key);
    return Object.fromEntries(search);
  };
  const setQuickFilter = (value: AgentFilter) => {
    const search = listSearch();
    if (value === "all") delete search.filter; else search.filter = value;
    void router.navigate({ to: "/agents", search, replace: true, resetScroll: false });
  };
  const closeCard = () => {
    setProbe(undefined);
    if (location.state.fromAgentList && router.history.canGoBack()) router.history.back();
    else void router.navigate({ to: "/agents", search: listSearch(), replace: true, resetScroll: false });
  };
  const action = useMutation({ mutationFn: ({ kind, body }: { kind: "modules" | "disable" | "revoke" | "rights-probe" | "policy" | "remove" | "role"; body: Record<string, unknown> }) => api.agentAction(kind, body),
    onSuccess: async () => {
      void client.invalidateQueries({ queryKey: ["setup-status"] });
      await client.invalidateQueries({ queryKey: ["admin-agents"] });
    } });
  const actionError = action.error;
  const actionErrorMessage = actionError instanceof Error ? actionError.message : "";
  const workstationProfileError = actionError instanceof ApiResponseError && actionError.code === "workstation_journal_profile_unsupported";
  const allowedIds = workstationProfileError ? actionError.payload?.allowed_event_ids : undefined;
  const allowedIdsText = Array.isArray(allowedIds) ? allowedIds.filter(Number.isSafeInteger).join(", ") : "";
  const actionErrorKey = actionError instanceof ApiResponseError && actionError.code === "agent_module_unsupported" ? "agents.moduleUnsupported"
    : workstationProfileError ? "agents.invalidPolicy"
    : actionErrorMessage === PASSWORD_DETECTION_DOMAIN_UNAVAILABLE || actionError instanceof ApiResponseError &&
        actionError.code === "password_detection_domain_unavailable" ? "agents.passwordDomain.unavailable" : "agents.actionError";
  const date = (value?: string | null) => formatDateTime(value, timeZone);
  const items = computers(inventoryItems.filter((agent) => agent.status !== "replaced"), observations);
  const oldAgents = inventoryItems.filter((agent) => agent.status === "replaced" && !agent.removal).map((agent) => ({ ...agent, name: agentHostName(agent) }));
  const rejections = inventory.data?.pages[0]?.rejected_enrollments ?? [];
  const groups = {
    all: [...items.filter((item) => item.status === "active"), ...rejections],
    silent: items.filter((item) => {
      if (item.status !== "active") return false;
      const observation = observed(item);
      return !isApplyingCollectionPolicy(item, observation, setupCheckedAt) && isSilentAgent(item, observation, setupCheckedAt);
    }),
    auditOff: items.filter(item => {
      if (item.status !== "active") return false;
      const observation = observed(item);
      return (auditDisabled(item) ?? 0) > 0 || (observation?.policy_revision === item.policy_revision
        && disabledDcSettings(observation).length > 0);
    }),
    disabled: items.filter((item) => item.status !== "active"),
  };
  let onlineDelta = 0;
  let silentDelta = 0;
  for (const item of items) {
    if (item.status !== "active") continue;
    const observation = observed(item);
    if (!observation) continue;
    const oldAvail = agentAvailability(observation);
    const oldSilent = isSilentAgent(observation);
    const oldOnline = oldAvail.state === "online";
    const newApplying = isApplyingCollectionPolicy(item, observation, setupCheckedAt);
    const newAvail = agentAvailability(item, observation, setupCheckedAt);
    const newSilent = !newApplying && isSilentAgent(item, observation, setupCheckedAt);
    const newOnline = newAvail.state === "online";
    if (oldSilent !== newSilent) silentDelta += newSilent ? 1 : -1;
    if (oldOnline !== newOnline) onlineDelta += newOnline ? 1 : -1;
  }
  const counts = rawCounts ? {
    total: rawCounts.total,
    online: Math.max(0, rawCounts.online + onlineDelta),
    silent: Math.max(0, rawCounts.silent + silentDelta),
  } : null;
  const columns: TableColumn<InventoryRow>[] = [
    { key: "host_name", label: t("agents.hostName"), render: (row) => "reason" in row ? row.reported_hostname || EMPTY_VALUE : agentHostName(row) },
    { key: "agent_version", label: t("agents.version"), render: (row) => "reason" in row ? EMPTY_VALUE : row.agent_version || EMPTY_VALUE },
    ...(groups[filter].some((row) => !("reason" in row) && row.update) ? [{
      key: "update", label: t("agents.updateState"), render: (row: InventoryRow) => "reason" in row || !row.update ? EMPTY_VALUE : agentUpdateState(row.update),
    }] : []),
    { key: "role", label: t("agents.computerRole"), render: (row) => {
      return "reason" in row ? EMPTY_VALUE : roleLabel(row);
    } },
    { key: "status", label: t("agents.status"), render: (row) => "reason" in row ? t("agents.notConnected") : collectionState(row).state },
    { key: "action", label: t("systemStatus.action"), render: (agent) => {
      if ("reason" in agent) return t(Object.hasOwn(enrollmentReasons, agent.reason)
        ? enrollmentReasons[agent.reason as keyof typeof enrollmentReasons] : "agents.enrollmentReason.rejected");
      const reason = agent.certificate_rejection_reason;
      return reason && Object.hasOwn(certificateRejectionActions, reason)
        ? t(certificateRejectionActions[reason]) : collectionAction(collectionState(agent));
    } },
    { key: "last_seen", label: t("agents.lastData"), kind: "datetime", render: (row) => {
      const time = "reason" in row ? row.occurred_at : row.last_seen;
      return <span title={date(time)}>{formatDateTime(time, timeZone, { withYear: false })}</span>;
    } },
    { key: "last_packet_at", label: t("systemStatus.lastData"), kind: "datetime", render: (row) =>
      "reason" in row ? EMPTY_VALUE : <span title={date(row.last_packet_at)}>
        {formatDateTime(row.last_packet_at, timeZone, { withYear: false })}
      </span> },
    { key: "windows_audit", label: t("agents.windowsAudit"), render: (agent) => {
      if ("reason" in agent) return EMPTY_VALUE;
      if (isApplyingCollectionPolicy(agent, observed(agent), setupCheckedAt)) return t("agents.collectionApplying");
      const count = auditDisabled(agent);
      return dcAuditFailure(agent) ?? (count === null ? "—" : count ? t("agents.auditDisabledCount", { count }) : t("agents.auditConfigured"));
    } },
  ];
  const quickFilters = ["all", "silent", "auditOff", "disabled"] as const;
  const addButton = <Button variant="primary" onClick={() => { setRegistrationView("installer"); setConsoleSession(installerSession); }}>{t("agents.addComputer")}</Button>;
  const closeRegistration = () => {
    setConsoleSession(undefined);
    if (params.has("register")) void router.navigate({ to: "/agents", search: listSearch(), replace: true, resetScroll: false });
  };
  const registrationTabs = [
    { key: "keys", label: t("agents.console.keys") },
    { key: "limits", label: t("agents.console.limits") },
    { key: "manual", label: t("agents.manualEnrollment") },
    ...(access?.platform_owner ? [{ key: "group", label: t("agents.deployment.title") }] : []),
  ];
  const result = selected?.rights_probe.last_result;
  const probeResult = selected && probe?.id === selected.id && result && (!probe.previous || Date.parse(result.reported_at) > Date.parse(probe.previous)) &&
    result.policy_revision === selected.policy_revision ? result : undefined;
  const probePending = selected?.rights_probe.pending || action.isPending && action.variables?.kind === "rights-probe" &&
    action.variables.body.agent_id === selectedId;
  const selectedObserved = selected && observed(selected);
  const selectedAvailability = selected && agentAvailability(selected, selectedObserved, setupCheckedAt);
  const selectedApplying = Boolean(selected && isApplyingCollectionPolicy(selected, selectedObserved, setupCheckedAt));
  const selectedState = selected && collectionState(selected);
  const auditRole = selected && computerRole(selected);
  const hasDcModule = Boolean(selected?.assigned_modules.some((module) => moduleId(module) === "sli.windows.ad-dc"));
  const isDcCard = Boolean(selected && (auditRole === "domain_controller" || (!auditRole && hasDcModule)));
  const dcAudit = selected && auditRole === "domain_controller" && agentHasDcAudit(selected);
  const workstationAudit = selected && auditRole === "workstation" && moduleEnabled(selected, "sli.workstations");
  const fileAudit = selected && auditRole === "file_server" && moduleEnabled(selected, "sli.file-audit");
  const npsAudit = selected?.assigned_modules.some(module => ["sli.vpn-nps", "sli.radius-accounting"].includes(moduleId(module)));
  const workstationPlan = workstationAudit && (selected?.rights_probe.workstation_audit_client_v1
    || selected?.collection_policy?.workstation_audit_groups !== undefined);
  const showAudit = selected && (auditRole || npsAudit || selected.windows_audit?.policy_revision !== undefined);
  const tabs = [
    { key: "status", label: t("agents.status") },
    { key: "collection", label: t("agents.collection") },
    ...(showAudit ? [{ key: "audit", label: t("agents.windowsAudit") }] : []),
    ...(selected?.policy_audit?.length || selected?.policy_audit_next_cursor ? [{ key: "history", label: t("agents.audit") }] : []),
  ];
  const activeCardTab = tabs.some(({ key }) => key === cardTab) ? cardTab : "status";
  const showEventAge = activeCardTab === "status" && isDcCard && !!selected && securityEventAgeCardEligible(selected)
    && !(listed ? inventory.isError : card.isError)
    && Boolean(access?.platform_owner || access?.capabilities.includes("access.manage"));
  const eventAge = useQuery({
    queryKey: ["agent-event-age", sessionKey, selected?.id, selected?.policy_revision],
    queryFn: ({ signal }) => api.agentEventAge(selected!.id, signal),
    enabled: showEventAge, retry: false, refetchInterval: 30_000, gcTime: 0,
  });
  const ageSample = !eventAge.isError && eventAge.data?.state === "ok"
    ? validSecurityEventAge(eventAge.data.items.find((sample) =>
      sample.agent_id === selected?.id && sample.policy_revision === selected?.policy_revision), eventAge.data.checked_at_utc)
    : undefined;
  const more = inventory.hasNextPage ? <Button disabled={inventory.isFetchingNextPage}
    onClick={() => { void inventory.fetchNextPage(); }}>{t(inventory.isFetchingNextPage ? "table.loadingMore" : "table.loadMore")}</Button> : null;
  const silentCount = counts?.silent;
  const auditOffCount = groups.auditOff.length;
  const disabledCount = groups.disabled.length;
  const roleDistribution = new Map<string, number>();
  const versionDistribution = new Map<string, number>();
  for (const agent of items) {
    const r = roleLabel(agent);
    if (r && r !== EMPTY_VALUE) roleDistribution.set(r, (roleDistribution.get(r) ?? 0) + 1);
    const v = agent.agent_version?.trim();
    if (v) versionDistribution.set(v, (versionDistribution.get(v) ?? 0) + 1);
  }
  const topAgentRoles = [...roleDistribution.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4);
  const maxAgentRole = Math.max(1, ...topAgentRoles.map(([, c]) => c));
  const topAgentVersions = [...versionDistribution.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4);
  const maxAgentVersion = Math.max(1, ...topAgentVersions.map(([, c]) => c));
  return <section className="sli-ds-report" data-agents-page>
    <PageHeader title={t("agents.title")} actions={<>
      <Button onClick={() => { setEnrollment("keys"); setRegistrationView("settings"); setConsoleSession(sessionKey); }}>{t("agents.registrationSettings")}</Button>
      {addButton}
    </>}/>
    {!inventory.isLoading && items.length > 0 ? (
      <section className="sli-ds-flagship-grid-3" data-agents-noc-strip>
        <FlagshipCard title={t("flagship.agents.availability")} count={counts ? `${formatNumber(counts.online)}/${formatNumber(counts.total)}` : EMPTY_VALUE}>
          {counts && <SegmentedHealthBar fail={counts.silent} ok={counts.online} info={disabledCount} warn={0} />}
          <div className="sli-ds-kv-grid">
            <div className="sli-ds-kv-grid__item">
              <span className="sli-ds-kv-grid__label">{t("agents.online")}</span>
              <span className="sli-ds-kv-grid__val">{counts ? formatNumber(counts.online) : t("systemStatus.notCollected")}</span>
            </div>
            <div className="sli-ds-kv-grid__item">
              <span className="sli-ds-kv-grid__label">{t("agents.quick.silent")}</span>
              <span className="sli-ds-kv-grid__val" data-tone={silentCount ? "danger" : undefined}>{silentCount == null ? t("systemStatus.notCollected") : formatNumber(silentCount)}</span>
            </div>
            <div className="sli-ds-kv-grid__item">
              <span className="sli-ds-kv-grid__label">{t("agents.quick.auditOff")}</span>
              <span className="sli-ds-kv-grid__val" data-tone={auditOffCount > 0 ? "warning" : undefined}>{formatNumber(auditOffCount)}</span>
            </div>
            <div className="sli-ds-kv-grid__item">
              <span className="sli-ds-kv-grid__label">{t("agents.quick.disabled")}</span>
              <span className="sli-ds-kv-grid__val">{formatNumber(disabledCount)}</span>
            </div>
          </div>
        </FlagshipCard>

        <FlagshipCard title={t("flagship.agents.fleet")} count={formatNumber(items.length)}>
          <div className="sli-ds-matrix">
            {topAgentRoles.length > 0 ? topAgentRoles.map(([roleName, cnt]) => {
              const pct = Math.max(8, Math.round((cnt / maxAgentRole) * 100));
              return (
                <div key={roleName} className="sli-ds-matrix__row sli-ds-matrix__row--stacked" style={{ cursor: "default" }}>
                  <div className="sli-ds-matrix__row--split"><span>{roleName}</span>
                    <span className="sli-ds-matrix__num">{formatNumber(cnt)}</span></div>
                  <div className="sli-ds-bar-track">
                    <div className="sli-ds-bar-fill" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            }) : <div className="sli-ds-muted">{EMPTY_VALUE}</div>}
          </div>
        </FlagshipCard>

        <FlagshipCard title={t("flagship.agents.versions")} count={formatNumber(versionDistribution.size)}>
          <div className="sli-ds-matrix">
            {topAgentVersions.length > 0 ? topAgentVersions.map(([ver, cnt]) => {
              const pct = Math.max(8, Math.round((cnt / maxAgentVersion) * 100));
              return (
                <div key={ver} className="sli-ds-matrix__row" style={{ cursor: "default" }} title={ver}>
                  <span className="sli-ds-matrix__label sli-ds-mono">{`v${ver} · ${formatNumber(cnt)}`}</span>
                  <div className="sli-ds-bar-track">
                    <div className="sli-ds-bar-fill" style={{ width: `${pct}%` }} />
                  </div>
                  <span className="sli-ds-matrix__num" data-tone="muted">{formatNumber(cnt)}</span>
                </div>
              );
            }) : <div className="sli-ds-muted">{EMPTY_VALUE}</div>}
          </div>
        </FlagshipCard>
      </section>
    ) : null}
    <FilterChips label={t("agents.title")} value={filter}
      items={quickFilters.map((key) => ({ key, label: t(`agents.quick.${key}`), count: String(key === "all" ? counts?.total ?? groups.all.length - rejections.length
        : key === "silent" ? counts ? counts.silent : groups.silent.length : groups[key].length) }))}
      onChange={(key) => { const next = quickFilters.find((item) => item === key); if (next) setQuickFilter(next); }}/>
    {inventory.isLoading ? <StateView state="loading"/> : inventory.isLoadingError ? <div><p role="alert">{t("agents.loadError")}</p><button className="sli-ds-button" onClick={() => void inventory.refetch()}>{t("state.retry")}</button></div>
      : groups[filter].length ? <div className="sli-ds-report__views"><DataTable key={filter} localPagination rows={groups[filter]}
        preferenceKey="admin.agents" density="standard" densityOptions={["compact", "standard"]}
        columns={columns.map((column) => ({ ...column, hiddenByDefault: column.key === "host_name" ? undefined : false }))}
        rowKey={(row) => "reason" in row ? `enrollment-${row.id}` : row.id} canActivateRow={(row) => !("reason" in row)}
        onRowClick={(row) => {
          action.reset();
          setCardView({ id: row.id, tab: "status" });
          void router.navigate({ to: "/agents/$agentId", params: { agentId: row.id }, search: listSearch(),
            state: { fromAgentList: true }, resetScroll: false });
        }} selectedKey={selectedId} caption={t("agents.title")} footerControls={more}/></div>
      : more ?? (items.length || rejections.length ? <p>{t("agents.noMatches")}</p>
      : <div><p>{t("agents.emptyComputers")}</p>{addButton}</div>)}
    {inventory.isFetchNextPageError && <p role="alert">{t("agents.loadError")}</p>}
    <OldAgentsTable agents={oldAgents} canRemove={Boolean(access?.platform_owner)}/>
    {registrationOpen && registrationView === "installer" && <AgentConsoleEnrollment onClose={closeRegistration}/>}
    {selected ? <DetailDrawer open size="wide" title={agentHostName(selected)} onClose={closeCard}
      className={activeCardTab === "audit" ? "sli-agent-audit-drawer" : undefined}
      headerActions={<AgentActions key={selected.id} agent={selected} busy={action.isPending} canRemove={Boolean(access?.platform_owner)}
        openAudit={workstationPlan || (npsAudit && !dcAudit && !fileAudit && !workstationAudit)
          ? () => setCardView({ id: selectedId, tab: "audit" }) : undefined}
        timeZone={timeZone} change={(kind, body) => {
          if (kind === "rights-probe") {
            setProbe({ id: selected.id, previous: selected.rights_probe.last_result?.reported_at });
            setCardView({ id: selected.id, tab: "status" });
          }
          action.mutate({ kind, body });
        }}/>}>
      <Tabs items={tabs} active={activeCardTab} onChange={(tab) => setCardView({ id: selectedId, tab })}><TabList label={agentHostName(selected)}/><TabPanel>
      {activeCardTab === "status" ? <section>
        <FactList facts={[
          ...(isDcCard ? [
            { label: t("agents.connection"), value: dcConnectionValue(selected, selectedAvailability, timeZone) },
            { label: t("agents.version"), value: selected.agent_version || EMPTY_VALUE },
            { label: t("agents.lastSecurityEvent"), value: showEventAge && !eventAge.isPending ? securityEventCardTime(ageSample, timeZone) : EMPTY_VALUE },
            ...(selected.update ? [{ label: t("agents.updateState"), value: agentUpdateState(selected.update) }] : []),
          ] : [
            { label: t("agents.connection"), value: selected.status !== "active" ? t("agents.disabled")
              : selectedAvailability?.state === "unknown" ? EMPTY_VALUE
              : selectedAvailability?.state === "online" || selectedAvailability?.state === "silent" ? t("agents.online")
              : selected.last_seen ? t("agents.offline") : t("agents.notConnected") },
            { label: t("agents.version"), value: selected.agent_version || EMPTY_VALUE },
            ...(selected.update ? [{ label: t("agents.updateState"), value: agentUpdateState(selected.update) }] : []),
            { label: t("agents.lastData"), value: selected.last_seen ? date(selected.last_seen) : t("agents.notConnected") },
            { label: t("systemStatus.lastData"), value: date(selected.last_packet_at) },
          ]),
          ...selected.assigned_modules.flatMap((module) => typeof module !== "string" && module.enabled && module.error_code === "agent_module_unsupported"
            ? [{ label: agentModuleName(module.module_id), value: t("agents.moduleUnsupported") }] : []),
          { label: t("agents.computerRole"), value: selected.windows_product_type || selected.dc_role_confirmation ? roleLabel(selected) :
            <Select id="agent-machine-role" label={t("agents.computerRole")} value={computerRole(selected)}
              options={Object.entries(machineRoles).map(([value, label]) => ({ value, label: t(label) }))}
              disabled={selected.status !== "active" || action.isPending}
              onChange={(role) => { if (role && role !== computerRole(selected)) action.mutate({ kind: "role", body: { agent_id: selected.id, machine_role: role } }); }}/> },
          ...(probePending || probeResult ? [{ label: t("agents.probe"), value: <span role="status">{probePending ? t("agents.probePending")
            : probeResult && `${date(probeResult.reported_at)} — ${t(probeResult.status === "allowed" ? "agents.probeAllowed"
              : probeResult.status === "denied" ? "agents.probeDenied" : "agents.probeUnavailable")}`}</span> }] : []),
        ]}/>
        {selectedApplying ? <p role="status">{t("agents.collectionApplying")}</p>
          : selectedState && selectedState.action !== EMPTY_VALUE ? <p>{selectedState.state}. {collectionAction(selectedState)}</p> : null}
        {computerRole(selected) === "file_server" ? <a href="/app/report/file-audit.overview?tab=overview">{t("file-audit.screen.overview")}</a> : null}
        {selected.workstation_foreign_machine_count != null && selected.workstation_foreign_machine_count > 0
          ? <p>{t("agents.foreignMachineCount", { count: selected.workstation_foreign_machine_count })}</p> : null}
        <AgentRemovalStatus removal={selected.removal}/>
        {!(listed ? inventory.isError : card.isError)
          && (access?.platform_owner || access?.capabilities.includes("access.manage"))
          && isDcCard && hasDcModule
          ? <AgentDcGapHistory key={JSON.stringify([sessionKey, selected.id, selected.policy_revision, timeZone])}
            agentId={selected.id} sessionKey={sessionKey} timeZone={timeZone}/> : null}
        {selected.certificates.length ? <AgentTechnicalDetails key={`technical:${selected.id}`} agent={selected} timeZone={timeZone}/> : null}
      </section> : null}
      {activeCardTab === "collection" ? <section>
        {showAudit ? <Button onClick={() => setCardView({ id: selectedId, tab: "audit" })}>{t(dcAudit ? "agents.auditPlan.title" : "agents.windowsAudit")}</Button> : null}
        {selectedApplying ? <p role="status">{t("agents.collectionApplying")}</p> : null}
        <AgentCollectionControls key={selected.id} agent={selected} busy={action.isPending} timeZone={timeZone}
          save={(body) => action.mutateAsync({ kind: "policy", body })} openPasswordDomain={openPasswordDomain}/>
        {selected.eventlog_diagnostics?.items.length ? <AgentEventlogDiagnostics agent={selected} timeZone={timeZone}/> : null}
        {selected.delivery_diagnostics ? <AgentDeliveryDiagnostics agent={selected} timeZone={timeZone} recoveryAvailable={Boolean(access?.platform_owner)}/> : null}
        {access?.platform_owner && selected.delivery_diagnostics?.items.some((item) => !item.resolved_at_utc && ["agent_sequence_gap", "agent_cursor_mismatch"].includes(item.error_code)) ? <AgentSequenceRecovery agentId={selected.id} hostName={agentHostName(selected)} canRecover active={selected.status === "active"} timeZone={timeZone}/> : null}
      </section> : null}
      {activeCardTab === "audit" ? <section>
        {dcAudit ? <AgentAuditTable key={selected.id} agent={selected}
          enable={params.get("configure") === "audit" && params.get("agent_id") === selected.id ? params.get("enable") ?? "" : ""}
          options={inventory.data?.pages[0]?.audit_plan_options ?? card.data?.audit_plan_options}
          canManage={Boolean(access?.platform_owner || access?.capabilities.includes("access.manage"))} busy={action.isPending} timeZone={timeZone}
          onSaved={async () => {
            void client.invalidateQueries({ queryKey: ["setup-status"] });
            await client.invalidateQueries({ queryKey: ["admin-agents"] });
          }}/> : null}
        {workstationAudit && selected.status === "active" && (access?.platform_owner || access?.capabilities.includes("access.manage"))
          ? <WorkstationAuditPlanControls key={`workstation-audit:${sessionKey}:${selected.id}`} sessionKey={sessionKey} agent={selected}
            canManage={Boolean(access?.platform_owner || access?.capabilities.includes("access.manage"))} busy={action.isPending} timeZone={timeZone}
            onSaved={async () => {
              void client.invalidateQueries({ queryKey: ["setup-status"] });
              await client.invalidateQueries({ queryKey: ["admin-agents"] });
            }}/>
          : null}
        {!selected.dc_role_confirmation && !(workstationAudit && selected.status === "active")
          && (dcAudit || (auditRole === "workstation" || auditRole === "domain_controller")
            && (selected.firewall_audit_plan_v1 || selected.firewall_audit_restore_incompatible
              || selected.workstation_firewall_collection_suspended))
          && (access?.platform_owner || access?.capabilities.includes("access.manage"))
          ? <FirewallAuditPlanControls sessionKey={sessionKey} agent={selected} busy={action.isPending} timeZone={timeZone}
            onlyWhenActionNeeded={auditRole === "domain_controller"}
            onSaved={async () => {
              void client.invalidateQueries({ queryKey: ["setup-status"] });
              await client.invalidateQueries({ queryKey: ["admin-agents"] });
            }}/>
          : null}
        {auditRole === "file_server" && (fileAudit || !npsAudit)
          ? <p>{t(fileAudit ? "agents.auditWhy.role.fileServer" : "agents.auditWhy.role.fileServerDisabled")}</p> : null}
        {fileAudit ? <a href="/app/report/file-audit.overview?tab=audit-state">{t("pluginPage.auditResources")}</a> : null}
        {selected.status === "active" && !selected.certificate_reissue_required
          && ((selected.machine_role === "file_server" && selected.windows_product_type === "ServerNT")
            || (selected.machine_role === "domain_controller" && dcAudit && selected.windows_product_type === "LanmanNT"))
          && (access?.platform_owner || ["access.manage", "events.view", "field.technical", "field.security"].every(capability => access?.capabilities.includes(capability)))
          ? <CertificateAuthorityStatus key={JSON.stringify([sessionKey, selected.id, selected.policy_revision])}
            sessionKey={sessionKey} agentId={selected.id} revision={selected.policy_revision} timeZone={timeZone}/> : null}
        {npsAudit ? <AgentNpsAudit key={selected.id} agent={selected} timeZone={timeZone}
          onSaved={async () => { await client.invalidateQueries({ queryKey: ["admin-agents"] }); }}/> : null}
        {!dcAudit && !auditRole && !npsAudit || auditRole === "domain_controller" && !dcAudit || auditRole === "workstation" && !workstationAudit
          ? <p>{t("agents.auditWhy.role.unassigned")}</p> : null}
      </section> : null}
      {activeCardTab === "history" ? <AgentHistory key={selected.id} agent={selected} timeZone={timeZone}/> : null}
      </TabPanel></Tabs>
      {action.isError ? <p role="alert">
        {t(actionErrorKey)}
        {allowedIdsText ? <> {t("agents.allowIds")}: {allowedIdsText}.</> : null}
      </p> : null}
    </DetailDrawer> : selectedId ? <DetailDrawer open size="wide" title={t("agents.hostName")} onClose={closeCard}>
      {inventory.isLoading || card.isLoading ? <StateView state="loading"/> : card.isError ? <div>
        <span role="alert">{t("agents.cardLoadError")}</span>{" "}
        <Button onClick={() => void card.refetch()}>{t("state.retry")}</Button>
      </div> : <p>{t("agents.cardMissing")}</p>}
    </DetailDrawer> : null}
    {registrationOpen && registrationView === "settings" ? <DetailDrawer open size="wide" title={t("agents.registrationSettings")} onClose={closeRegistration}>
      <Tabs items={registrationTabs} active={enrollment} onChange={setEnrollment}>
        <TabList label={t("agents.registrationSettings")}/><TabPanel>
          {enrollment === "keys" && <AgentRegistrationKeys activeTotal={counts?.total} sessionKey={sessionKey} timeZone={timeZone}/>}
          {enrollment === "limits" && <AgentRegistrationLimits sessionKey={sessionKey} timeZone={timeZone}/>}
          {enrollment === "manual" && <ManualEnrollment key={sessionKey} timeZone={timeZone}/>}
          {enrollment === "group" && access?.platform_owner && <AgentDeploymentPanel key={sessionKey} expanded agents={items}/>}
        </TabPanel>
      </Tabs>
    </DetailDrawer> : null}
  </section>;
}

function ManualEnrollment({ timeZone }: { timeZone: string }) {
  const [host, setHost] = useState("");
  const [replacementName, setReplacementName] = useState("");
  const [fingerprint, setFingerprint] = useState("");
  const [ttl, setTtl] = useState(900);
  // Secrets live only in this mounted page, never in the query/mutation cache.
  const [token, setToken] = useState<AgentEnrollmentToken | null>(null);
  const [creating, setCreating] = useState(false);
  const [tokenError, setTokenError] = useState(false);
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const date = (value?: string | null) => formatDateTime(value, timeZone);
  const createToken = async (event: FormEvent) => {
    event.preventDefault();
    setToken(null); setTokenError(false); setCopied(false); setCopyError(false); setCreating(true);
    try { setToken(await api.createAgentToken({ host_id: host.trim(), key_fingerprint: fingerprint.trim(), ttl_seconds: ttl,
      ...(replacementName.trim() ? { registration_host_name: replacementName.trim() } : {}) })); }
    catch { setTokenError(true); }
    finally { setCreating(false); }
  };
  const copyToken = async () => {
    if (!token) return;
    try { await navigator.clipboard.writeText(token.token); setCopied(true); setCopyError(false); }
    catch { setCopied(false); setCopyError(true); }
  };
  return <>
    <form className="sli-ds-filters" onSubmit={(event) => { void createToken(event); }}>
      <h2 className="sli-ds-section-title">{t("agents.enrollmentTitle")}</h2>
      <div className="sli-ds-filters__fields" data-align="start">
        <div className="sli-ds-field"><label htmlFor="agent-host">{t("agents.host")}</label><input id="agent-host" aria-describedby="agent-host-help" required pattern="[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}" value={host} onChange={(event) => setHost(event.target.value)}/><small id="agent-host-help">{t("agents.hostHelp")}</small></div>
        <div className="sli-ds-field"><label htmlFor="agent-replacement-name">{t("agents.replacementName")}</label><input id="agent-replacement-name" maxLength={253} value={replacementName} onChange={(event) => setReplacementName(event.target.value)}/></div>
        <div className="sli-ds-field"><label htmlFor="agent-key">{t("agents.fingerprint")}</label><input id="agent-key" aria-describedby="agent-key-help" required pattern="[0-9a-f]{64}" value={fingerprint} onChange={(event) => setFingerprint(event.target.value)}/><small className="sli-ds-field__help" id="agent-key-help">{t("agents.fingerprintHelp")}</small></div>
        <div className="sli-ds-field"><label htmlFor="agent-ttl">{t("agents.ttl")}</label><input id="agent-ttl" type="number" required min={60} max={3600} value={ttl} onChange={(event) => setTtl(Number(event.target.value))}/></div>
      </div>
      <button className="sli-ds-button" type="submit" disabled={creating}>{t("agents.createToken")}</button>
      {tokenError ? <p role="alert">{t("agents.actionError")}</p> : null}
    </form>
    {token ? <Note title={t("agents.tokenOnce")}><p>{t("agents.expires", { date: date(token.expires_at) })}</p><pre className="sli-ds-pre">{token.token}</pre>
      <button className="sli-ds-button" onClick={() => { void copyToken(); }}>{t("agents.copy")}</button>
      <button className="sli-ds-button" onClick={() => { setToken(null); setCopied(false); setCopyError(false); }}>{t("agents.dismiss")}</button>
      {copied ? <p role="status">{t("agents.copied")}</p> : null}{copyError ? <p role="alert">{t("agents.copyError")}</p> : null}
    </Note> : null}
  </>;
}

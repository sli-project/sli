import { ApiResponseError, type AgentItem } from "../../api/client";
import type { AgentAuditPlanInput, AgentAuditPlanOption, DcAuditSetting } from "../../api/agent-audit-types";
import { t, type MessageKey } from "../../i18n";
import { ru } from "../../i18n/ru";
import { authenticationPolicyChannel, dcFirewallChannel, smbAuditChannel } from "./agent-actions";

export const defaultDcAuditGroups = [
  "logons", "accounts", "share_changes", "directory_changes", "replication", "policy_changes", "scheduled_tasks",
  "processes", "powershell", "dns", "dfsr", "ldap_audit", "kerberos_certificates", "group_policy",
] as const;

export const hostIntegrityGroups = ["boot_configuration", "code_integrity", "device_installation"] as const;
export const firewallGroups = ["firewall_policy", "firewall_blocks", "firewall_operational"] as const;
export const collectionOnlyGroups: readonly string[] = ["ldap_audit", "kerberos_certificates", "boot_configuration", ...firewallGroups];

export const confirmationMessages = {
  available: "agents.auditPlan.roleConfirmHelp",
  pending: "agents.auditPlan.rolePending",
  verify_source: "agents.auditPlan.roleVerifySource",
  check_required: "agents.auditPlan.checkPending",
  review_windows: "agents.auditPlan.roleReviewWindows",
  review_firewall: "agents.auditPlan.roleReviewFirewall",
  review_collection: "agents.auditPlan.roleReviewCollection",
  review_spn: "agents.auditPlan.roleReviewSpn",
} as const;

export const protocolLogs: Record<string, string> = {
  authentication_policies: authenticationPolicyChannel,
  smb_server_audit: smbAuditChannel,
};

export const optionalLogs: Record<string, string> = {
  ...protocolLogs,
  ntlm_dc: "Microsoft-Windows-NTLM/Operational",
  dc_laps: "Microsoft-Windows-LAPS/Operational",
  dns_records: "Microsoft-Windows-DNSServer/Audit",
  firewall_operational: dcFirewallChannel,
};

export const protocolConsents = {
  audit_dc_ntlm_traffic: { group: "ntlm_dc", setting: "ntlm_domain_audit" },
  audit_dc_auth_policy_channel: { group: "authentication_policies", setting: authenticationPolicyChannel },
  audit_dc_smb_channel: { group: "smb_server_audit", setting: smbAuditChannel },
  audit_dc_smb1_access: { group: "smb_server_audit", setting: "smb1_access_audit" },
  audit_dc_smb_signing: { group: "smb_server_audit", setting: "smb_signing_audit" },
} as const;

export type ProtocolConsent = keyof typeof protocolConsents;
export const protocolFlags = Object.keys(protocolConsents) as ProtocolConsent[];
export const isProtocol = (flag: string): flag is ProtocolConsent => Object.hasOwn(protocolConsents, flag);

export const auditFlags = [
  "audit_event_channels", "audit_process_command_line", "audit_powershell_script_block", "audit_powershell_modules",
  "audit_gpo_children_sacl", "audit_replication_rights_sacl", "audit_dpapi_backup_key_sacl",
  "audit_certificate_templates_sacl", "audit_adws_connections", "manage_domain_root_sacl", ...protocolFlags,
] as const;

export type AuditFlag = (typeof auditFlags)[number];

export function auditEnableFlags(settings: string[]) {
  const requested = settings.map(name => {
    if (name.includes("/") || ["DNS Server", "DFS Replication", "Directory Service"].includes(name)) return "audit_event_channels";
    if (name === "powershell_module_logging") return "audit_powershell_modules";
    return "audit_" + name;
  });
  return auditFlags.filter(flag => requested.includes(flag));
}

export function initialAuditGroups(enable: string, agent: AgentItem, options?: AgentAuditPlanOption[]) {
  const requested = enable.split(",").map(item => item.trim()).filter(Boolean);
  if (!requested.length) return [];
  const selected = new Set<string>();
  const available = new Set<string>(options?.map(option => option.group) ?? defaultDcAuditGroups);
  const missing = new Set(agent.windows_audit?.dc_settings?.filter(item => item.state === "missing").map(item => item.name));
  for (const token of requested) {
    if (available.has(token)) {
      selected.add(token);
      continue;
    }
    if (!auditFlags.includes(token as AuditFlag)) continue;
    const flag = token as AuditFlag;
    const channelGroups = flag === "audit_event_channels"
      ? options?.filter(option => option.managed_event_channels.some(channel => missing.has(channel))).map(option => option.group) ?? []
      : [];
    if (flag === "audit_event_channels" && missing.has("Microsoft-Windows-PrintService/Admin")) channelGroups.push("processes");
    const group = isProtocol(flag) ? protocolConsents[flag].group
      : flag === "audit_process_command_line" ? "processes"
      : flag.startsWith("audit_powershell_") ? "powershell"
      : flag === "audit_replication_rights_sacl" || flag === "manage_domain_root_sacl" ? "directory_changes"
      : flag === "audit_gpo_children_sacl" ? "group_policy"
      : flag === "audit_event_channels" ? "processes"
      : flag.slice(6);
    const matches = (channelGroups.length ? channelGroups : [group]).filter(item => available.has(item));
    matches.forEach(item => selected.add(item));
  }
  return [...selected];
}

export const auditPlanLabel = (name: string) => {
  const key = `agents.auditPlan.${name}` as MessageKey;
  const subcategory = `agents.auditSubcategory.${name}` as MessageKey;
  return Object.hasOwn(ru, key) ? t(key) : Object.hasOwn(ru, subcategory) ? t(subcategory) : name;
};

export function auditCheckLabel(name: string, state: string, confirmed?: boolean | null, policyName?: string | null) {
  if (state === "managed_by_gpo" && confirmed === false && !policyName && name !== "domain_root_sacl"
    && Object.hasOwn(ru, `agents.auditSubcategory.${name}`)) return t("agents.auditPlan.enableThroughGpo");
  return auditPlanLabel(state);
}

const templateSteps = {
  journal: "agents.templates.journal",
  bind: "agents.templates.bind",
  privilege: "agents.templates.privilege",
  "SACL read": "agents.templates.read",
  "SACL write": "agents.templates.write",
  "helper start": "agents.templates.start",
  "helper exit": "agents.templates.exit",
} as const;

const dpapiSteps = {
  "not found": "agents.dpapi.notFound",
  bind: "agents.dpapi.bind",
  search: "agents.dpapi.search",
  "SACL read": "agents.dpapi.read",
  "SACL write": "agents.dpapi.write",
  privilege: "agents.dpapi.privilege",
  "helper start": "agents.dpapi.start",
  "helper exit": "agents.dpapi.exit",
} as const;

export function templateFailure(item?: DcAuditSetting) {
  if (item?.name !== "certificate_templates_sacl" || !["unknown", "access_denied"].includes(item.state)
    || !item.step || !Object.hasOwn(templateSteps, item.step) || typeof item.hresult !== "number"
    || !Number.isInteger(item.hresult) || item.hresult < -2147483648 || item.hresult > 2147483647) return null;
  const code = "0x" + (item.hresult >>> 0).toString(16).toUpperCase().padStart(8, "0");
  return t(templateSteps[item.step as keyof typeof templateSteps], { code });
}

export function dpapiBackupKeyFailure(item?: DcAuditSetting) {
  if (!item || (item.name !== "dpapi_backup_key_sacl" && !item.name.startsWith("dpapi_backup_key_sacl/"))
    || !["unknown", "access_denied", "unavailable"].includes(item.state)
    || !item.step || !Object.hasOwn(dpapiSteps, item.step)) return null;
  if (item.step === "not found") return t("agents.dpapi.notFound");
  if (typeof item.hresult !== "number" || !Number.isInteger(item.hresult)
    || item.hresult < -2147483648 || item.hresult > 2147483647) return null;
  const code = "0x" + (item.hresult >>> 0).toString(16).toUpperCase().padStart(8, "0");
  return t(dpapiSteps[item.step as keyof typeof dpapiSteps], { code });
}

export function AuditPlanGroups({ value }: { value: unknown }) {
  return Array.isArray(value) ? value.filter((group): group is string => typeof group === "string").map(auditPlanLabel).join(", ") : "—";
}

export function canManageAuditSetting(current: boolean, item?: DcAuditSetting) {
  return current && item?.enabled != null && ["ok", "missing", "restored"].includes(item.state);
}

export function protocolConsentObservation(key: ProtocolConsent, settings: Map<string, DcAuditSetting>, current: boolean) {
  const first = settings.get(protocolConsents[key].setting);
  return key === "audit_dc_ntlm_traffic" && canManageAuditSetting(current, first) ? settings.get("ntlm_incoming_audit") : first;
}

export function optionalGroupIssue(
  agent: AgentItem,
  group: string,
  settings: Map<string, DcAuditSetting>,
  current: boolean,
): MessageKey | undefined {
  const confirmation = agent.dc_role_confirmation;
  if (protocolLogs[group] || group === "adws_connections" || group === "dpapi_activity"
    || group === "dpapi_backup_key_sacl" || group === "certificate_templates_sacl"
    || hostIntegrityGroups.includes(group as (typeof hostIntegrityGroups)[number])
    || firewallGroups.includes(group as (typeof firewallGroups)[number])) {
    if (confirmation === "pending") return "agents.auditPlan.rolePending";
    if (agent.machine_role !== "domain_controller" || confirmation) return "agents.auditPlan.dcRoleRequired";
  }
  if (group === "share_changes" && !agent.admin_events_v1) return "agents.auditPlan.capabilityMissing";
  if (group === "adws_connections" && !agent.dc_adws_v1) return "agents.auditPlan.capabilityMissing";
  if (group === "certificate_templates_sacl" && !agent.dc_certificate_templates_v1) return "agents.auditPlan.capabilityMissing";
  if (group === "dpapi_backup_key_sacl" && !agent.dc_dpapi_backup_key_v1) return "agents.auditPlan.capabilityMissing";
  if (group === "dpapi_activity" && !agent.dc_dpapi_audit_v1) return "agents.auditPlan.capabilityMissing";
  if (hostIntegrityGroups.includes(group as (typeof hostIntegrityGroups)[number]) && !agent.host_integrity_audit_v1) return "agents.auditPlan.upgrade";
  if (firewallGroups.includes(group as (typeof firewallGroups)[number]) && !agent.dc_firewall_audit_v1) return "agents.auditPlan.upgrade";
  const log = optionalLogs[group];
  if (!log) return undefined;
  if (protocolLogs[group] && (!agent.dc_optional_logs || !agent.dc_auth_smb_v1)) return "agents.auditPlan.capabilityMissing";
  if (!agent.dc_optional_logs || (group === "ntlm_dc" && !agent.dc_ntlm_v1)) return "agents.auditPlan.optionalUpgrade";
  if (!current) return "agents.auditPlan.checkPending";
  const item = settings.get(log);
  if (group === "firewall_operational" && item?.enabled !== true) {
    return item?.state === "managed_by_gpo" ? "agents.auditPlan.managed_by_gpo"
      : item?.state === "missing" ? "agents.auditPlan.readOnlyLogDisabled" : "agents.auditPlan.optionalUnavailable";
  }
  if (agent.collection_policy?.manage_windows_audit && agent.collection_policy.dc_audit_managed_event_channels?.includes(log)) {
    return undefined;
  }
  if (protocolLogs[group]) {
    if (agent.dc_auth_smb_manage_v1 && protocolFlags.some(key =>
      protocolConsents[key].group === group && agent.collection_policy?.manage_windows_audit && agent.collection_policy[key])) {
      return undefined;
    }
    if (!item) return "agents.auditPlan.checkPending";
    if (item.enabled === true) return undefined;
    if (item.state === "managed_by_gpo") return "agents.auditPlan.logGpo";
    if (item.state === "access_denied") return "agents.auditPlan.access_denied";
    if (item.state === "conflict") return "agents.auditPlan.conflict";
    if (item.state === "unknown") return "agents.auditPlan.unknown";
    if (agent.dc_auth_smb_manage_v1 && item.enabled === false && ["missing", "restored"].includes(item.state)) return undefined;
  }
  if (!item || item.enabled == null || !["ok", "missing", "restored"].includes(item.state)) return "agents.auditPlan.optionalUnavailable";
  if (protocolLogs[group] && !item.enabled) return "agents.auditPlan.readOnlyLogDisabled";
  return undefined;
}

export function planErrorMessageKey(failure: unknown): MessageKey {
  const code = failure instanceof ApiResponseError ? failure.code : undefined;
  if (code === "agent_policy_revision_conflict" || code === "agent_audit_plan_changed") return "agents.auditPlan.stale";
  if (code === "agent_audit_plan_dc_required") return "agents.auditPlan.dcRoleRequired";
  if (code === "agent_audit_plan_ca_required") return "agents.templates.caRequired";
  if (code === "agent_audit_channel_unavailable") return "agents.auditPlan.optionalUnavailable";
  if (code === "agent_audit_plan_agent_upgrade") return "agents.auditPlan.upgrade";
  if (code === "agent_audit_plan_agent_check_pending") return "agents.auditPlan.checkPending";
  return "agents.auditPlan.error";
}

export function isStalePlanError(failure: unknown) {
  const code = failure instanceof ApiResponseError ? failure.code : undefined;
  return code === "agent_policy_revision_conflict" || code === "agent_audit_plan_changed";
}

const defaultManagedChannels: Record<string, string[]> = {
  scheduled_tasks: ["Microsoft-Windows-TaskScheduler/Operational"],
  powershell: ["Microsoft-Windows-PowerShell/Operational"],
  replication: ["Directory Service"],
  dns: ["DNS Server"],
  dfsr: ["DFS Replication"],
  ntlm_dc: ["Microsoft-Windows-NTLM/Operational"],
  dc_laps: ["Microsoft-Windows-LAPS/Operational"],
  dns_records: ["Microsoft-Windows-DNSServer/Audit"],
};

export function buildEnablePlanInput(
  agent: AgentItem,
  targetGroups: string[],
  options: AgentAuditPlanOption[] | undefined,
  settings: Map<string, DcAuditSetting>,
  current: boolean,
  explicitWindows?: Record<string, boolean | number> | null,
): AgentAuditPlanInput {
  if (explicitWindows !== undefined) {
    return { agent_id: agent.id, expected_revision: agent.policy_revision, groups: targetGroups, windows: explicitWindows };
  }
  const hasStandardWindows = targetGroups.some(group => !collectionOnlyGroups.includes(group) && !protocolLogs[group]);
  const optionChannels = (group: string) =>
    options?.find(option => option.group === group)?.managed_event_channels ?? defaultManagedChannels[group] ?? [];
  const managedChannels = [...new Set(targetGroups.flatMap(optionChannels))];
  const windows: Record<string, boolean | number> = {};
  if (managedChannels.length > 0) windows.audit_event_channels = true;
  if (targetGroups.includes("powershell")) {
    windows.audit_powershell_script_block = true;
    windows.audit_powershell_modules = true;
  }
  if (targetGroups.includes("directory_changes")) {
    windows.audit_replication_rights_sacl = true;
    const needsDomainRoot = agent.windows_audit?.families?.domain_controller?.required
      ?.some(row => row.subcategory === "domain_root_sacl" && row.state === "missing");
    if (needsDomainRoot) windows.manage_domain_root_sacl = true;
  }
  if (targetGroups.includes("group_policy")) windows.audit_gpo_children_sacl = true;
  if (targetGroups.includes("dpapi_backup_key_sacl")) windows.audit_dpapi_backup_key_sacl = true;
  if (targetGroups.includes("certificate_templates_sacl")) windows.audit_certificate_templates_sacl = true;
  if (agent.dc_auth_smb_manage_v1) {
    for (const key of protocolFlags) {
      if (!targetGroups.includes(protocolConsents[key].group)) continue;
      if (key === "audit_dc_ntlm_traffic" && !settings.has("ntlm_domain_audit") && !agent.collection_policy?.audit_dc_ntlm_traffic) continue;
      const observed = protocolConsentObservation(key, settings, current);
      if (canManageAuditSetting(current, observed)) windows[key] = true;
    }
  }
  const hasProtocolConsents = protocolFlags.some(key => windows[key] === true);
  const needsWindows = hasStandardWindows || hasProtocolConsents;
  return {
    agent_id: agent.id,
    expected_revision: agent.policy_revision,
    groups: targetGroups,
    windows: needsWindows ? windows : null,
  };
}

export function buildDisablePlanInput(agent: AgentItem, removeGroups: string[]): AgentAuditPlanInput {
  return {
    agent_id: agent.id,
    expected_revision: agent.policy_revision,
    groups: [],
    windows: null,
    remove_groups: removeGroups,
  };
}

export const DC_GROUP_EVENT_IDS: Record<string, readonly number[]> = {
  logons: [4624, 4625, 4634, 4647, 4648, 4672, 4768, 4769, 4770, 4771, 4776],
  accounts: [4720, 4722, 4723, 4724, 4725, 4726, 4727, 4728, 4729, 4730, 4731, 4732, 4733, 4734, 4735, 4737, 4738, 4740, 4741, 4742, 4743, 4754, 4755, 4756, 4757, 4758, 4764, 4765, 4766, 4767, 4781, 4794],
  directory_changes: [4662, 5136, 5137, 5141],
  adws_connections: [5156],
  group_policy: [1058, 5136, 5137, 5141, 6144, 6145],
  policy_changes: [104, 1102, 1104, 1108, 4608, 4612, 4616, 4621, 4704, 4705, 4706, 4707, 4713, 4716, 4719, 4739, 4865, 4866, 4867, 4906, 4907, 4912, 5827, 5828, 5829, 5830, 5831],
  scheduled_tasks: [100, 101, 102, 106, 107, 108, 110, 118, 119, 129, 140, 142, 200, 201, 301, 310, 311, 314, 317, 318, 319, 324, 325, 329, 332, 706, 709, 4698, 4699, 4700, 4701, 4702],
  processes: [4104, 4688, 4689, 4697, 7036, 7040, 7045],
  powershell: [4100, 4103, 4104, 40961, 40962, 53504],
  ntlm_dc: [4022, 4023, 4030, 4031, 4032, 4033, 8001, 8002, 8003, 8004],
  dpapi_activity: [4692, 4693],
  dpapi_backup_key_sacl: [4662],
  replication: [1988, 2042, 2087, 2088, 2095, 4930],
  dfsr: [2213, 4012, 4602, 4604],
  dns: [4016, 5504],
  dns_records: [513, 514, 515, 516, 517, 518, 519, 520],
  ldap_audit: [2889, 3039, 3074, 3075],
  share_changes: [5142, 5143, 5144],
  smb_server_audit: [3000, 3021, 3024, 3025, 3026, 3027],
  kerberos_certificates: [39, 40, 41],
  authentication_policies: [105, 106, 305, 306],
  certificate_templates_sacl: [5136, 5137, 5141],
  device_installation: [6423, 6424],
  boot_configuration: [4826],
  code_integrity: [5038],
  dc_laps: [10031, 10043, 10044],
  firewall_policy: [4954, 4957, 4958, 5027, 5028],
  firewall_operational: [2004, 2005, 2006, 2008, 2009, 2010, 2032, 2033, 2084, 2097],
  firewall_blocks: [5157],
};

const DC_GROUP_COLLECTION_CHANNELS: Record<string, readonly string[]> = {
  logons: ["Security"],
  accounts: ["Security"],
  share_changes: ["Security"],
  directory_changes: ["Security"],
  adws_connections: ["Security"],
  group_policy: ["Security", "System"],
  policy_changes: ["Security", "System"],
  scheduled_tasks: ["Security", "Microsoft-Windows-TaskScheduler/Operational"],
  processes: ["Security", "System", "Microsoft-Windows-PowerShell/Operational"],
  powershell: ["Microsoft-Windows-PowerShell/Operational"],
  ntlm_dc: ["Microsoft-Windows-NTLM/Operational"],
  dpapi_activity: ["Security"],
  dpapi_backup_key_sacl: ["Security"],
  replication: ["Security", "Directory Service"],
  dfsr: ["DFS Replication"],
  dns: ["DNS Server"],
  dns_records: ["Microsoft-Windows-DNSServer/Audit"],
  ldap_audit: ["Directory Service"],
  smb_server_audit: [smbAuditChannel],
  kerberos_certificates: ["System"],
  authentication_policies: [authenticationPolicyChannel],
  certificate_templates_sacl: ["Security"],
  device_installation: ["Security"],
  boot_configuration: ["Security"],
  code_integrity: ["Security"],
  dc_laps: ["Microsoft-Windows-LAPS/Operational"],
  firewall_policy: ["Security"],
  firewall_operational: [dcFirewallChannel],
  firewall_blocks: ["Security"],
};

const AUTH_SMB_GROUPS = new Set(["authentication_policies", "smb_server_audit"]);
const EXPLICIT_EVENT_IDS = new Set([
  5156, 316, 808,
  2889, 3039, 3074, 3075,
  39, 40, 41,
  4692, 4693,
  4826, 5038, 6423, 6424,
  4954, 4957, 4958, 5027, 5028, 5157,
  2004, 2005, 2006, 2008, 2009, 2010, 2032, 2033, 2084, 2097,
]);
const OPTIONAL_DC_CHANNELS = new Set([
  "Microsoft-Windows-LAPS/Operational",
  "Microsoft-Windows-DNSServer/Audit",
  "Microsoft-Windows-NTLM/Operational",
  authenticationPolicyChannel,
  smbAuditChannel,
  dcFirewallChannel,
  "Microsoft-Windows-PrintService/Admin",
]);
const LEGACY_CHANNELS = ["Security", "System", "Directory Service"] as const;
const DEFAULT_CHANNELS = [
  ...LEGACY_CHANNELS,
  "Microsoft-Windows-PowerShell/Operational",
  "Microsoft-Windows-TaskScheduler/Operational",
  "DNS Server",
] as const;
const DFS_CHANNELS = [...DEFAULT_CHANNELS, "DFS Replication"] as const;
const SUPPORTED_CHANNELS = [
  ...DFS_CHANNELS,
  "Microsoft-Windows-LAPS/Operational",
  "Microsoft-Windows-DNSServer/Audit",
] as const;
const EXTENSION_CHANNELS = [
  "Microsoft-Windows-NTLM/Operational",
  authenticationPolicyChannel,
  smbAuditChannel,
  dcFirewallChannel,
  "Microsoft-Windows-PrintService/Admin",
] as const;

function activeDcCollectionChannels(config: Record<string, unknown>): Set<string> {
  const configured = config.channels && typeof config.channels === "object" && !Array.isArray(config.channels)
    ? config.channels as Record<string, unknown>
    : undefined;
  let shape: readonly string[];
  if (!configured) {
    shape = DEFAULT_CHANNELS;
  } else {
    const extra = EXTENSION_CHANNELS.filter(name => Object.hasOwn(configured, name));
    const core = Object.hasOwn(configured, "Microsoft-Windows-LAPS/Operational")
      || Object.hasOwn(configured, "Microsoft-Windows-DNSServer/Audit")
      ? SUPPORTED_CHANNELS
      : Object.hasOwn(configured, "DFS Replication")
        ? DFS_CHANNELS
        : Object.keys(configured).length - extra.length === LEGACY_CHANNELS.length
          && LEGACY_CHANNELS.every(name => Object.hasOwn(configured, name))
          ? LEGACY_CHANNELS
          : DEFAULT_CHANNELS;
    shape = [...core, ...extra];
  }
  const active = new Set<string>();
  for (const name of shape) {
    const enabled = configured && Object.hasOwn(configured, name)
      ? configured[name] === true
      : !OPTIONAL_DC_CHANNELS.has(name);
    if (enabled) active.add(name);
  }
  return active;
}

export function isDcGroupPresentInCollection(agent: AgentItem, group: string) {
  const dcModule = agent.assigned_modules.find(item =>
    typeof item === "string" ? item === "sli.windows.ad-dc" : item.module_id === "sli.windows.ad-dc" && item.enabled);
  if (!dcModule) return false;
  const config = typeof dcModule === "string" ? {} : (dcModule.config ?? {});
  const channels = activeDcCollectionChannels(config);
  const neededChannels = DC_GROUP_COLLECTION_CHANNELS[group] ?? [];
  if (!neededChannels.length || !neededChannels.every(channel => channels.has(channel))) return false;
  if (AUTH_SMB_GROUPS.has(group)) return true;
  const neededIds = DC_GROUP_EVENT_IDS[group] ?? [];
  if (Array.isArray(config.allow_event_ids)) {
    const allowed = new Set(config.allow_event_ids.filter((id): id is number => typeof id === "number"));
    return neededIds.every(id => allowed.has(id));
  }
  return neededIds.every(id => !EXPLICIT_EVENT_IDS.has(id));
}

export function isDcGroupRemovable(agent: AgentItem, group: string) {
  if (agent.collection_policy?.dc_audit_groups?.includes(group)) return true;
  return isDcGroupPresentInCollection(agent, group);
}

export function supportsDcGroupRemoval(agent: AgentItem) {
  const report = agent.windows_audit && "windows_audit_v2" in agent.windows_audit ? agent.windows_audit : undefined;
  return agent.rights_probe?.dc_audit_client_v1 === true
    && agent.rights_probe?.windows_audit_group_off_v1 === true
    && report?.windows_audit_v2 === true;
}

import { useId, useState } from "react";
import { Button as AriaButton, Dialog, Heading, Modal, ModalOverlay, Switch } from "react-aria-components";
import { api, type AgentItem, type AgentWindowsAudit } from "../../api/client";
import type { AgentAuditPlanOption, DcAuditSetting, DcAuditTaskObservation } from "../../api/agent-audit-types";
import { Button, DataTable, type TableColumn } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { authenticationPolicyChannel, dcFirewallChannel, smbAuditChannel } from "./agent-actions";
import {
  auditPlanLabel, buildDisablePlanInput, buildEnablePlanInput, confirmationMessages,
  defaultDcAuditGroups, dpapiBackupKeyFailure, initialAuditGroups, isStalePlanError,
  optionalGroupIssue, planErrorMessageKey, templateFailure,
} from "./agent-audit-plan";
import "./agent-audit-plan.css";

type SettingKind = "subcategory" | "channel" | "sacl" | "setting" | "ldap_level" | "ldap_signing" | "ldap_cbt";
type CatalogSetting = { name: string; kind: SettingKind; mask?: 1 | 2 | 3; readOnly?: boolean };
type OptionalSwitchId = "process_command_line" | "adws_connections" | "firewall_blocks";

export type DcAuditRowSpec = {
  key: string;
  titleKey: MessageKey;
  detectKey: MessageKey;
  groups: readonly string[];
  optionalGroup?: string;
  optionalSwitch?: OptionalSwitchId;
};

export const DC_AUDIT_ROWS: readonly DcAuditRowSpec[] = [
  { key: "logons", titleKey: "agents.auditTable.row.logons.title", detectKey: "agents.auditTable.row.logons.detect", groups: ["logons"] },
  { key: "accounts", titleKey: "agents.auditTable.row.accounts.title", detectKey: "agents.auditTable.row.accounts.detect", groups: ["accounts"] },
  { key: "directory_changes", titleKey: "agents.auditTable.row.directory_changes.title", detectKey: "agents.auditTable.row.directory_changes.detect", groups: ["directory_changes"], optionalGroup: "adws_connections", optionalSwitch: "adws_connections" },
  { key: "group_policy", titleKey: "agents.auditTable.row.group_policy.title", detectKey: "agents.auditTable.row.group_policy.detect", groups: ["group_policy"] },
  { key: "policy_changes", titleKey: "agents.auditTable.row.policy_changes.title", detectKey: "agents.auditTable.row.policy_changes.detect", groups: ["policy_changes"] },
  { key: "scheduled_tasks", titleKey: "agents.auditTable.row.scheduled_tasks.title", detectKey: "agents.auditTable.row.scheduled_tasks.detect", groups: ["scheduled_tasks"] },
  { key: "processes", titleKey: "agents.auditTable.row.processes.title", detectKey: "agents.auditTable.row.processes.detect", groups: ["processes"], optionalSwitch: "process_command_line" },
  { key: "powershell", titleKey: "agents.auditTable.row.powershell.title", detectKey: "agents.auditTable.row.powershell.detect", groups: ["powershell"] },
  { key: "ntlm_dc", titleKey: "agents.auditTable.row.ntlm_dc.title", detectKey: "agents.auditTable.row.ntlm_dc.detect", groups: ["ntlm_dc"] },
  { key: "dpapi", titleKey: "agents.auditTable.row.dpapi.title", detectKey: "agents.auditTable.row.dpapi.detect", groups: ["dpapi_activity", "dpapi_backup_key_sacl"] },
  { key: "replication", titleKey: "agents.auditTable.row.replication.title", detectKey: "agents.auditTable.row.replication.detect", groups: ["replication", "dfsr"] },
  { key: "dns", titleKey: "agents.auditTable.row.dns.title", detectKey: "agents.auditTable.row.dns.detect", groups: ["dns", "dns_records"] },
  { key: "ldap_audit", titleKey: "agents.auditTable.row.ldap_audit.title", detectKey: "agents.auditTable.row.ldap_audit.detect", groups: ["ldap_audit"] },
  { key: "shares_smb", titleKey: "agents.auditTable.row.shares_smb.title", detectKey: "agents.auditTable.row.shares_smb.detect", groups: ["share_changes", "smb_server_audit"] },
  { key: "kerberos_certs", titleKey: "agents.auditTable.row.kerberos_certs.title", detectKey: "agents.auditTable.row.kerberos_certs.detect", groups: ["kerberos_certificates", "authentication_policies", "certificate_templates_sacl"] },
  { key: "device_installation", titleKey: "agents.auditTable.row.device_installation.title", detectKey: "agents.auditTable.row.device_installation.detect", groups: ["device_installation"] },
  { key: "startup_integrity", titleKey: "agents.auditTable.row.startup_integrity.title", detectKey: "agents.auditTable.row.startup_integrity.detect", groups: ["boot_configuration", "code_integrity"] },
  { key: "dc_laps", titleKey: "agents.auditTable.row.dc_laps.title", detectKey: "agents.auditTable.row.dc_laps.detect", groups: ["dc_laps"] },
  { key: "firewall", titleKey: "agents.auditTable.row.firewall.title", detectKey: "agents.auditTable.row.firewall.detect", groups: ["firewall_policy", "firewall_operational"], optionalGroup: "firewall_blocks", optionalSwitch: "firewall_blocks" },
];

const GROUP_EVENT_IDS: Record<string, readonly number[]> = {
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

const GROUP_SETTINGS: Record<string, readonly CatalogSetting[]> = {
  logons: [
    { name: "logon", kind: "subcategory", mask: 3 },
    { name: "logoff", kind: "subcategory", mask: 1 },
    { name: "special_logon", kind: "subcategory", mask: 1 },
    { name: "kerberos_authentication_service", kind: "subcategory", mask: 3 },
    { name: "kerberos_service_ticket_operations", kind: "subcategory", mask: 3 },
    { name: "credential_validation", kind: "subcategory", mask: 3 },
  ],
  accounts: [
    { name: "user_account_management", kind: "subcategory", mask: 3 },
    { name: "security_group_management", kind: "subcategory", mask: 1 },
    { name: "computer_account_management", kind: "subcategory", mask: 1 },
    { name: "other_account_management", kind: "subcategory", mask: 3 },
  ],
  directory_changes: [
    { name: "directory_service_changes", kind: "subcategory", mask: 1 },
    { name: "directory_service_access", kind: "subcategory", mask: 1 },
  ],
  group_policy: [
    { name: "directory_service_changes", kind: "subcategory", mask: 1 },
    { name: "other_policy_change", kind: "subcategory", mask: 3 },
  ],
  policy_changes: [
    { name: "security_state_change", kind: "subcategory", mask: 1 },
    { name: "system_integrity", kind: "subcategory", mask: 3 },
    { name: "audit_policy_change", kind: "subcategory", mask: 1 },
    { name: "authentication_policy_change", kind: "subcategory", mask: 1 },
    { name: "authorization_policy_change", kind: "subcategory", mask: 1 },
  ],
  scheduled_tasks: [
    { name: "Microsoft-Windows-TaskScheduler/Operational", kind: "channel" },
    { name: "other_object_access", kind: "subcategory", mask: 1 },
  ],
  processes: [
    { name: "process_creation", kind: "subcategory", mask: 1 },
    { name: "process_termination", kind: "subcategory", mask: 1 },
    { name: "security_system_extension", kind: "subcategory", mask: 1 },
  ],
  powershell: [
    { name: "Microsoft-Windows-PowerShell/Operational", kind: "channel" },
    { name: "powershell_script_block", kind: "setting" },
    { name: "powershell_module_logging", kind: "setting" },
  ],
  ntlm_dc: [
    { name: "Microsoft-Windows-NTLM/Operational", kind: "channel" },
  ],
  dpapi_activity: [
    { name: "dpapi_activity", kind: "subcategory", mask: 3 },
  ],
  dpapi_backup_key_sacl: [
    { name: "directory_service_access", kind: "subcategory", mask: 1 },
    { name: "dpapi_backup_key_sacl", kind: "sacl" },
  ],
  replication: [
    { name: "Directory Service", kind: "channel" },
    { name: "detailed_directory_service_replication", kind: "subcategory", mask: 3 },
  ],
  dfsr: [
    { name: "DFS Replication", kind: "channel" },
  ],
  dns: [
    { name: "DNS Server", kind: "channel" },
  ],
  dns_records: [
    { name: "Microsoft-Windows-DNSServer/Audit", kind: "channel" },
  ],
  ldap_audit: [
    { name: "Directory Service", kind: "channel" },
    { name: "ldap_interface_events", kind: "ldap_level", readOnly: true },
    { name: "ldap_signing", kind: "ldap_signing", readOnly: true },
    { name: "ldap_cbt_events", kind: "ldap_cbt", readOnly: true },
  ],
  share_changes: [
    { name: "file_share", kind: "subcategory", mask: 1 },
  ],
  smb_server_audit: [
    { name: smbAuditChannel, kind: "channel" },
  ],
  kerberos_certificates: [
    { name: "System", kind: "channel" },
  ],
  authentication_policies: [
    { name: authenticationPolicyChannel, kind: "channel" },
  ],
  certificate_templates_sacl: [
    { name: "directory_service_changes", kind: "subcategory", mask: 1 },
    { name: "certificate_templates_sacl", kind: "sacl" },
  ],
  device_installation: [
    { name: "pnp_activity", kind: "subcategory", mask: 1 },
  ],
  boot_configuration: [
    { name: "Security", kind: "channel" },
  ],
  code_integrity: [
    { name: "system_integrity", kind: "subcategory", mask: 2 },
  ],
  dc_laps: [
    { name: "Microsoft-Windows-LAPS/Operational", kind: "channel" },
  ],
  firewall_policy: [
    { name: "mpssvc_rule_level_policy_change", kind: "subcategory", mask: 3 },
    { name: "other_system_events", kind: "subcategory", mask: 2 },
  ],
  firewall_operational: [
    { name: dcFirewallChannel, kind: "channel" },
  ],
};

const SUBCATEGORY_MASKS: Record<string, 1 | 2 | 3> = Object.fromEntries(
  Object.values(GROUP_SETTINGS).flat()
    .filter((item): item is CatalogSetting & { mask: 1 | 2 | 3 } => item.kind === "subcategory" && item.mask !== undefined)
    .map(item => [item.name, item.mask]),
);

const SACL_NAMES = new Set(["domain_root_sacl", "gpo_children_sacl", "replication_rights_sacl", "dpapi_backup_key_sacl", "certificate_templates_sacl"]);
const SETTING_CHANNELS = new Set([
  "Security", "System", "Directory Service", "DNS Server", "DFS Replication",
  "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-TaskScheduler/Operational",
  "Microsoft-Windows-NTLM/Operational", "Microsoft-Windows-LAPS/Operational",
  "Microsoft-Windows-DNSServer/Audit", authenticationPolicyChannel, smbAuditChannel, dcFirewallChannel,
]);

type SettingDetail = {
  key: string;
  label: string;
  requiredText: string;
  currentText: string;
  ownerText: string;
  inForce: boolean | null;
  gpoManaged: boolean;
  policyName: string | null;
  failureText: string | null;
  informational?: boolean;
};

type ComputedRow = {
  spec: DcAuditRowSpec;
  title: string;
  detect: string;
  offeredGroups: string[];
  enableableGroups: string[];
  optionalOffered: boolean;
  settings: SettingDetail[];
  eventIds: number[];
  isEnabled: boolean;
  isGpoControlled: boolean;
  policyNames: string[];
  statusText: string;
  statusTone?: "ok" | "muted" | "danger" | "pending";
  checked: boolean;
  switchDisabled: boolean;
  blockReason?: string;
  failureReason?: string;
  canRetry: boolean;
};

type PendingState = {
  action: "enabling" | "disabling";
  savedRevision?: number;
};

type OptionalConfirm = {
  id: OptionalSwitchId;
  rowKey: string;
  title: string;
  warning: string;
};

function formatEventIds(ids: number[]) {
  const sorted = [...new Set(ids)].sort((a, b) => a - b);
  if (!sorted.length) return "—";
  const parts: string[] = [];
  let index = 0;
  while (index < sorted.length) {
    let end = index;
    while (end + 1 < sorted.length && sorted[end + 1] === sorted[end] + 1) end++;
    if (end - index >= 3) parts.push(`${sorted[index]}–${sorted[end]}`);
    else {
      for (let cursor = index; cursor <= end; cursor++) parts.push(String(sorted[cursor]));
    }
    index = end + 1;
  }
  return parts.join(", ");
}

function maskText(mask: 1 | 2 | 3) {
  return t(mask === 3 ? "agents.auditMask.both" : mask === 1 ? "agents.auditMask.success" : "agents.auditMask.failure");
}

function actualMaskText(success: boolean | null, failure: boolean | null) {
  if (success === null || failure === null) return "—";
  if (success && failure) return t("agents.auditMask.both");
  if (success) return t("agents.auditMask.success");
  if (failure) return t("agents.auditMask.failure");
  return t("agents.auditTable.val.none");
}

function settingLabel(name: string) {
  if (name === "ldap_signing") return t("agents.auditPlan.ldapSigning");
  if (name === "ldap_cbt_events") return t("agents.auditPlan.ldapChannelBinding");
  return auditPlanLabel(name);
}

function settingKind(name: string, fallback?: SettingKind): SettingKind {
  if (fallback) return fallback;
  if (name === "ldap_interface_events") return "ldap_level";
  if (name === "ldap_signing") return "ldap_signing";
  if (name === "ldap_cbt_events") return "ldap_cbt";
  if (SACL_NAMES.has(name)) return "sacl";
  if (SETTING_CHANNELS.has(name) || name.includes("/")) return "channel";
  if (SUBCATEGORY_MASKS[name]) return "subcategory";
  return "setting";
}

function booleanValueText(kind: SettingKind, enabled: boolean) {
  if (kind === "sacl") return t(enabled ? "agents.auditTable.val.present" : "agents.auditTable.val.none");
  return t(enabled ? "agents.auditTable.val.enabled" : "agents.auditTable.val.disabled");
}

function ownerLabel(
  current: boolean,
  state: string,
  policyName: string | null | undefined,
  enabledAt: string | null | undefined,
  sliManaged: boolean,
) {
  if (!current) return "—";
  if (state === "managed_by_gpo") return policyName?.trim() || t("agents.auditTable.owner.gpo");
  if (enabledAt || (sliManaged && state === "ok")) return "SLI";
  if (state !== "unknown") return "Windows";
  return "—";
}

function isObservationCurrent(agent: AgentItem) {
  const report = agent.windows_audit;
  if (!report || !("policy_revision" in report)) return false;
  if (report.dc_audit_support === "v1") return agent.audit_plan_ready === true;
  return report.policy_revision === agent.policy_revision && agent.audit_plan_ready !== false;
}

function collectionExplicitlyExcludesGroup(agent: AgentItem, group: string) {
  const dcModule = agent.assigned_modules.find(item => typeof item !== "string" && item.module_id === "sli.windows.ad-dc" && item.enabled);
  if (!dcModule || typeof dcModule === "string") return false;
  const allow = dcModule.config?.allow_event_ids;
  if (!Array.isArray(allow)) return false;
  const ids = new Set(allow.filter((id): id is number => typeof id === "number"));
  const needed = GROUP_EVENT_IDS[group] ?? [];
  return needed.length > 0 && !needed.every(id => ids.has(id));
}

function buildSettingDetail(
  name: string,
  kindHint: SettingKind | undefined,
  maskHint: 1 | 2 | 3 | undefined,
  current: boolean,
  reqMap: Map<string, NonNullable<AgentWindowsAudit["families"]["domain_controller"]>["required"][number]>,
  dcSettings: Map<string, DcAuditSetting>,
  taskCheck: DcAuditTaskObservation["checks"][number] | undefined,
  ldap: AgentWindowsAudit["dc_ldap_audit"] | undefined,
  sliManaged: boolean,
  informational = false,
): SettingDetail {
  const kind = settingKind(name, kindHint);
  const req = reqMap.get(name);
  const setting = dcSettings.get(name);
  const effectiveState = current ? (taskCheck?.state ?? req?.state ?? setting?.state ?? "unknown") : "unknown";
  const policyName = current ? (taskCheck?.policy_name ?? req?.policy_name ?? null) : null;
  const enabledAt = current ? (taskCheck?.enabled_at ?? req?.enabled_at ?? null) : null;
  const gpoManaged = current && effectiveState === "managed_by_gpo";
  const failureText = current ? (templateFailure(setting) ?? dpapiBackupKeyFailure(setting)) : null;

  if (kind === "ldap_level") {
    const level = current ? (taskCheck?.audit_level ?? ldap?.interface_events ?? null) : null;
    const inForce = level == null ? null : level >= 2;
    return {
      key: name, label: settingLabel(name),
      requiredText: t("agents.auditTable.val.level", { level: 2 }),
      currentText: level == null ? "—" : t("agents.auditTable.val.level", { level }),
      ownerText: level == null ? "—" : "Windows",
      inForce, gpoManaged: false, policyName: null, failureText: null,
    };
  }
  if (kind === "ldap_signing") {
    const signing = current ? (ldap?.signing ?? null) : null;
    return {
      key: name, label: settingLabel(name),
      requiredText: "—",
      currentText: signing == null ? "—" : t(signing === 2 ? "agents.auditPlan.ldapRequired" : "agents.auditPlan.ldapOptional"),
      ownerText: signing == null ? "—" : "Windows",
      inForce: null, gpoManaged: false, policyName: null, failureText: null, informational: true,
    };
  }
  if (kind === "ldap_cbt") {
    const binding = current ? (ldap?.channel_binding ?? null) : null;
    const confirmed = current ? (taskCheck?.confirmed ?? (binding == null ? null : binding === 1 || binding === 2)) : null;
    return {
      key: name, label: settingLabel(name),
      requiredText: t("agents.auditPlan.ldapSupported"),
      currentText: binding == null ? (confirmed === true ? t("agents.auditPlan.ldapSupported") : confirmed === false ? t("agents.auditTable.val.disabled") : "—")
        : t(binding === 2 ? "agents.auditPlan.ldapRequired" : binding === 1 ? "agents.auditPlan.ldapSupported" : "agents.auditTable.val.disabled"),
      ownerText: binding == null && confirmed == null ? "—" : "Windows",
      inForce: confirmed, gpoManaged: false, policyName: null, failureText: null, informational: true,
    };
  }
  if (kind === "subcategory") {
    const mask = maskHint ?? (req ? ((req.success ? 1 : 0) | (req.failure ? 2 : 0)) as 1 | 2 | 3 : SUBCATEGORY_MASKS[name] ?? 3);
    const reqSuccess = (mask & 1) !== 0;
    const reqFailure = (mask & 2) !== 0;
    let inForce: boolean | null = null;
    let currentText = "—";
    if (current) {
      if (req && req.actual_success !== null && req.actual_failure !== null) {
        inForce = (!reqSuccess || req.actual_success) && (!reqFailure || req.actual_failure);
        currentText = actualMaskText(req.actual_success, req.actual_failure);
      } else if (taskCheck?.confirmed === true) {
        inForce = true;
        currentText = maskText(mask);
      } else if (taskCheck?.confirmed === false || effectiveState === "missing" || effectiveState === "restored") {
        inForce = false;
        currentText = t("agents.auditTable.val.none");
      } else if (effectiveState === "ok") {
        inForce = true;
        currentText = maskText(mask);
      }
    }
    return {
      key: name, label: settingLabel(name),
      requiredText: maskText(mask), currentText,
      ownerText: ownerLabel(current, effectiveState, policyName, enabledAt, sliManaged),
      inForce, gpoManaged, policyName, failureText, informational,
    };
  }
  let inForce: boolean | null = null;
  if (current) {
    if (taskCheck?.confirmed === true) inForce = true;
    else if (taskCheck?.confirmed === false) inForce = false;
    else if (setting?.enabled === true) inForce = true;
    else if (setting?.enabled === false) inForce = false;
    else if (effectiveState === "ok") inForce = true;
    else if (effectiveState === "missing" || effectiveState === "restored") inForce = false;
  }
  return {
    key: name, label: settingLabel(name),
    requiredText: booleanValueText(kind, true),
    currentText: inForce === null ? "—" : booleanValueText(kind, inForce),
    ownerText: ownerLabel(current, effectiveState, policyName, enabledAt, sliManaged),
    inForce, gpoManaged, policyName, failureText, informational,
  };
}

export function AgentAuditTable({ agent, options, enable = "", canManage, timeZone, onSaved, busy = false }: {
  agent: AgentItem; options?: AgentAuditPlanOption[]; enable?: string; canManage: boolean; timeZone: string;
  onSaved: () => Promise<void>; busy?: boolean;
}) {
  const report = agent.windows_audit && "policy_revision" in agent.windows_audit ? agent.windows_audit as AgentWindowsAudit : undefined;
  const current = isObservationCurrent(agent);
  const dcSettings = new Map(report?.dc_settings?.map(item => [item.name, item]));
  const reqMap = new Map(report?.families?.domain_controller?.required?.map(item => [item.subcategory, item]));
  const availableGroups = new Set<string>(options ? options.map(option => option.group) : defaultDcAuditGroups);
  const confirmation = agent.dc_role_confirmation;
  const descriptionId = useId();
  const confirmDescriptionId = useId();

  const [expandedRow, setExpandedRow] = useState<string | null>(() => {
    const matched = initialAuditGroups(enable, agent, options);
    if (!matched.length) return null;
    const hit = DC_AUDIT_ROWS.find(row =>
      row.groups.some(group => matched.includes(group))
      || (row.optionalGroup && matched.includes(row.optionalGroup))
      || (row.optionalSwitch === "process_command_line" && enable.includes("audit_process_command_line")),
    );
    return hit?.key ?? null;
  });

  const [pendingRows, setPendingRows] = useState<Record<string, PendingState>>({});
  const [rowErrors, setRowErrors] = useState<Record<string, { message: string; retry: () => void }>>({});
  const [globalError, setGlobalError] = useState<{ message: string; retry?: () => void }>();
  const [rolePending, setRolePending] = useState(false);
  const [previewTasks, setPreviewTasks] = useState<{ revision: number; tasks: DcAuditTaskObservation[] }>();
  const [removalSupportByRevision, setRemovalSupportByRevision] = useState<{ revision: number; supported: boolean }>();
  const [confirmOptional, setConfirmOptional] = useState<OptionalConfirm | null>(null);
  const [adwsThreshold, setAdwsThreshold] = useState("");
  const [enableAllPending, setEnableAllPending] = useState(false);

  const previewSupportsRemoval = removalSupportByRevision?.revision === agent.policy_revision
    ? removalSupportByRevision.supported : undefined;
  const supportsGroupRemoval = previewSupportsRemoval !== undefined ? previewSupportsRemoval
    : agent.supports_group_removal === false ? false
    : report?.windows_audit_v2 === false ? false
    : agent.rights_probe.dc_audit_group_off_v1 === false ? false
    : true;

  const taskMap = new Map<string, DcAuditTaskObservation>();
  for (const task of agent.audit_plan_tasks ?? []) taskMap.set(task.group, task);
  if (previewTasks?.revision === agent.policy_revision) {
    for (const task of previewTasks.tasks) taskMap.set(task.group, task);
  }

  const managedGroups = new Set(agent.collection_policy?.manage_windows_audit ? (agent.collection_policy.dc_audit_groups ?? []) : []);
  const managedChannels = new Set(agent.collection_policy?.manage_windows_audit ? (agent.collection_policy.dc_audit_managed_event_channels ?? []) : []);
  const globalDisabled = agent.status !== "active" || !canManage || busy || rolePending || enableAllPending;

  const isPendingActive = (state?: PendingState) => {
    if (!state) return false;
    if (state.savedRevision === undefined) return true;
    const reportRev = report?.policy_revision ?? 0;
    return !(current && agent.applied_policy_revision >= state.savedRevision && reportRev >= state.savedRevision);
  };

  const rows: ComputedRow[] = DC_AUDIT_ROWS.flatMap(spec => {
    const offeredGroups = spec.groups.filter(group => availableGroups.has(group));
    const optionalOffered = spec.optionalGroup ? availableGroups.has(spec.optionalGroup) : spec.optionalSwitch === "process_command_line";
    if (!offeredGroups.length && !(spec.optionalGroup && optionalOffered)) return [];

    const enableableGroups = offeredGroups.filter(group => !optionalGroupIssue(agent, group, dcSettings, current));
    const blockKeys = offeredGroups.map(group => optionalGroupIssue(agent, group, dcSettings, current)).filter((item): item is MessageKey => Boolean(item));
    const blockReason = !enableableGroups.length && blockKeys.length ? t(blockKeys[0]) : undefined;

    const settingMap = new Map<string, SettingDetail>();
    for (const group of offeredGroups) {
      const task = taskMap.get(group);
      const sliManaged = managedGroups.has(group);
      if (task?.checks?.length) {
        for (const check of task.checks) {
          if (check.name === "ntlm_generation" && settingMap.size > 0) continue;
          if (!settingMap.has(check.name)) {
            const detail = buildSettingDetail(
              check.name, undefined, undefined, current, reqMap, dcSettings, check, report?.dc_ldap_audit,
              sliManaged || managedChannels.has(check.name), check.name === "smb_spn_audit" || check.name === "ldap_cbt_events",
            );
            settingMap.set(check.name, detail);
          }
        }
        if (group === "ldap_audit" && report?.dc_ldap_audit && !settingMap.has("ldap_signing")) {
          settingMap.set("ldap_signing", buildSettingDetail("ldap_signing", "ldap_signing", undefined, current, reqMap, dcSettings, undefined, report.dc_ldap_audit, false, true));
        }
      } else {
        const catalog = GROUP_SETTINGS[group] ?? [];
        for (const item of catalog) {
          if (settingMap.has(item.name)) continue;
          const detail = buildSettingDetail(
            item.name, item.kind, item.mask, current, reqMap, dcSettings, undefined, report?.dc_ldap_audit,
            sliManaged || managedChannels.has(item.name), Boolean(item.readOnly && item.kind !== "ldap_level"),
          );
          if (group === "kerberos_certificates" || group === "boot_configuration") {
            if (current && detail.inForce === true && !managedGroups.has(group) && collectionExplicitlyExcludesGroup(agent, group)) {
              detail.inForce = false;
              detail.currentText = t("agents.auditTable.val.disabled");
            }
          }
          settingMap.set(item.name, detail);
        }
        if (group === "directory_changes") {
          for (const extra of ["replication_rights_sacl", "domain_root_sacl"]) {
            if ((dcSettings.has(extra) || reqMap.has(extra)) && !settingMap.has(extra)) {
              settingMap.set(extra, buildSettingDetail(extra, "sacl", undefined, current, reqMap, dcSettings, undefined, undefined, sliManaged));
            }
          }
        }
        if (group === "group_policy" && dcSettings.has("gpo_children_sacl") && !settingMap.has("gpo_children_sacl")) {
          settingMap.set("gpo_children_sacl", buildSettingDetail("gpo_children_sacl", "sacl", undefined, current, reqMap, dcSettings, undefined, undefined, sliManaged));
        }
        if (group === "ntlm_dc") {
          for (const extra of ["ntlm_domain_audit", "ntlm_incoming_audit"]) {
            if (dcSettings.has(extra) && !settingMap.has(extra)) {
              settingMap.set(extra, buildSettingDetail(extra, "setting", undefined, current, reqMap, dcSettings, undefined, undefined, sliManaged));
            }
          }
        }
        if (group === "smb_server_audit") {
          for (const extra of ["smb1_access_audit", "smb_signing_audit", "smb_spn_audit"]) {
            if (dcSettings.has(extra) && !settingMap.has(extra)) {
              settingMap.set(extra, buildSettingDetail(extra, "setting", undefined, current, reqMap, dcSettings, undefined, undefined, sliManaged, extra === "smb_spn_audit"));
            }
          }
        }
      }
    }

    const settings = [...settingMap.values()];
    const counted = settings.filter(item => !item.informational);
    const total = counted.length;
    const inForceCount = counted.filter(item => item.inForce === true).length;
    const disabledCount = counted.filter(item => item.inForce === false).length;
    const gpoItems = counted.filter(item => item.gpoManaged);
    const policyNames = [...new Set(gpoItems.map(item => item.policyName).filter((name): name is string => Boolean(name)))];
    const isGpoControlled = gpoItems.length > 0;
    const isEnabled = total > 0 && inForceCount === total;

    const pending = isPendingActive(pendingRows[spec.key]) ? pendingRows[spec.key] : undefined;
    const rowError = rowErrors[spec.key];
    const settingFailure = settings.map(item => item.failureText).find((text): text is string => Boolean(text));

    let statusText = "—";
    let statusTone: ComputedRow["statusTone"] = "muted";
    if (pending) {
      statusText = t(pending.action === "enabling" ? "agents.auditTable.enabling" : "agents.auditTable.disabling");
      statusTone = "pending";
    } else if (rowError) {
      statusText = t("agents.auditTable.enableFailed");
      statusTone = "danger";
    } else if (total > 0) {
      let base: string | null = null;
      if (isEnabled) {
        base = t("agents.auditTable.enabled");
        statusTone = "ok";
      } else if (disabledCount > 0 && inForceCount === 0 && disabledCount === total) {
        base = t("agents.auditTable.disabled");
        statusTone = "muted";
      } else if (disabledCount > 0) {
        base = t("agents.auditTable.disabledPartial", { disabled: disabledCount, total });
        statusTone = "muted";
      }
      if (isGpoControlled) {
        if (policyNames.length > 0) {
          const suffix = t("agents.auditTable.policySuffix", { name: policyNames.join(", ") });
          statusText = base ? `${base}${suffix}` : t("agents.auditTable.managedByGpo");
        } else {
          statusText = base ? `${base} · ${t("agents.auditTable.managedByGpo")}` : t("agents.auditTable.managedByGpo");
        }
      } else if (base) {
        statusText = base;
      }
    }

    const canTurnOn = offeredGroups.length > 0 && enableableGroups.length > 0 && !isGpoControlled;
    const canTurnOff = offeredGroups.length > 0 && supportsGroupRemoval && !isGpoControlled;
    const switchDisabled = globalDisabled || Boolean(pending) || isGpoControlled
      || (isEnabled ? !canTurnOff : !canTurnOn);

    const eventIds = offeredGroups.flatMap(group => GROUP_EVENT_IDS[group] ?? []);
    return [{
      spec,
      title: t(spec.titleKey),
      detect: t(spec.detectKey),
      offeredGroups,
      enableableGroups,
      optionalOffered,
      settings,
      eventIds,
      isEnabled,
      isGpoControlled,
      policyNames,
      statusText,
      statusTone,
      checked: isEnabled,
      switchDisabled,
      blockReason,
      failureReason: rowError?.message ?? settingFailure,
      canRetry: Boolean(rowError),
    }];
  });

  const enabledRowCount = rows.filter(row => row.isEnabled).length;
  const totalRowCount = rows.length;
  const enableAllGroups = rows.flatMap(row => !row.isEnabled && !row.isGpoControlled ? row.enableableGroups : []);
  const allComplete = totalRowCount > 0 && enabledRowCount === totalRowCount;
  const checkedAt = report?.checked_at ?? report?.reported_at;

  async function confirmRole() {
    if (globalDisabled || confirmation !== "available" || agent.machine_role != null || !Number.isSafeInteger(agent.server_id)) return;
    setRolePending(true);
    setGlobalError(undefined);
    try {
      await api.agentAction("role", {
        agent_id: agent.id,
        expected_revision: agent.policy_revision,
        expected_server_id: agent.server_id,
        confirm_dc_role: true,
      });
      await onSaved();
    } catch {
      setGlobalError({ message: t("agents.auditPlan.roleConflict") });
    } finally {
      setRolePending(false);
    }
  }

  async function executePlan(
    rowKeys: string[],
    action: "enabling" | "disabling",
    input: ReturnType<typeof buildEnablePlanInput>,
    retry: () => void,
    isEnableAll = false,
  ) {
    if (isEnableAll) setEnableAllPending(true);
    setGlobalError(undefined);
    setRowErrors(prev => {
      const next = { ...prev };
      for (const key of rowKeys) delete next[key];
      return next;
    });
    setPendingRows(prev => {
      const next = { ...prev };
      for (const key of rowKeys) next[key] = { action };
      return next;
    });
    try {
      const plan = await api.previewAgentAuditPlan(input);
      if (plan.supports_group_removal !== undefined) {
        setRemovalSupportByRevision({ revision: agent.policy_revision, supported: plan.supports_group_removal });
      }
      if (plan.tasks?.length) {
        setPreviewTasks({ revision: agent.policy_revision, tasks: plan.tasks });
      }
      if (action === "disabling" && plan.supports_group_removal === false) {
        setPendingRows(prev => {
          const next = { ...prev };
          for (const key of rowKeys) delete next[key];
          return next;
        });
        return;
      }
      if (!plan.can_apply) {
        const reasonKey: MessageKey = plan.requires_agent_update ? "agents.auditPlan.upgrade"
          : plan.channel_unavailable ? "agents.auditPlan.optionalUnavailable"
          : plan.awaiting_current_report ? "agents.auditPlan.checkPending"
          : "agents.auditPlan.error";
        const message = t(reasonKey);
        setPendingRows(prev => {
          const next = { ...prev };
          for (const key of rowKeys) delete next[key];
          return next;
        });
        if (isEnableAll) {
          setGlobalError({ message, retry });
        } else {
          setRowErrors(prev => {
            const next = { ...prev };
            for (const key of rowKeys) next[key] = { message, retry };
            return next;
          });
          if (rowKeys.length === 1) setExpandedRow(rowKeys[0]);
        }
        return;
      }
      const result = await api.applyAgentAuditPlan({ ...input, plan_sha256: plan.plan_sha256 });
      setPendingRows(prev => {
        const next = { ...prev };
        for (const key of rowKeys) next[key] = { action, savedRevision: result.policy_revision };
        return next;
      });
      await onSaved();
    } catch (failure) {
      const stale = isStalePlanError(failure);
      const message = t(planErrorMessageKey(failure));
      setPendingRows(prev => {
        const next = { ...prev };
        for (const key of rowKeys) delete next[key];
        return next;
      });
      if (isEnableAll) {
        setGlobalError({ message, retry });
      } else {
        setRowErrors(prev => {
          const next = { ...prev };
          for (const key of rowKeys) next[key] = { message, retry };
          return next;
        });
        if (rowKeys.length === 1) setExpandedRow(rowKeys[0]);
      }
      if (stale) void onSaved();
    } finally {
      if (isEnableAll) setEnableAllPending(false);
    }
  }

  function toggleRow(row: ComputedRow, next: boolean) {
    if (row.switchDisabled) return;
    if (next) {
      const targetGroups = row.enableableGroups;
      if (!targetGroups.length) return;
      const input = buildEnablePlanInput(agent, targetGroups, options, dcSettings, current);
      void executePlan([row.spec.key], "enabling", input, () => toggleRow(row, true));
    } else {
      const removeGroups = row.offeredGroups;
      if (!removeGroups.length) return;
      const input = buildDisablePlanInput(agent, removeGroups);
      void executePlan([row.spec.key], "disabling", input, () => toggleRow(row, false));
    }
  }

  function enableAll() {
    if (globalDisabled || !enableAllGroups.length) return;
    const targetRowKeys = rows.filter(row => !row.isEnabled && !row.isGpoControlled && row.enableableGroups.length > 0).map(row => row.spec.key);
    const input = buildEnablePlanInput(agent, enableAllGroups, options, dcSettings, current);
    void executePlan(targetRowKeys, "enabling", input, enableAll, true);
  }

  function optionalState(id: OptionalSwitchId): { checked: boolean; disabled: boolean; title: string; warning: string } {
    if (id === "process_command_line") {
      const checked = current && (report?.command_line_enabled === true || dcSettings.get("process_command_line")?.enabled === true);
      const gpo = current && dcSettings.get("process_command_line")?.state === "managed_by_gpo";
      return {
        checked,
        disabled: globalDisabled || gpo || isPendingActive(pendingRows.processes),
        title: t("agents.auditTable.optional.commandLine.title"),
        warning: t("agents.auditTable.optional.commandLine.warning"),
      };
    }
    if (id === "adws_connections") {
      const task = taskMap.get("adws_connections");
      const checked = current && (task?.state === "ok" || Boolean(agent.collection_policy?.audit_adws_connections && reqMap.get("filtering_platform_connection")?.actual_success === true));
      const issue = optionalGroupIssue(agent, "adws_connections", dcSettings, current);
      const disabled = globalDisabled || isPendingActive(pendingRows.directory_changes) || (checked ? !supportsGroupRemoval : Boolean(issue));
      return {
        checked,
        disabled,
        title: t("agents.auditTable.optional.adws.title"),
        warning: t("agents.auditTable.optional.adws.warning"),
      };
    }
    const task = taskMap.get("firewall_blocks");
    const checked = current && (task?.state === "ok" || reqMap.get("filtering_platform_connection")?.actual_failure === true && !collectionExplicitlyExcludesGroup(agent, "firewall_blocks"));
    const issue = optionalGroupIssue(agent, "firewall_blocks", dcSettings, current);
    const disabled = globalDisabled || isPendingActive(pendingRows.firewall) || (checked ? !supportsGroupRemoval : Boolean(issue));
    return {
      checked,
      disabled,
      title: t("agents.auditTable.optional.firewallBlocks.title"),
      warning: t("agents.auditTable.optional.firewallBlocks.warning"),
    };
  }

  function runOptionalChange(id: OptionalSwitchId, rowKey: string, next: boolean, limitValue?: string) {
    if (id === "process_command_line") {
      const input = buildEnablePlanInput(agent, ["processes"], options, dcSettings, current, { audit_process_command_line: next });
      void executePlan([rowKey], next ? "enabling" : "disabling", input, () => runOptionalChange(id, rowKey, next, limitValue));
      return;
    }
    if (id === "adws_connections") {
      if (next) {
        const windows: Record<string, boolean | number> = { audit_adws_connections: true };
        const parsed = limitValue?.trim() ? Number(limitValue) : undefined;
        if (parsed !== undefined && Number.isInteger(parsed) && parsed > 0) windows.adws_burst_threshold = parsed;
        const input = buildEnablePlanInput(agent, ["adws_connections"], options, dcSettings, current, windows);
        void executePlan([rowKey], "enabling", input, () => runOptionalChange(id, rowKey, true, limitValue));
      } else {
        const input = buildDisablePlanInput(agent, ["adws_connections"]);
        void executePlan([rowKey], "disabling", input, () => runOptionalChange(id, rowKey, false));
      }
      return;
    }
    if (next) {
      const input = buildEnablePlanInput(agent, ["firewall_blocks"], options, dcSettings, current, null);
      void executePlan([rowKey], "enabling", input, () => runOptionalChange(id, rowKey, true));
    } else {
      const input = buildDisablePlanInput(agent, ["firewall_blocks"]);
      void executePlan([rowKey], "disabling", input, () => runOptionalChange(id, rowKey, false));
    }
  }

  const columns: TableColumn<ComputedRow>[] = [
    {
      key: "group",
      label: t("agents.auditTable.col.group"),
      width: "26%",
      wrap: true,
      render: row => <span className="sli-agent-audit-table__group">
        <span aria-hidden="true" className="sli-agent-audit-table__chevron">{expandedRow === row.spec.key ? "▾" : "▸"}</span>
        <span>{row.title}</span>
      </span>,
    },
    {
      key: "detect",
      label: t("agents.auditTable.col.detect"),
      width: "40%",
      wrap: true,
      value: row => row.detect,
    },
    {
      key: "status",
      label: t("agents.auditTable.col.status"),
      width: "26%",
      wrap: true,
      render: row => <span className="sli-agent-audit-table__status" data-tone={row.statusTone}>
        <span>{row.statusText}</span>
        {row.canRetry ? <Button variant="ghost" className="sli-agent-audit-table__retry" onClick={event => {
          event.stopPropagation();
          rowErrors[row.spec.key]?.retry();
        }}>{t("agents.auditTable.retry")}</Button> : null}
      </span>,
    },
    {
      key: "toggle",
      label: "",
      width: "8%",
      align: "end",
      renderHeader: () => <span className="sli-ds-sr-only">{t("agents.auditTable.col.toggle")}</span>,
      render: row => <div className="sli-agent-audit-table__switch"
        onClick={event => event.stopPropagation()}
        onKeyDown={event => event.stopPropagation()}>
        <Switch className="sli-ds-switch" aria-label={row.title}
          isSelected={row.checked} isDisabled={row.switchDisabled}
          onChange={next => toggleRow(row, next)}>
          <span className="sli-ds-switch__track" aria-hidden="true"/>
        </Switch>
      </div>,
    },
  ];

  function renderDetails(row: ComputedRow) {
    const optionalId = row.spec.optionalSwitch && row.optionalOffered ? row.spec.optionalSwitch : undefined;
    const optional = optionalId ? optionalState(optionalId) : undefined;
    const retryAction = rowErrors[row.spec.key]?.retry;
    const eventList = optionalId === "adws_connections" && !row.offeredGroups.length
      ? [...GROUP_EVENT_IDS.adws_connections]
      : optionalId === "firewall_blocks" && !row.offeredGroups.length
        ? [...GROUP_EVENT_IDS.firewall_blocks]
        : row.eventIds;

    return <div className="sli-agent-audit-details">
      {row.settings.length > 0 ? <div className="sli-agent-audit-details__grid" role="group" aria-label={row.title}>
        <div className="sli-agent-audit-details__head">
          <span>{t("agents.auditTable.details.setting")}</span>
          <span>{t("agents.auditTable.details.required")}</span>
          <span>{t("agents.auditTable.details.current")}</span>
          <span>{t("agents.auditTable.details.owner")}</span>
        </div>
        {row.settings.map(item => <div className="sli-agent-audit-details__row" key={item.key}>
          <span>{item.label}</span>
          <span>{item.requiredText}</span>
          <span>{item.currentText}</span>
          <span>{item.ownerText}</span>
        </div>)}
      </div> : null}
      {row.failureReason || row.blockReason ? <div className="sli-agent-audit-details__issue" role={row.failureReason ? "alert" : "status"}>
        <span>{row.failureReason ?? row.blockReason}</span>
        {retryAction ? <Button onClick={() => retryAction()}>{t("agents.auditTable.retry")}</Button> : null}
      </div> : null}
      <div className="sli-agent-audit-details__events">
        {t("agents.auditTable.events", { ids: formatEventIds(eventList) })}
      </div>
      {optional && optionalId ? <div className="sli-agent-audit-details__optional">
        <div className="sli-agent-audit-details__optional-text">
          <span>{optional.title}</span>
          <small>{optional.warning}</small>
        </div>
        <div className="sli-agent-audit-table__switch"
          onClick={event => event.stopPropagation()}
          onKeyDown={event => event.stopPropagation()}>
          <Switch className="sli-ds-switch" aria-label={optional.title}
            isSelected={optional.checked} isDisabled={optional.disabled}
            onChange={next => {
              if (next) {
                setAdwsThreshold(String(agent.collection_policy?.adws_burst_threshold || ""));
                setConfirmOptional({ id: optionalId, rowKey: row.spec.key, title: optional.title, warning: optional.warning });
              } else {
                runOptionalChange(optionalId, row.spec.key, false);
              }
            }}>
            <span className="sli-ds-switch__track" aria-hidden="true"/>
          </Switch>
        </div>
      </div> : null}
    </div>;
  }

  return <section className="sli-agent-audit-table" aria-label={t("agents.windowsAudit")}>
    {canManage && confirmation ? <div className="sli-agent-audit-restore">
      <p role="status" id={descriptionId}>{t(confirmationMessages[confirmation])}</p>
      {confirmation === "available" && agent.machine_role == null && Number.isSafeInteger(agent.server_id)
        ? <div><Button aria-describedby={descriptionId} disabled={globalDisabled} onClick={() => void confirmRole()}>
          {t("agents.auditPlan.confirmRole")}
        </Button></div> : null}
    </div> : null}
    {agent.dc_collection_suspended ? <p role="alert">{t("agents.dcCollectionSuspended")}</p> : null}
    <div className="sli-agent-audit-table__toolbar">
      <span className="sli-agent-audit-table__summary">{t("agents.auditTable.enabledSummary", { enabled: enabledRowCount, total: totalRowCount })}</span>
      {!allComplete ? <Button variant="primary" disabled={globalDisabled || !enableAllGroups.length} onClick={enableAll}>
        {t("agents.auditTable.enableAll")}
      </Button> : null}
      {checkedAt ? <span className="sli-agent-audit-table__checked">
        {t("agents.auditTable.checkedAt", { date: formatDateTime(checkedAt, timeZone, { withYear: false }) })}
      </span> : null}
    </div>
    {globalError ? <div className="sli-agent-audit-details__issue" role="alert">
      <span>{globalError.message}</span>
      {globalError.retry ? <Button onClick={() => globalError.retry?.()}>{t("agents.auditTable.retry")}</Button> : null}
    </div> : null}
    <DataTable
      columns={columns}
      rows={rows}
      rowKey={row => row.spec.key}
      caption={t("agents.windowsAudit")}
      density="compact"
      showFooter={false}
      stickyHeader={false}
      selectedKey={expandedRow ?? undefined}
      onRowClick={row => setExpandedRow(prev => prev === row.spec.key ? null : row.spec.key)}
      renderExpandedRow={renderDetails}
    />
    <ModalOverlay className="sli-ds-modal" isOpen={Boolean(confirmOptional)} isDismissable onOpenChange={open => { if (!open) setConfirmOptional(null); }}>
      <Modal className="sli-ds-modal__panel">
        <Dialog className="sli-agent-audit-confirm" aria-describedby={confirmDescriptionId}>
          {confirmOptional ? <>
            <Heading slot="title" level={2}>{confirmOptional.title}</Heading>
            <p id={confirmDescriptionId}>{confirmOptional.warning}</p>
            {confirmOptional.id === "adws_connections" ? <label className="sli-ds-field">
              <span>{t("agents.auditPlan.adwsLimit")}</span>
              <input type="number" min={1} max={2147483647} step={1} placeholder={t("agents.auditPlan.adwsAutomatic")}
                value={adwsThreshold} onChange={event => setAdwsThreshold(event.target.value)}/>
            </label> : null}
            <div className="sli-ds-form__actions">
              <AriaButton className="sli-ds-button" autoFocus onPress={() => setConfirmOptional(null)}>{t("agents.cancel")}</AriaButton>
              <AriaButton className="sli-ds-button sli-ds-button--primary" isDisabled={globalDisabled} onPress={() => {
                const chosen = confirmOptional;
                const threshold = adwsThreshold;
                setConfirmOptional(null);
                runOptionalChange(chosen.id, chosen.rowKey, true, threshold);
              }}>{t("agents.auditApply")}</AriaButton>
            </div>
          </> : null}
        </Dialog>
      </Modal>
    </ModalOverlay>
  </section>;
}

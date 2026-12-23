import { useEffect, useId, useRef, useState } from "react";
import { api, ApiResponseError, type AgentItem } from "../../api/client";
import type { AgentAuditPlan, AgentAuditPlanInput, AgentAuditPlanOption, DcAuditSetting, DcAuditTaskObservation } from "../../api/agent-audit-types";
import { Button, DataTable, type TableColumn } from "../../design-system";
import { Checkbox } from "../../design-system/Checkbox";
import { t, type MessageKey } from "../../i18n";
import { ru } from "../../i18n/ru";
import { formatDateTime } from "../../shared/date-time";
import { AuditPurpose } from "./agent-audit-explanations";
import { authenticationPolicyChannel, dcFirewallChannel, smbAuditChannel } from "./agent-actions";
import "./agent-audit-plan.css";

const groups = ["logons", "accounts", "share_changes", "directory_changes", "replication", "policy_changes", "scheduled_tasks", "processes",
  "powershell", "dns", "dfsr", "ldap_audit", "kerberos_certificates", "group_policy"] as const;
const hostIntegrityGroups = ["boot_configuration", "code_integrity", "device_installation"];
const firewallGroups = ["firewall_policy", "firewall_blocks", "firewall_operational"];
const collectionOnlyGroups = ["ldap_audit", "kerberos_certificates", "boot_configuration", ...firewallGroups];
const confirmationMessages = {
  available: "agents.auditPlan.roleConfirmHelp", pending: "agents.auditPlan.rolePending",
  verify_source: "agents.auditPlan.roleVerifySource", check_required: "agents.auditPlan.checkPending",
  review_windows: "agents.auditPlan.roleReviewWindows", review_firewall: "agents.auditPlan.roleReviewFirewall",
  review_collection: "agents.auditPlan.roleReviewCollection", review_spn: "agents.auditPlan.roleReviewSpn",
} as const;
const protocolLogs: Record<string, string> = {
  authentication_policies: authenticationPolicyChannel, smb_server_audit: smbAuditChannel,
};
const optionalLogs: Record<string, string> = {
  ...protocolLogs,
  ntlm_dc: "Microsoft-Windows-NTLM/Operational",
  dc_laps: "Microsoft-Windows-LAPS/Operational", dns_records: "Microsoft-Windows-DNSServer/Audit",
  firewall_operational: dcFirewallChannel,
};
const protocolConsents = {
  audit_dc_ntlm_traffic: { group: "ntlm_dc", setting: "ntlm_domain_audit" },
  audit_dc_auth_policy_channel: { group: "authentication_policies", setting: authenticationPolicyChannel },
  audit_dc_smb_channel: { group: "smb_server_audit", setting: smbAuditChannel },
  audit_dc_smb1_access: { group: "smb_server_audit", setting: "smb1_access_audit" },
  audit_dc_smb_signing: { group: "smb_server_audit", setting: "smb_signing_audit" },
} as const;
type ProtocolConsent = keyof typeof protocolConsents;
const protocolFlags = Object.keys(protocolConsents) as ProtocolConsent[];
const isProtocol = (flag: string): flag is ProtocolConsent => Object.hasOwn(protocolConsents, flag);
const flags = ["audit_event_channels", "audit_process_command_line", "audit_powershell_script_block", "audit_powershell_modules",
  "audit_gpo_children_sacl", "audit_replication_rights_sacl", "audit_dpapi_backup_key_sacl", "audit_certificate_templates_sacl", "audit_adws_connections", "manage_domain_root_sacl", ...protocolFlags] as const;
type AuditFlag = (typeof flags)[number];

export function auditEnableFlags(settings: string[]) {
  const requested = settings.map(name => {
    if (name.includes("/") || ["DNS Server", "DFS Replication", "Directory Service"].includes(name)) return "audit_event_channels";
    if (name === "powershell_module_logging") return "audit_powershell_modules";
    return "audit_" + name;
  });
  return flags.filter(flag => requested.includes(flag));
}

function initialAuditSelection(enable: string, agent: AgentItem, options?: AgentAuditPlanOption[]) {
  const requested = enable.split(",");
  const selected = new Set<string>();
  const changes: Partial<Record<AuditFlag, boolean>> = {};
  const available = new Set<string>(options?.map(option => option.group) ?? groups);
  const missing = new Set(agent.windows_audit?.dc_settings?.filter(item => item.state === "missing").map(item => item.name));
  for (const flag of flags) {
    if (!requested.includes(flag)) continue;
    const channelGroups = flag === "audit_event_channels" ? options?.filter(option =>
      option.managed_event_channels.some(channel => missing.has(channel))).map(option => option.group) ?? [] : [];
    // PrintService is added dynamically to Processes on supporting domain controllers.
    if (flag === "audit_event_channels" && missing.has("Microsoft-Windows-PrintService/Admin")) channelGroups.push("processes");
    const group = isProtocol(flag) ? protocolConsents[flag].group
      : flag === "audit_process_command_line" ? "processes"
      : flag.startsWith("audit_powershell_") ? "powershell"
      : flag === "audit_replication_rights_sacl" || flag === "manage_domain_root_sacl" ? "directory_changes"
      : flag === "audit_gpo_children_sacl" ? "group_policy"
      : flag === "audit_event_channels" ? "processes" : flag.slice(6);
    const matches = (channelGroups.length ? channelGroups : [group]).filter(item => available.has(item));
    if (!matches.length) continue;
    matches.forEach(item => selected.add(item));
    // Sensitive Windows changes always require the administrator's own consent.
    if (!isProtocol(flag) && !["audit_adws_connections", "audit_dpapi_backup_key_sacl", "audit_certificate_templates_sacl"].includes(flag))
      changes[flag] = true;
  }
  return { selected: [...selected], changes };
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
const flagLabel = (value: boolean) => t(value ? "agents.on" : "agents.off");
const templateSteps = {
  journal: "agents.templates.journal", bind: "agents.templates.bind", privilege: "agents.templates.privilege",
  "SACL read": "agents.templates.read", "SACL write": "agents.templates.write",
  "helper start": "agents.templates.start", "helper exit": "agents.templates.exit",
} as const;
export function templateFailure(item?: DcAuditSetting) {
  if (item?.name !== "certificate_templates_sacl" || !["unknown", "access_denied"].includes(item.state)
    || !item.step || !Object.hasOwn(templateSteps, item.step) || typeof item.hresult !== "number"
    || !Number.isInteger(item.hresult) || item.hresult < -2147483648 || item.hresult > 2147483647) return null;
  const code = "0x" + (item.hresult >>> 0).toString(16).toUpperCase().padStart(8, "0");
  return t(templateSteps[item.step as keyof typeof templateSteps], { code });
}
const stateLabel = (item?: DcAuditSetting) => templateFailure(item) ?? auditPlanLabel(item?.state ?? "unknown");
const eventIds = (ids: number[]) => ids.length <= 10 ? ids.join(", ") || t("agents.dcNoAllowedIds") :
  <details><summary>{t("agents.auditPlan.eventCount", { count: ids.length })}</summary>{ids.join(", ")}</details>;

export function AuditPlanGroups({ value }: { value: unknown }) {
  return Array.isArray(value) ? value.filter((group): group is string => typeof group === "string").map(auditPlanLabel).join(", ") : "—";
}

function TaskObservations({ tasks, current, timeZone }: { tasks?: DcAuditTaskObservation[]; current: boolean; timeZone: string }) {
  return tasks?.length ? <div className="sli-agent-audit-observations">{tasks.map(task => <details key={task.group}>
    <summary>{auditPlanLabel(task.group)} · {auditPlanLabel(current ? task.state : "unknown")}</summary>
    <AuditPurpose group={task.group}/>
    <ul className="sli-agent-audit-task-results">{task.checks.map(check => <li key={check.name}>
      <strong>{auditPlanLabel(check.name)}</strong> · {auditCheckLabel(check.name, current ? check.state : "unknown", check.confirmed, check.policy_name)}{current && check.policy_name ? ` · ${check.policy_name}` : ""}
      {current && typeof check.audit_level === "number" ? <> · {t("agents.auditPlan.ldapLevel", { level: check.audit_level })}</> : null}
      {current && check.confirmed === true && check.state !== "ok" ? <> · {t("agents.auditMatch")}</> : null}
      {current && check.enabled_at ? <> · {t("agents.auditEnabledAt", { time: formatDateTime(check.enabled_at, timeZone, { withYear: false }) })}</> : null}
      {!current || check.state !== "ok" ? <AuditPurpose check={check}/> : null}
    </li>)}</ul>
  </details>)}</div> : null;
}

export function AgentAuditPlanControls({ agent, options, enable = "", canManage, timeZone, onSaved, busy = false }: {
  agent: AgentItem; options?: AgentAuditPlanOption[]; enable?: string; canManage: boolean; timeZone: string; onSaved: () => Promise<void>; busy?: boolean;
}) {
  const report = agent.windows_audit;
  const descriptionId = useId();
  const [initial] = useState(() => initialAuditSelection(canManage ? enable : "", agent, options));
  const [selected, setSelected] = useState(initial.selected);
  const [adwsLimit, setAdwsLimit] = useState<string>();
  const [manageOs, setManageOs] = useState(initial.selected.length > 0);
  const [changes, setChanges] = useState(initial.changes);
  const [preview, setPreview] = useState<{ input: AgentAuditPlanInput; plan: AgentAuditPlan }>();
  const previewHeading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { if (preview) previewHeading.current?.focus(); }, [preview]);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<MessageKey>();
  const [savedRevision, setSavedRevision] = useState<number>();
  const disabled = agent.status !== "active" || !canManage || busy || pending;
  const settings = new Map(report?.dc_settings?.map(item => [item.name, item]));
  const measured = report?.dc_audit_support === "v1";
  const current = measured && agent.audit_plan_ready === true;
  const confirmation = agent.dc_role_confirmation;
  const optionalIssue = (group: string): MessageKey | undefined => {
    if (protocolLogs[group] || group === "adws_connections" || group === "dpapi_activity" || group === "dpapi_backup_key_sacl" || group === "certificate_templates_sacl" || hostIntegrityGroups.includes(group) || firewallGroups.includes(group)) {
      if (confirmation === "pending") return "agents.auditPlan.rolePending";
      if (agent.machine_role !== "domain_controller" || confirmation) return "agents.auditPlan.dcRoleRequired";
    }
    if (group === "share_changes" && !agent.admin_events_v1) return "agents.auditPlan.capabilityMissing";
    if (group === "adws_connections" && !agent.dc_adws_v1) return "agents.auditPlan.capabilityMissing";
    if (group === "certificate_templates_sacl" && !agent.dc_certificate_templates_v1) return "agents.auditPlan.capabilityMissing";
    if (group === "dpapi_backup_key_sacl" && !agent.dc_dpapi_backup_key_v1) return "agents.auditPlan.capabilityMissing";
    if (group === "dpapi_activity" && !agent.dc_dpapi_audit_v1) return "agents.auditPlan.capabilityMissing";
    if (hostIntegrityGroups.includes(group) && !agent.host_integrity_audit_v1) return "agents.auditPlan.upgrade";
    if (firewallGroups.includes(group) && !agent.dc_firewall_audit_v1) return "agents.auditPlan.upgrade";
    const log = optionalLogs[group];
    if (!log) return undefined;
    if (protocolLogs[group] && (!agent.dc_optional_logs || !agent.dc_auth_smb_v1)) return "agents.auditPlan.capabilityMissing";
    if (!agent.dc_optional_logs || group === "ntlm_dc" && !agent.dc_ntlm_v1) return "agents.auditPlan.optionalUpgrade";
    if (!current) return "agents.auditPlan.checkPending";
    const item = settings.get(log);
    if (group === "firewall_operational" && item?.enabled !== true) {
      return item?.state === "managed_by_gpo" ? "agents.auditPlan.managed_by_gpo"
        : item?.state === "missing" ? "agents.auditPlan.readOnlyLogDisabled" : "agents.auditPlan.optionalUnavailable";
    }
    if (agent.collection_policy?.manage_windows_audit && agent.collection_policy.dc_audit_managed_event_channels?.includes(log))
      return undefined; // An earlier consent can still be revoked if the log becomes unavailable.
    if (protocolLogs[group]) {
      if (agent.dc_auth_smb_manage_v1 && protocolFlags.some(key =>
        protocolConsents[key].group === group && agent.collection_policy?.manage_windows_audit && agent.collection_policy[key]))
        return undefined; // Allow revocation even after the channel disappears.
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
  };
  const selectionBlocked = selected.some(group => optionalIssue(group))
    || selected.includes("adws_connections") && (!manageOs || changes.audit_adws_connections === undefined);
  const canManageSetting = (item?: DcAuditSetting) => current && item?.enabled != null
    && ["ok", "missing", "restored"].includes(item.state);
  const consentObservation = (key: ProtocolConsent) => {
    const first = settings.get(protocolConsents[key].setting);
    return key === "audit_dc_ntlm_traffic" && canManageSetting(first) ? settings.get("ntlm_incoming_audit") : first;
  };
  const consentBlocked = protocolFlags.some(key => preview?.input.windows?.[key] !== undefined
    && (!agent.dc_auth_smb_manage_v1 || preview.input.windows[key] === true && !canManageSetting(consentObservation(key))));
  const stale = preview !== undefined && (preview.input.expected_revision !== agent.policy_revision
    || preview.plan.can_apply && (!current || selectionBlocked || consentBlocked));
  const previewObservationCurrent = current && !stale && !preview?.plan.awaiting_current_report && !preview?.plan.requires_agent_update;
  const ldap = report?.dc_ldap_audit;
  const standardWindowsTask = selected.some(group => !collectionOnlyGroups.includes(group) && !protocolLogs[group]);
  const canChangeWindows = !selected.length || standardWindowsTask || Boolean(agent.dc_auth_smb_manage_v1 && selected.some(group => protocolLogs[group]));
  const relevantChecks = new Set(preview?.plan.tasks?.flatMap(task => task.checks.map(check => check.name)));
  const previewChannels = preview?.plan.collection.channels.filter(row => !relevantChecks.size || relevantChecks.has(row.name)
    || row.before !== row.after || row.event_ids_before.join() !== row.event_ids_after.join()) ?? [];
  const windowsChannels = [...new Set((options ?? []).filter(option => selected.includes(option.group)).flatMap(option => option.managed_event_channels))];
  const approvedChannels = windowsChannels.filter(channel => agent.collection_policy?.dc_audit_managed_event_channels?.includes(channel));
  const applicableFlags = flags.filter(key => isProtocol(key)
    ? agent.dc_auth_smb_manage_v1 && selected.includes(protocolConsents[key].group)
      && (key !== "audit_dc_ntlm_traffic" || settings.has("ntlm_domain_audit") || agent.collection_policy?.audit_dc_ntlm_traffic)
    : key === "audit_event_channels" && windowsChannels.length > 0
    || key === "audit_process_command_line" && selected.includes("processes")
    || (key === "audit_powershell_script_block" || key === "audit_powershell_modules") && selected.includes("powershell")
    || (key === "manage_domain_root_sacl" || key === "audit_gpo_children_sacl") && selected.some(item => item === "directory_changes" || item === "group_policy")
    || key === "audit_adws_connections" && selected.includes("adws_connections")
    || key === "audit_certificate_templates_sacl" && selected.includes("certificate_templates_sacl")
    || key === "audit_dpapi_backup_key_sacl" && selected.includes("dpapi_backup_key_sacl")
    || key === "audit_replication_rights_sacl" && selected.includes("directory_changes"));
  const columns: TableColumn<AgentAuditPlan["collection"]["channels"][number]>[] = [
    { key: "name", label: t("agents.channels"), value: row => row.name, wrap: true },
    { key: "before", label: t("agents.auditPlan.before"), wrap: true, render: row => row.before ? eventIds(row.event_ids_before) : flagLabel(false) },
    { key: "after", label: t("agents.auditPlan.after"), wrap: true, render: row => row.after ? eventIds(row.event_ids_after) : flagLabel(false) },
    { key: "actual", label: t("agents.auditPlan.actual"), wrap: true, render: row => stateLabel(previewObservationCurrent ? settings.get(row.name) : undefined) },
  ];

  function discard() { setPreview(undefined); setError(undefined); }
  async function confirmRole() {
    if (disabled || confirmation !== "available" || agent.machine_role != null || !Number.isSafeInteger(agent.server_id)) return;
    setPending(true);
    discard();
    try {
      await api.agentAction("role", { agent_id: agent.id, expected_revision: agent.policy_revision,
        expected_server_id: agent.server_id, confirm_dc_role: true });
      await onSaved();
    } catch {
      setError("agents.auditPlan.roleConflict");
    } finally { setPending(false); }
  }
  async function run(apply: boolean) {
    if (disabled || !selected.length || selectionBlocked || apply && (!preview?.plan.can_apply || stale)) return;
    setPending(true);
    setError(undefined);
    try {
      if (apply && preview) {
        const result = await api.applyAgentAuditPlan({ ...preview.input, plan_sha256: preview.plan.plan_sha256 });
        setSavedRevision(result.policy_revision);
        setPreview(undefined);
        setAdwsLimit(undefined);
        setManageOs(false);
        setChanges({});
        await onSaved();
      } else {
        const windows: Record<string, boolean | number> = Object.fromEntries(applicableFlags.flatMap(key => changes[key] === undefined ? [] : [[key, changes[key]]]));
        if (windows.audit_adws_connections && adwsLimit !== undefined)
          windows.adws_burst_threshold = Number(adwsLimit);
        const input = { agent_id: agent.id, expected_revision: agent.policy_revision, groups: selected,
          windows: manageOs && canChangeWindows && (standardWindowsTask || Object.keys(windows).length > 0) ? windows : null };
        setPreview({ input, plan: await api.previewAgentAuditPlan(input) });
      }
    } catch (failure) {
      const code = failure instanceof ApiResponseError ? failure.code : undefined;
      setError(code === "agent_policy_revision_conflict" || code === "agent_audit_plan_changed" ? "agents.auditPlan.stale"
        : code === "agent_audit_plan_dc_required" ? "agents.auditPlan.dcRoleRequired"
        : code === "agent_audit_plan_ca_required" ? "agents.templates.caRequired"
        : code === "agent_audit_channel_unavailable" ? "agents.auditPlan.optionalUnavailable"
        : code === "agent_audit_plan_agent_upgrade" ? "agents.auditPlan.upgrade"
        : code === "agent_audit_plan_agent_check_pending" ? "agents.auditPlan.checkPending" : "agents.auditPlan.error");
      if (apply) setPreview(undefined);
    } finally { setPending(false); }
  }

  return <section className="sli-agent-audit-plan" aria-label={t("agents.auditPlan.title")}>
    <h3>{t("agents.auditPlan.title")}</h3>
    {canManage && confirmation && <div className="sli-agent-audit-restore">
      <p role="status" id={descriptionId}>{t(confirmationMessages[confirmation])}</p>
      {confirmation === "available" && agent.machine_role == null && Number.isSafeInteger(agent.server_id) && !preview
        ? <div><Button aria-describedby={descriptionId} disabled={disabled} onClick={() => void confirmRole()}>
          {t("agents.auditPlan.confirmRole")}</Button></div> : null}
    </div>}
    {agent.dc_collection_suspended && <p role="alert">{t("agents.dcCollectionSuspended")}</p>}
    {!measured ? <p role="status">{t("agents.auditPlan.upgrade")}</p> : <p role="status">
      {t(current ? "agents.auditPlan.observed" : "agents.auditPlan.olderObservation", {
        at: formatDateTime(report?.checked_at ?? report?.reported_at, timeZone),
      })}</p>}
    {savedRevision !== undefined ? <p role="status">{t(current && agent.policy_revision === savedRevision
      ? "agents.auditPlan.received" : "agents.auditPlan.pending", { revision: savedRevision })}</p> : null}
    {settings.size ? <details>
      <summary>{t("agents.auditPlan.availability")}</summary>
      <dl>{[...settings.values()].map(item => <div key={item.name}><dt>{auditPlanLabel(item.name)}</dt><dd>{stateLabel(current ? item : undefined)}</dd></div>)}</dl>
    </details> : null}
    <TaskObservations tasks={agent.audit_plan_tasks} current={current} timeZone={timeZone}/>
    {ldap ? <details><summary>{auditPlanLabel("ldap_audit")}</summary>
      <p>{t("agents.auditWhy.group.ldap_audit")}</p>
      <dl>
        <div><dt>{auditPlanLabel("ldap_interface_events")}</dt><dd>{current && ldap.interface_events !== null
          ? t("agents.auditPlan.ldapLevel", { level: ldap.interface_events }) : auditPlanLabel("unknown")}</dd></div>
        <div><dt>{t("agents.auditPlan.ldapSigning")}</dt><dd>{current && ldap.signing !== null
          ? t(ldap.signing === 2 ? "agents.auditPlan.ldapRequired" : "agents.auditPlan.ldapOptional") : auditPlanLabel("unknown")}</dd></div>
        <div><dt>{t("agents.auditPlan.ldapChannelBinding")}</dt><dd>{current && ldap.channel_binding !== null
          ? t(ldap.channel_binding === 2 ? "agents.auditPlan.ldapRequired" : ldap.channel_binding === 1
            ? "agents.auditPlan.ldapSupported" : "agents.off") : auditPlanLabel("unknown")}</dd></div>
      </dl>
    </details> : null}

    {canManage && options?.some(item => item.group === "ldap_audit" || item.group === "ntlm_dc") && <details>
      <summary>{t("agents.auditPlan.sourceHelp")}</summary>
      {options.some(item => item.group === "ldap_audit") && <p>{t("agents.auditPlan.ldapHelp")}</p>}
      {options.some(item => item.group === "ntlm_dc") && <p>{t("agents.auditPlan.ntlmHelp")}</p>}
      <p>{t("agents.auditPlan.sourceRecheck")}</p>
    </details>}

    {canManage && !preview ? <form className="sli-ds-form" onSubmit={event => { event.preventDefault(); void run(false); }}>
      <fieldset className="sli-agent-audit-tasks sli-ds-form__fields" disabled={disabled}>
        <legend>{t("agents.auditPlan.tasks")}</legend>
        <div className="sli-ds-form__grid" data-columns="2">{(options?.map(option => option.group) ?? groups).map(group =>
          <div className="sli-agent-audit-task-option" key={group}>
            <Checkbox checked={selected.includes(group)} disabled={!selected.includes(group) && Boolean(optionalIssue(group))} onChange={event => {
              setSelected(event.target.checked ? [...selected, group] : selected.filter(item => item !== group));
              discard();
            }}>{auditPlanLabel(group)}</Checkbox>
            {group === "share_changes" && <small>Security · 5142, 5143, 5144 · {t("agents.auditSubcategory.file_share")} · {t("agents.workstationAudit.success")}</small>}
            {optionalIssue(group) && <small>{t(optionalIssue(group)!)}</small>}
            <details>
              <summary aria-label={t("agents.auditWhy.forTask", { task: auditPlanLabel(group) })}>{t("agents.auditWhy.column")}</summary>
              <AuditPurpose group={group}/>
            </details>
          </div>)}</div>
        <p>{t("agents.auditPlan.additive")}</p>
        {canChangeWindows ? <Checkbox checked={manageOs} onChange={event => { setManageOs(event.target.checked); discard(); }}>
          {t("agents.auditPlan.manage_windows_audit")}
        </Checkbox> : <p>{t("agents.auditPlan.readOnlyProfile")}</p>}
        {canChangeWindows && manageOs && applicableFlags.length ? <fieldset className="sli-agent-audit-consents sli-ds-form__fields">
          <legend>{t("agents.auditPlan.consents")}</legend>
          <p>{t("agents.auditPlan.previousConsent")}</p>
          {applicableFlags.map(key => {
            const observed = isProtocol(key) ? consentObservation(key) : undefined;
            const blocked = isProtocol(key) && !canManageSetting(observed);
            const approved = (isProtocol(key) || key === "audit_adws_connections" || key === "audit_dpapi_backup_key_sacl" || key === "audit_certificate_templates_sacl") && agent.collection_policy?.manage_windows_audit && agent.collection_policy[key];
            const description = descriptionId + "-" + key;
            return <div key={key}>
              <Checkbox aria-describedby={description} checked={changes[key] === true}
                disabled={blocked || changes[key] === false} onChange={event => {
                setChanges({ ...changes, [key]: event.target.checked ? true : undefined }); discard();
              }}>{auditPlanLabel(key)}{key === "audit_event_channels" && ` · ${windowsChannels.join(", ")}`}</Checkbox>
              <p id={description}>{key === "audit_event_channels"
                ? t("agents.auditWhy.manageChannels", { channels: windowsChannels.join(", ") }) : auditPlanLabel(key + "_help")}</p>
              {key === "audit_adws_connections" && changes[key] === true ? <label className="sli-ds-field">
                {t("agents.auditPlan.adwsLimit")}
                <input type="number" min={1} max={2147483647} step={1} placeholder={t("agents.auditPlan.adwsAutomatic")}
                  value={adwsLimit ?? (agent.collection_policy?.adws_burst_threshold || "")}
                  onChange={event => { setAdwsLimit(event.target.value); discard(); }}/>
              </label> : null}
              {blocked ? <p>{stateLabel(current ? observed : undefined)}</p> : null}
              {approved ? <Checkbox checked={changes[key] === false} disabled={changes[key] === true} onChange={event => {
                setChanges({ ...changes, [key]: event.target.checked ? false : undefined }); discard();
              }}>{t("agents.auditPlan.revokeSetting", { name: auditPlanLabel(key) })}</Checkbox> : null}
            </div>;
          })}
          {selected.includes("smb_server_audit") && agent.dc_auth_smb_manage_v1 ? <div>
            <strong>{auditPlanLabel("smb_spn_audit")} · {stateLabel(current ? settings.get("smb_spn_audit") : undefined)}</strong>
            <p>{t("agents.auditPlan.smbSpnReadOnly")}</p>
          </div> : null}
          {approvedChannels.length ? <div>
            <Checkbox aria-describedby={`${descriptionId}-revoke`} checked={changes.audit_event_channels === false}
              disabled={changes.audit_event_channels === true} onChange={event => {
                setChanges({ ...changes, audit_event_channels: event.target.checked ? false : undefined }); discard();
              }}>{t("agents.auditWhy.revokeChannels")}</Checkbox>
            <p id={`${descriptionId}-revoke`}>{t("agents.auditWhy.revokeChannelsHelp", { channels: approvedChannels.join(", ") })}</p>
          </div> : null}
        </fieldset> : null}
      </fieldset>
      <div className="sli-ds-form__actions"><Button type="submit" disabled={disabled || !selected.length || selectionBlocked}>
        {t("agents.auditPlan.preview")}
      </Button></div>
    </form> : null}

    {canManage && preview ? <section className="sli-agent-audit-preview" aria-label={t("agents.auditPlan.preview")}>
      <div className="sli-agent-audit-preview__heading">
        <div><h4 ref={previewHeading} tabIndex={-1}>{t("agents.auditPlan.preview")}</h4><p><AuditPlanGroups value={preview.input.groups}/></p></div>
        <Button disabled={disabled} onClick={discard}>{t("agents.auditPlan.editPlan")}</Button>
      </div>
      <DataTable columns={columns} rows={previewChannels} rowKey={row => row.name}
        caption={t("agents.auditPlan.eventIdsByChannel")} showFooter={false} stickyHeader={false}/>
      <TaskObservations tasks={preview.plan.tasks} current={previewObservationCurrent} timeZone={timeZone}/>
      {preview.plan.collection.allow_event_ids_before === null && preview.plan.collection.allow_event_ids_after !== null
        ? <p>{t("agents.auditPlan.explicitIds")}</p> : null}
      {preview.plan.windows.requested ? <>
        <h4>{t("agents.auditPlan.windowsChanges")}</h4>
        <p><AuditPlanGroups value={preview.plan.windows.audit_groups_after}/></p>
        <ul>{preview.plan.windows.flags.filter(flag => flag.before !== flag.after).map(flag => <li key={flag.name}>
          {auditPlanLabel(flag.name)} · {flagLabel(flag.before)} → {flagLabel(flag.after)}
        </li>)}</ul>
        {preview.plan.windows.requirements.length ? <details><summary>{t("agents.auditNeeded")}</summary>
          <ul>{preview.plan.windows.requirements.map(item => <li key={item.name}>
          {auditPlanLabel(item.name)} · {t(item.success && item.failure ? "agents.auditMask.both" : item.success ? "agents.auditMask.success" : "agents.auditMask.failure")}
        </li>)}</ul></details> : null}
        {preview.plan.windows.event_channels_before?.length || preview.plan.windows.event_channels_after?.length
          ? <section aria-label={t("agents.auditPlan.windowsChannels")}>
            <h5>{t("agents.auditPlan.windowsChannels")}</h5>
            <p>{t("agents.auditPlan.before")} · {preview.plan.windows.event_channels_before?.join(", ") || t("table.noValue")}</p>
            <p>{t("agents.auditPlan.after")} · {preview.plan.windows.event_channels_after?.join(", ") || t("table.noValue")}</p>
          </section> : null}
        <p>{t("agents.auditPlan.gpo")}</p>
      </> : <p>{t("agents.auditPlan.collectionOnly")}</p>}
      {stale ? <p role="alert">{t("agents.auditPlan.stale")}</p> : null}
      {preview.plan.requires_agent_update && measured ? <p role="status">{t("agents.auditPlan.upgrade")}</p> : null}
      {preview.plan.awaiting_current_report ? <p role="status">{t("agents.auditPlan.checkPending")}</p> : null}
      {preview.plan.channel_unavailable ? <p role="status">{t("agents.auditPlan.optionalUnavailable")}</p> : null}
      {!preview.plan.can_apply && !preview.plan.channel_unavailable && !preview.plan.requires_agent_update && !preview.plan.awaiting_current_report ? <p>{t("agents.auditPlan.noChanges")}</p> : null}
      <div className="sli-ds-form__actions"><Button variant="primary" disabled={disabled || stale || !preview.plan.can_apply} onClick={() => void run(true)}>{t("agents.auditPlan.apply")}</Button></div>
    </section> : null}
    {error ? <p role="alert">{t(error)}</p> : null}
  </section>;
}

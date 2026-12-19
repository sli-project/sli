import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { AppControlStatus, OutlookNtlmStatus, SmbClientStatus } from "./app-control-status";
import { DefenderStatus } from "./defender-status";
import { WorkstationSigmaStatus } from "./workstation-sigma-status";
import { WorkstationSysmonStatus } from "./workstation-sysmon-status";
import { api, ApiResponseError, type AgentItem } from "../../api/client";
import { AuditPurpose } from "./agent-audit-explanations";
import type { WorkstationAuditInput, WorkstationAuditPlan } from "../../api/agent-audit-types";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";

const groupLabels: Record<string, MessageKey> = {
  logons: "agents.auditPlan.logons",
  session_connections: "agents.auditPlan.session_connections",
  local_accounts: "agents.workstationAudit.localAccounts",
  service_installation: "agents.workstationAudit.serviceInstallation",
  local_admins: "agents.workstationAudit.localAdmins",
  scheduled_tasks: "agents.auditPlan.scheduled_tasks",
  processes: "agents.auditPlan.processes",
  usb: "agents.workstationAudit.usb",
  code_integrity: "agents.auditPlan.code_integrity",
  device_installation: "agents.auditPlan.device_installation",
};

const reasons: Record<string, MessageKey> = {
  module_disabled: "agents.workstationAudit.moduleDisabled",
  scope_unavailable: "agents.workstationAudit.scopeUnavailable",
  collection_paused: "agents.workstationAudit.collectionPaused",
  role_unconfirmed: "agents.workstationAudit.roleUnconfirmed",
  not_admitted: "agents.workstationAudit.notAdmitted",
  excluded_by_profile: "agents.workstationAudit.excludedByProfile",
  agent_check_pending: "agents.auditPlan.checkPending",
  agent_upgrade: "agents.auditPlan.upgrade",
};

const stateLabels: Record<string, MessageKey> = {
  ok: "agents.auditPlan.ok", unknown: "agents.auditPlan.unknown", missing: "agents.auditPlan.missing",
  managed_by_gpo: "agents.auditPlan.managed_by_gpo",
};

function groupLabel(name: string) { return groupLabels[name] ? t(groupLabels[name]) : name; }
function reasonLabel(reason: string) { return t(reasons[reason] ?? "agents.auditPlan.error"); }
function statusLabel(value: boolean | null | undefined) {
  return t(value === true ? "agents.auditPlan.ok" : value === false ? "agents.auditPlan.missing" : "agents.auditPlan.unknown");
}

function Requirement({ check }: { check: WorkstationAuditPlan["groups"][number]["checks"][number] }) {
  return <div>{t(`agents.auditSubcategory.${check.name}` as MessageKey)} · {t(stateLabels[check.state])}
    {check.policy_name ? ` · ${check.policy_name}` : ""}
    {check.success ? <> · {t("agents.workstationAudit.success")} {statusLabel(check.actual_success)}</> : null}
    {check.failure ? <> · {t("agents.workstationAudit.failure")} {statusLabel(check.actual_failure)}</> : null}
  </div>;
}

export function WorkstationAuditPlanControls({ agent, onSaved, timeZone, sessionKey }: { sessionKey?: string; agent: AgentItem; onSaved: () => Promise<unknown>; timeZone: string }) {
  const [selected, setSelected] = useState<string[]>([]);
  const [commandLine, setCommandLine] = useState<boolean | null>(null);
  const [preview, setPreview] = useState<{ input: WorkstationAuditInput; plan: WorkstationAuditPlan }>();
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [savedRevision, setSavedRevision] = useState<number>();
  const initial: WorkstationAuditInput = { agent_id: agent.id, expected_revision: agent.policy_revision, groups: [], command_line: null, restore: false };
  const current = useQuery({ queryKey: ["agent-workstation-audit", sessionKey, agent.id, agent.policy_revision],
    queryFn: () => api.previewWorkstationAuditPlan(initial), retry: false, refetchOnWindowFocus: false,
    refetchInterval: query => !preview && savedRevision === undefined && ["agent_check_pending", "role_unconfirmed"].includes(query.state.data?.blocking_reason ?? "") ? 15_000 : false });
  const scope = preview?.plan ?? current.data;
  const disabled = busy || savedRevision !== undefined || !scope || Boolean(scope.blocking_reason);

  async function run(action: "preview" | "restore" | "apply") {
    if (disabled) return;
    setBusy(true);
    setError(undefined);
    try {
      if (action === "apply" && preview?.plan.can_apply) {
        const result = await api.applyWorkstationAuditPlan({ ...preview.input, plan_sha256: preview.plan.plan_sha256 });
        setSavedRevision(result.policy_revision);
        setSelected([]);
        setCommandLine(null);
        setPreview(undefined);
        await onSaved();
      } else if (action !== "apply") {
        const input = action === "restore" ? { ...initial, restore: true } : { ...initial, groups: selected, command_line: commandLine };
        setPreview({ input, plan: await api.previewWorkstationAuditPlan(input) });
      }
    } catch (failure) {
      setPreview(undefined);
      const code = failure instanceof ApiResponseError ? failure.code : undefined;
      setError(code === "agent_policy_revision_conflict" || code === "agent_audit_plan_changed" ? t("agents.auditPlan.stale")
        : reasonLabel(code?.replace("agent_workstation_audit_", "") ?? ""));
    } finally { setBusy(false); }
  }

  return <section className="sli-agent-audit-plan" aria-label={t("agents.workstationAudit.title")}>
    <h3>{t("agents.workstationAudit.title")}</h3>
    {current.isPending ? <p role="status">{t("agents.auditPlan.checkPending")}</p> : null}
    {current.isError ? <p role="alert">{t("agents.auditPlan.error")}</p> : null}
    {error ? <p role="alert">{error}</p> : null}
    {savedRevision !== undefined ? <p role="status">{t("agents.workstationAudit.saved")}</p> : null}
    {scope?.blocking_reason ? <p role="status">{reasonLabel(scope.blocking_reason)}</p> : null}
    {scope ? <>
      {scope.observed_at ? <p>{t("agents.workstationAudit.checkedAt", { date: formatDateTime(scope.observed_at, timeZone) })}</p> : null}
      {!preview ? <form className="sli-ds-form" onSubmit={event => { event.preventDefault(); void run("preview"); }}>
        <fieldset className="sli-ds-form__fields" disabled={disabled}>
          <legend>{t("agents.workstationAudit.scope")}</legend>
          {!!scope.defender_event_ids?.length && <div>Microsoft-Windows-Windows Defender/Operational · {scope.defender_event_ids.join(", ")} · {t("agents.workstationAudit.channelOnly")}</div>}
          {scope.groups.map(item => <div key={item.group}>
            <label><input type="checkbox" checked={selected.includes(item.group) || scope.active_groups.includes(item.group)}
              disabled={item.unavailable !== null || scope.active_groups.includes(item.group)}
              onChange={event => { setSelected(event.target.checked ? [...selected, item.group] : selected.filter(group => group !== item.group)); }} />
            {groupLabel(item.group)} · Security · {item.event_ids.join(", ")}</label>
            {item.unavailable ? <div>{reasonLabel(item.unavailable)}</div> : null}
            {["code_integrity", "device_installation"].includes(item.group) ? <details>
              <summary>{t("agents.auditWhy.column")}</summary><AuditPurpose group={item.group}/>
            </details> : null}
            {item.checks.map(check => <Requirement key={check.name} check={check}/>)}
          </div>)}
          {selected.includes("processes") || scope.active_groups.includes("processes") ? <label>
            <input type="checkbox" checked={commandLine ?? scope.command_line} onChange={event => {
              setCommandLine(event.target.checked);
              if (event.target.checked && !selected.includes("processes")) setSelected([...selected, "processes"]);
            }} />{t("agents.auditPlan.audit_process_command_line")}
          </label> : null}
        </fieldset>
        <div className="sli-ds-form__actions">
          <button type="submit" className="sli-ds-button" disabled={disabled || !selected.length && commandLine === null}>{t("agents.auditPlan.preview")}</button>
          {scope.active_groups.length ? <button type="button" className="sli-ds-button" disabled={disabled} onClick={() => void run("restore")}>{t("agents.auditPlan.restoreTitle")}</button> : null}
        </div>
      </form> : <div>
        <h4>{t(preview.input.restore ? "agents.auditPlan.restoreTitle" : "agents.auditPlan.preview")}</h4>
        {preview.input.restore ? <p>{t("agents.auditPlan.restoreKeepsCollection")}</p> : <>
          {scope.groups.filter(item => scope.resulting_groups.includes(item.group)).map(item => <div key={item.group}>
            <strong>{groupLabel(item.group)}</strong> · Security · {item.event_ids.join(", ")}
            {item.checks.map(check => <Requirement key={check.name} check={check}/>)}
          </div>)}
          <p>{t("agents.auditPlan.audit_process_command_line")} · {statusLabel(scope.command_line_enabled)} → {statusLabel(scope.resulting_command_line)}</p>
        </>}
        {scope.unavailable_groups.length ? <p role="alert">{t("agents.auditPlan.stale")}</p> : null}
        <button type="button" className="sli-ds-button" disabled={busy} onClick={() => setPreview(undefined)}>{t("pluginPage.checks.cancel")}</button>{" "}
        <button type="button" className="sli-ds-button" disabled={disabled || !preview.plan.can_apply} onClick={() => void run("apply")}>{t("agents.auditPlan.apply")}</button>
      </div>}
      {!preview && savedRevision === undefined && <WorkstationSigmaStatus sessionKey={sessionKey}
        agentId={agent.id} revision={agent.policy_revision} timeZone={timeZone}/>}
      {!preview && savedRevision === undefined && <WorkstationSysmonStatus sessionKey={sessionKey}
        key={"sysmon-" + sessionKey + agent.id + agent.policy_revision}
        agentId={agent.id} revision={agent.policy_revision} timeZone={timeZone}/>}
      {!preview && savedRevision === undefined && <DefenderStatus agentId={agent.id} revision={agent.policy_revision} timeZone={timeZone}/>}
      {!preview && savedRevision === undefined && <AppControlStatus sessionKey={sessionKey} key={agent.id + agent.policy_revision}
        agentId={agent.id} revision={agent.policy_revision} timeZone={timeZone}/>}
      {!preview && savedRevision === undefined && <OutlookNtlmStatus sessionKey={sessionKey} key={"ntlm-" + agent.id + agent.policy_revision}
        agentId={agent.id} revision={agent.policy_revision} timeZone={timeZone}/>}
      {!preview && savedRevision === undefined && <SmbClientStatus sessionKey={sessionKey} key={"smb-" + agent.id + agent.policy_revision}
        agentId={agent.id} revision={agent.policy_revision} timeZone={timeZone}/>}
      <h4>{t("agents.auditPlan.powershell")}</h4>
      <p>{t("agents.workstationAudit.powershellUnavailable")}</p>
      <dl>
        <dt>Microsoft-Windows-PowerShell/Operational</dt><dd>{statusLabel(scope.powershell?.channel_enabled)}</dd>
        <dt>{t("agents.auditPlan.powershell_script_block")}</dt><dd>{statusLabel(scope.powershell?.script_block_logging_enabled)}</dd>
      </dl>
    </> : null}
  </section>;
}

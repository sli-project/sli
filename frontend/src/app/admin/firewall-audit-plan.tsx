import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, ApiResponseError, type AgentItem } from "../../api/client";
import type { FirewallAuditCheck, FirewallAuditInput, FirewallAuditPlan } from "../../api/agent-audit-types";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";

const channelSetting = "firewall_event_log";
const groupNames: Record<string, MessageKey> = {
  firewall_policy: "agents.auditPlan.firewall_policy",
  firewall_blocks: "agents.auditPlan.firewall_blocks",
  firewall_operational: "agents.auditPlan.firewall_operational",
};
const settingNames: Record<string, MessageKey> = {
  mpssvc_rule_level_policy_change: "agents.auditSubcategory.mpssvc_rule_level_policy_change",
  other_system_events: "agents.auditSubcategory.other_system_events",
  filtering_platform_connection: "agents.auditSubcategory.filtering_platform_connection",
  [channelSetting]: "agents.firewallAudit.operationalLog",
};
const reasonNames: Record<string, MessageKey> = {
  agent_disabled: "agents.disabled",
  agent_upgrade: "agents.firewallAudit.upgrade",
  role_unconfirmed: "agents.firewallAudit.roleUnconfirmed",
  scope_unavailable: "agents.firewallAudit.scopeUnavailable",
  excluded_by_profile: "agents.workstationAudit.excludedByProfile",
  channel_unverified: "agents.firewallAudit.channelUnverified",
  collection_paused: "agents.firewallAudit.collectionPaused",
  agent_check_pending: "agents.auditPlan.checkPending",
  restore_required: "agents.firewallAudit.restoreRequired",
  setting_blocked: "agents.firewallAudit.settingBlocked",
  unchanged: "agents.firewallAudit.unchanged",
};
const stateNames: Record<FirewallAuditCheck["state"], MessageKey> = {
  ok: "agents.auditPlan.ok",
  missing: "agents.firewallAudit.missing",
  managed_by_gpo: "agents.auditPlan.managed_by_gpo",
  access_denied: "agents.auditPlan.access_denied",
  unavailable: "agents.auditPlan.unavailable",
  unknown: "agents.auditPlan.unknown",
  applied: "agents.firewallAudit.applied",
  restored: "agents.auditPlan.restored",
  restore_required: "agents.firewallAudit.restoreRequired",
  conflict: "agents.auditPlan.conflict",
  registration_changed: "agents.firewallAudit.registrationChanged",
};

function maskText(name: string, mask: number | null) {
  if (mask === null) return t("agents.auditPlan.unknown");
  if (name === channelSetting) return t(mask === 1 ? "agents.auditPlan.ok" : "agents.auditPlan.missing");
  const keys: MessageKey[] = ["agents.auditPlan.missing", "agents.workstationAudit.success",
    "agents.workstationAudit.failure", "agents.firewallAudit.successAndFailure"];
  return t(keys[mask] ?? "agents.auditPlan.unknown");
}

function reasonText(reason: string) {
  return t(reasonNames[reason] ?? "agents.auditPlan.error");
}

function updateChoice(current: string[], name: string, checked: boolean) {
  return checked ? [...current, name] : current.filter(item => item !== name);
}

type FirewallAuditProps = {
  agent: AgentItem;
  timeZone: string;
  sessionKey: string;
  busy?: boolean;
  onlyWhenActionNeeded?: boolean;
  onSaved: () => Promise<unknown>;
};

export function FirewallAuditPlanControls(props: FirewallAuditProps) {
  const { agent, sessionKey } = props;
  const identity = JSON.stringify([sessionKey, agent.id, agent.policy_revision, agent.status,
    agent.firewall_audit_plan_v1, agent.firewall_audit_restore_incompatible, agent.workstation_firewall_collection_suspended]);
  return <FirewallAuditForm key={identity} {...props} identity={identity}/>;
}

function FirewallAuditForm({ agent, timeZone, onSaved, identity, busy: parentBusy, onlyWhenActionNeeded = false }: FirewallAuditProps & { identity: string }) {
  const [collection, setCollection] = useState<string[]>();
  const [expansions, setExpansions] = useState<string[]>([]);
  const [settings, setSettings] = useState<string[]>();
  const [preview, setPreview] = useState<{ input: FirewallAuditInput; plan: FirewallAuditPlan }>();
  const [pending, setBusy] = useState(false);
  const busy = pending || parentBusy || agent.status !== "active";
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string>();
  const input: FirewallAuditInput = { agent_id: agent.id, expected_revision: agent.policy_revision, action: "inspect", groups: [] };
  const inspection = useQuery({
    queryKey: ["agent-firewall-audit", identity],
    gcTime: 0,
    refetchOnMount: "always",
    queryFn: () => api.previewFirewallAuditPlan(input),
    retry: false,
    refetchOnWindowFocus: false,
    refetchInterval: query => !preview && !busy && !saved && (!query.state.data?.observed_at || query.state.data.can_restore) ? 15_000 : false,
  });
  const matches = (plan?: FirewallAuditPlan) => plan?.agent_id === input.agent_id && plan.expected_revision === input.expected_revision;
  const plan = inspection.isSuccess && matches(inspection.data) ? inspection.data : undefined;
  const wantedCollection = collection ?? plan?.current_groups.filter(group => group.selected).map(group => group.name) ?? [];
  const wantedSettings = settings ?? plan?.active_settings ?? [];
  const blocked = !plan || Boolean(plan.blocking_reason) || busy || saved;

  async function prepare(action: FirewallAuditInput["action"], groups: string[]) {
    if (!plan || busy || saved || (action === "restore" ? !plan.can_restore : blocked)) return;
    setBusy(true);
    setError(undefined);
    try {
      const next: FirewallAuditInput = { ...input, action, groups };
      if (action === "collect" && expansions.length) next.expand_groups = expansions.filter(item => groups.includes(item));
      const response = await api.previewFirewallAuditPlan(next);
      if (!matches(response)) throw new ApiResponseError(409, "agent_policy_revision_conflict");
      setPreview({ input: next, plan: response });
    } catch (failure) {
      await fail(failure);
    } finally {
      setBusy(false);
    }
  }

  async function confirm() {
    if (!plan || !preview?.plan.can_apply || !matches(preview.plan) || preview.plan.blocking_reason || busy || saved) return;
    setBusy(true);
    setError(undefined);
    try {
      await api.applyFirewallAuditPlan({ ...preview.input, plan_sha256: preview.plan.plan_sha256 });
      setSaved(true);
      setPreview(undefined);
      await onSaved();
    } catch (failure) {
      await fail(failure);
    } finally {
      setBusy(false);
    }
  }

  async function fail(failure: unknown) {
    const code = failure instanceof ApiResponseError ? failure.code : "";
    setPreview(undefined);
    if (code === "agent_policy_revision_conflict" || code === "agent_audit_plan_changed") {
      setError(t("agents.auditPlan.stale"));
      if (code === "agent_policy_revision_conflict") await onSaved();
      else await inspection.refetch();
    } else {
      setError(reasonText(code?.replace(/^agent_firewall_audit_/, "") ?? ""));
    }
  }

  const hasAgentFirewallAction = Boolean(
    agent.firewall_audit_restore_incompatible || agent.workstation_firewall_collection_suspended,
  );
  const hasPlanFirewallAction = Boolean(
    plan && ((plan.active_settings?.length ?? 0) > 0 || plan.restore_required || plan.older_collection_suspended),
  );
  if (onlyWhenActionNeeded && !hasAgentFirewallAction && !hasPlanFirewallAction && !saved) {
    return null;
  }

  return <section className="sli-agent-audit-plan" aria-label={t("agents.firewallAudit.title")}>
    <h3>{t("agents.firewallAudit.title")}</h3>
    {agent.workstation_firewall_collection_suspended ? <p role="alert">{t("agents.firewallAudit.collectionSuspended")}</p> : null}
    {agent.firewall_audit_restore_incompatible ? <p role="alert">{t("agents.firewallAudit.restoreIncompatible")}</p> : null}
    {inspection.isPending ? <p role="status">{t("agents.auditPlan.checkPending")}</p> : null}
    {inspection.isSuccess && !plan ? <p role="alert">{t("agents.auditPlan.stale")}</p> : null}
    {inspection.isError || error ? <p role="alert">{error ?? t("agents.auditPlan.error")}</p> : null}
    {saved ? <p role="status">{t("agents.firewallAudit.waitForResult")}</p> : null}
    {plan && !saved ? <>
      {plan.blocking_reason ? <p role="status">{reasonText(plan.blocking_reason)}</p> : null}
      {plan.observed_at ? <p>{t("agents.firewallAudit.checkedAt", { date: formatDateTime(plan.observed_at, timeZone) })}</p> : null}
      {plan.safe_to_downgrade ? <p>{t("agents.firewallAudit.noPendingRestore")}</p> : null}
      {plan.older_collection_suspended ? <p>{t(plan.workstation ? "agents.firewallAudit.olderCollection" : "agents.firewallAudit.olderDcCollection")}</p> : null}
      {plan.restore_required ? <p role="alert">{t("agents.firewallAudit.restoreRequired")}</p> : null}
      {!preview && plan.workstation ? <fieldset className="sli-agent-audit-consents" disabled={blocked}>
        <legend>{t("agents.firewallAudit.collection")}</legend>
        <p>{t("agents.firewallAudit.collectionScope")}</p>
        {plan.current_groups.map(group => <div key={group.name}>
          <label><input type="checkbox" checked={wantedCollection.includes(group.name)} onChange={event => {
            setCollection(updateChoice(wantedCollection, group.name, event.target.checked));
            if (!event.target.checked) setExpansions(expansions.filter(item => item !== group.name));
          }} /> {t(groupNames[group.name])}</label>
          <p>{t(group.name === "firewall_operational" ? "agents.firewallAudit.operationalLog" : "agents.firewallAudit.securityLog")} · {group.event_ids.join(", ")}</p>
          {group.selected && group.selected_ids.length < group.event_ids.length ? <>
            <p>{t("agents.firewallAudit.partial", { ids: group.selected_ids.join(", ") })}</p>
            {wantedCollection.includes(group.name) ? <label><input type="checkbox" checked={expansions.includes(group.name)}
              onChange={event => setExpansions(updateChoice(expansions, group.name, event.target.checked))}/>
              {t("agents.firewallAudit.expand")}</label> : null}
          </> : null}
          {group.name === "firewall_blocks" ? <p>{t("agents.firewallAudit.blockVolume")}</p> : null}
        </div>)}
        <div><button className="sli-ds-button" type="button" disabled={!collection && !expansions.length} onClick={() => void prepare("collect", wantedCollection)}>
          {t("agents.firewallAudit.previewCollection")}
        </button></div>
      </fieldset> : null}
      {!preview ? <fieldset className="sli-agent-audit-consents" disabled={blocked}>
        <legend>{t("agents.firewallAudit.windowsSettings")}</legend>
        <p>{t("agents.firewallAudit.windowsScope")}</p>
        {plan.checks.map(check => <div key={check.name}>
          <span>
            <label><input type="checkbox" checked={wantedSettings.includes(check.name)} onChange={event =>
              setSettings(updateChoice(wantedSettings, check.name, event.target.checked))} /> {t(settingNames[check.name])}</label>
            {" · "}{t("agents.firewallAudit.currentMask", { mask: maskText(check.name, check.current_mask) })}
            {" · "}{t("agents.auditNeeded")} {maskText(check.name, check.target_mask)}
            {check.state !== "ok" && check.state !== "missing" && <> · {t(stateNames[check.state])}</>}
          </span>
        </div>)}
        <div><button className="sli-ds-button" type="button" disabled={!settings || wantedSettings.length === 0}
          onClick={() => void prepare("manage", wantedSettings)}>{t("agents.firewallAudit.previewWindows")}</button></div>
      </fieldset> : null}
      {!preview && plan.can_restore ? <section className="sli-agent-audit-restore">
        <h4>{t("agents.auditPlan.restoreTitle")}</h4>
        <p>{t("agents.firewallAudit.restoreScope")}</p>
        <button className="sli-ds-button" type="button" disabled={busy} onClick={() => void prepare("restore", [])}>
          {t("agents.firewallAudit.previewRestore")}
        </button>
      </section> : null}
      {preview ? <section className="sli-agent-audit-preview">
        <h4>{t("agents.auditPlan.preview")}</h4>
        {preview.plan.blocking_reason ? <p role="alert">{reasonText(preview.plan.blocking_reason)}</p> : null}
        {preview.input.action === "collect" ? <>
          {preview.plan.added_event_ids.length ? <p>{t("agents.firewallAudit.added", { ids: preview.plan.added_event_ids.join(", ") })}</p> : null}
          {preview.plan.removed_event_ids.length ? <p>{t("agents.firewallAudit.removed", { ids: preview.plan.removed_event_ids.join(", ") })}</p> : null}
          <p>{preview.plan.event_ids_after.length
            ? t("agents.firewallAudit.idsAfter", { ids: preview.plan.event_ids_after.join(", ") })
            : t("agents.firewallAudit.stopCollection")}</p>
          {preview.plan.event_ids_after.includes(5157) ? <p>{t("agents.firewallAudit.blockVolume")}</p> : null}
          {preview.plan.older_collection_suspended_after ? <p>{t("agents.firewallAudit.olderCollection")}</p> : null}
        </> : <>
          <p>{t(preview.input.action === "restore" ? "agents.firewallAudit.restoreScope" : "agents.firewallAudit.windowsScope")}</p>
          <ul>{preview.plan.checks.filter(check => preview.plan.active_settings.includes(check.name)
            || preview.plan.settings_after.includes(check.name) || preview.input.action === "restore" && check.owned)
            .map(check => <li key={check.name}>{t(settingNames[check.name])} · {t(stateNames[check.state])} · {
              t("agents.firewallAudit.currentMask", { mask: maskText(check.name, check.current_mask) })
            } · {preview.plan.settings_after.includes(check.name)
              ? t("agents.firewallAudit.after", { mask: maskText(check.name, check.current_mask === null
                  ? null : check.current_mask | check.target_mask) })
              : t("agents.firewallAudit.revoke")}</li>)}</ul>
        </>}
        <div className="sli-ds-form__actions">
          <button className="sli-ds-button" type="button" disabled={busy} onClick={() => setPreview(undefined)}>{t("agents.firewallAudit.back")}</button>
          <button className="sli-ds-button sli-ds-button--primary" type="button" disabled={busy || !preview.plan.can_apply || Boolean(preview.plan.blocking_reason)}
            onClick={() => void confirm()}>{t(preview.input.action === "restore" ? "agents.firewallAudit.confirmRestore"
              : preview.input.action === "collect" ? "agents.firewallAudit.confirmCollection" : "agents.firewallAudit.confirmWindows")}</button>
        </div>
      </section> : null}
    </> : null}
  </section>;
}

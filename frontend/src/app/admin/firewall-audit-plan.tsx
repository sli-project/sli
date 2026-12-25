import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Switch } from "react-aria-components";
import { api, ApiResponseError, type AgentItem } from "../../api/client";
import type { FirewallAuditCheck, FirewallAuditInput, FirewallAuditPlan } from "../../api/agent-audit-types";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import type { AuditRowTone } from "./audit-settings-table";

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
  sessionKey?: string;
  busy?: boolean;
  canManage?: boolean;
  onlyWhenActionNeeded?: boolean;
  onSaved: () => Promise<unknown>;
};

type FirewallLocalState = {
  identity: string;
  collection?: string[];
  expansions: string[];
  settings?: string[];
  preview?: { input: FirewallAuditInput; plan: FirewallAuditPlan };
  saved: boolean;
  error?: string;
};

export function useFirewallAuditPlan({
  agent,
  sessionKey,
  busy: parentBusy,
  canManage = true,
  enabled = true,
  onSaved,
}: {
  agent: AgentItem;
  sessionKey?: string;
  busy?: boolean;
  canManage?: boolean;
  enabled?: boolean;
  onSaved: () => Promise<unknown>;
}) {
  const identity = JSON.stringify([sessionKey, agent.id, agent.policy_revision, agent.status,
    agent.firewall_audit_plan_v1, agent.firewall_audit_restore_incompatible, agent.workstation_firewall_collection_suspended]);
  const [local, setLocal] = useState<FirewallLocalState>({ identity, expansions: [], saved: false });
  const currentLocal = local.identity === identity ? local : { identity, expansions: [], saved: false };
  const { collection, expansions, settings, preview, saved, error } = currentLocal;
  const [pending, setBusy] = useState(false);
  const busy = pending || parentBusy || !canManage || agent.status !== "active";
  const input: FirewallAuditInput = { agent_id: agent.id, expected_revision: agent.policy_revision, action: "inspect", groups: [] };
  const inspection = useQuery({
    queryKey: ["agent-firewall-audit", identity],
    enabled,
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

  const patchLocal = (patch: Partial<FirewallLocalState>) =>
    setLocal(prev => ({ ...(prev.identity === identity ? prev : { identity, expansions: [], saved: false }), ...patch, identity }));

  async function fail(failure: unknown) {
    const code = failure instanceof ApiResponseError ? failure.code : "";
    if (code === "agent_policy_revision_conflict" || code === "agent_audit_plan_changed") {
      patchLocal({ preview: undefined, error: t("agents.auditPlan.stale") });
      if (code === "agent_policy_revision_conflict") await onSaved();
      else await inspection.refetch();
    } else {
      patchLocal({ preview: undefined, error: reasonText(code?.replace(/^agent_firewall_audit_/, "") ?? "") });
    }
  }

  async function prepare(action: FirewallAuditInput["action"], groups: string[]) {
    if (!plan || busy || saved || (action === "restore" ? !plan.can_restore : blocked)) return;
    setBusy(true);
    patchLocal({ error: undefined });
    try {
      const next: FirewallAuditInput = { ...input, action, groups };
      if (action === "collect" && expansions.length) next.expand_groups = expansions.filter(item => groups.includes(item));
      const response = await api.previewFirewallAuditPlan(next);
      if (!matches(response)) throw new ApiResponseError(409, "agent_policy_revision_conflict");
      patchLocal({ preview: { input: next, plan: response } });
    } catch (failure) {
      await fail(failure);
    } finally {
      setBusy(false);
    }
  }

  async function confirm() {
    if (!plan || !preview?.plan.can_apply || !matches(preview.plan) || preview.plan.blocking_reason || busy || saved) return;
    setBusy(true);
    patchLocal({ error: undefined });
    try {
      await api.applyFirewallAuditPlan({ ...preview.input, plan_sha256: preview.plan.plan_sha256 });
      patchLocal({ saved: true, preview: undefined });
      await onSaved();
    } catch (failure) {
      await fail(failure);
    } finally {
      setBusy(false);
    }
  }

  const hasAgentFirewallAction = Boolean(
    agent.firewall_audit_restore_incompatible || agent.workstation_firewall_collection_suspended,
  );
  const hidden = Boolean(
    !enabled
    || (
      !hasAgentFirewallAction && !saved && !inspection.isError && (
        inspection.isPending
        || Boolean(plan && !plan.restore_required && !plan.can_restore
          && (plan.blocking_reason === "hidden" || plan.blocking_reason === "unsupported"))
      )
    ),
  );

  let statusText = "—";
  let statusTone: AuditRowTone = "muted";
  if (plan?.restore_required) {
    statusText = t("agents.firewallAudit.restoreRequired");
    statusTone = "danger";
  } else if (agent.firewall_audit_restore_incompatible) {
    statusText = t("agents.firewallAudit.restoreIncompatible");
    statusTone = "danger";
  } else if (agent.workstation_firewall_collection_suspended) {
    statusText = t("agents.firewallAudit.collectionSuspended");
    statusTone = "danger";
  } else if (plan && !inspection.isError) {
    const anySelected = plan.current_groups.some(group => group.selected);
    const anyManaged = plan.active_settings.length > 0;
    const allChecksOk = plan.checks.length > 0 && plan.checks.every(check => check.state === "ok" || check.state === "applied");
    if (anySelected || anyManaged || allChecksOk) {
      statusText = t("agents.auditTable.enabled");
      statusTone = "ok";
    } else if (plan.current_groups.length > 0 || plan.checks.length > 0) {
      statusText = t("agents.auditTable.disabled");
      statusTone = "muted";
    }
  }

  return {
    identity,
    inspection,
    plan,
    collection,
    expansions,
    settings,
    wantedCollection,
    wantedSettings,
    preview,
    busy,
    blocked,
    saved,
    error,
    hidden,
    statusText,
    statusTone,
    hasAgentFirewallAction,
    setCollection: (next: string[]) => patchLocal({ collection: next }),
    setExpansions: (next: string[]) => patchLocal({ expansions: next }),
    setSettings: (next: string[]) => patchLocal({ settings: next }),
    clearPreview: () => patchLocal({ preview: undefined }),
    prepare,
    confirm,
  };
}

export type FirewallAuditState = ReturnType<typeof useFirewallAuditPlan>;

export function FirewallAuditWorkstationDetails({
  agent,
  timeZone,
  state,
}: {
  agent: AgentItem;
  timeZone: string;
  state: FirewallAuditState;
}) {
  const {
    inspection, plan, collection, expansions, settings, wantedCollection, wantedSettings,
    preview, busy, blocked, saved, error, setCollection, setExpansions, setSettings, clearPreview, prepare, confirm,
  } = state;

  return <div className="sli-agent-audit-subpanel">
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
      {!preview && plan.workstation && plan.current_groups.length > 0 ? <div className="sli-agent-audit-fw-section" role="group" aria-label={t("agents.firewallAudit.collection")}>
        <strong>{t("agents.firewallAudit.collection")}</strong>
        {plan.current_groups.map(group => <div className="sli-agent-audit-fw-item" key={group.name}>
          <div className="sli-agent-audit-fw-row">
            <div className="sli-agent-audit-details__optional-text">
              <span>{t(groupNames[group.name])}</span>
              <small>{t(group.name === "firewall_operational" ? "agents.firewallAudit.operationalLog" : "agents.firewallAudit.securityLog")} · {group.event_ids.join(", ")}</small>
            </div>
            <div className="sli-agent-audit-table__switch"
              onClick={event => event.stopPropagation()}
              onKeyDown={event => event.stopPropagation()}>
              <Switch className="sli-ds-switch" aria-label={t(groupNames[group.name])}
                isSelected={wantedCollection.includes(group.name)} isDisabled={blocked}
                onChange={checked => {
                  setCollection(updateChoice(wantedCollection, group.name, checked));
                  if (!checked) setExpansions(expansions.filter(item => item !== group.name));
                }}>
                <span className="sli-ds-switch__track" aria-hidden="true"/>
              </Switch>
            </div>
          </div>
          {group.selected && group.selected_ids.length < group.event_ids.length ? <>
            <p>{t("agents.firewallAudit.partial", { ids: group.selected_ids.join(", ") })}</p>
            {wantedCollection.includes(group.name) ? <div className="sli-agent-audit-fw-row">
              <span>{t("agents.firewallAudit.expand")}</span>
              <div className="sli-agent-audit-table__switch"
                onClick={event => event.stopPropagation()}
                onKeyDown={event => event.stopPropagation()}>
                <Switch className="sli-ds-switch" aria-label={t("agents.firewallAudit.expand")}
                  isSelected={expansions.includes(group.name)} isDisabled={blocked}
                  onChange={checked => setExpansions(updateChoice(expansions, group.name, checked))}>
                  <span className="sli-ds-switch__track" aria-hidden="true"/>
                </Switch>
              </div>
            </div> : null}
          </> : null}
          {group.name === "firewall_blocks" ? <p>{t("agents.firewallAudit.blockVolume")}</p> : null}
        </div>)}
        <div><button className="sli-ds-button" type="button" disabled={blocked || (!collection && !expansions.length)}
          onClick={() => void prepare("collect", wantedCollection)}>
          {t("agents.firewallAudit.previewCollection")}
        </button></div>
      </div> : null}
      {!preview && plan.checks.length > 0 ? <div className="sli-agent-audit-fw-section" role="group" aria-label={t("agents.firewallAudit.windowsSettings")}>
        <strong>{t("agents.firewallAudit.windowsSettings")}</strong>
        {plan.checks.map(check => <div className="sli-agent-audit-fw-row" key={check.name}>
          <div className="sli-agent-audit-details__optional-text">
            <span>{t(settingNames[check.name])}</span>
            <small>
              {t("agents.firewallAudit.currentMask", { mask: maskText(check.name, check.current_mask) })}
              {" · "}{t("agents.auditNeeded")} {maskText(check.name, check.target_mask)}
              {check.state !== "ok" && check.state !== "missing" && <> · {t(stateNames[check.state])}</>}
            </small>
          </div>
          <div className="sli-agent-audit-table__switch"
            onClick={event => event.stopPropagation()}
            onKeyDown={event => event.stopPropagation()}>
            <Switch className="sli-ds-switch" aria-label={t(settingNames[check.name])}
              isSelected={wantedSettings.includes(check.name)} isDisabled={blocked}
              onChange={checked => setSettings(updateChoice(wantedSettings, check.name, checked))}>
              <span className="sli-ds-switch__track" aria-hidden="true"/>
            </Switch>
          </div>
        </div>)}
        <div><button className="sli-ds-button" type="button" disabled={blocked || !settings || wantedSettings.length === 0}
          onClick={() => void prepare("manage", wantedSettings)}>{t("agents.firewallAudit.previewWindows")}</button></div>
      </div> : null}
      {!preview && plan.can_restore ? <div className="sli-agent-audit-fw-section">
        <div><button className="sli-ds-button" type="button" disabled={busy} onClick={() => void prepare("restore", [])}>
          {t("agents.firewallAudit.previewRestore")}
        </button></div>
      </div> : null}
      {preview ? <div className="sli-agent-audit-fw-section">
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
          <button className="sli-ds-button" type="button" disabled={busy} onClick={clearPreview}>{t("agents.firewallAudit.back")}</button>
          <button className="sli-ds-button sli-ds-button--primary" type="button" disabled={busy || !preview.plan.can_apply || Boolean(preview.plan.blocking_reason)}
            onClick={() => void confirm()}>{t(preview.input.action === "restore" ? "agents.firewallAudit.confirmRestore"
              : preview.input.action === "collect" ? "agents.firewallAudit.confirmCollection" : "agents.firewallAudit.confirmWindows")}</button>
        </div>
      </div> : null}
    </> : null}
  </div>;
}

export function FirewallAuditPlanControls(props: FirewallAuditProps) {
  const { agent, timeZone, onlyWhenActionNeeded = false } = props;
  const state = useFirewallAuditPlan(props);
  const {
    inspection, plan, collection, expansions, settings, wantedCollection, wantedSettings,
    preview, busy, blocked, saved, error, hasAgentFirewallAction,
    setCollection, setExpansions, setSettings, clearPreview, prepare, confirm,
  } = state;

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
          <button className="sli-ds-button" type="button" disabled={busy} onClick={clearPreview}>{t("agents.firewallAudit.back")}</button>
          <button className="sli-ds-button sli-ds-button--primary" type="button" disabled={busy || !preview.plan.can_apply || Boolean(preview.plan.blocking_reason)}
            onClick={() => void confirm()}>{t(preview.input.action === "restore" ? "agents.firewallAudit.confirmRestore"
              : preview.input.action === "collect" ? "agents.firewallAudit.confirmCollection" : "agents.firewallAudit.confirmWindows")}</button>
        </div>
      </section> : null}
    </> : null}
  </section>;
}

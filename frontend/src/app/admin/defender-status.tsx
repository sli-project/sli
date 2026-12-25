import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Switch } from "react-aria-components";
import { api } from "../../api/client";
import type { DefenderPlan } from "../../api/agent-audit-types";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import type { AuditRowTone } from "./audit-settings-table";

const flags = ["antivirus_enabled", "real_time_protection_enabled", "behavior_monitor_enabled",
  "ioav_protection_enabled", "nis_enabled", "tamper_protected"];
export const DEFENDER_EVENTS = [5000, 5001, 5004, 5007, 5009, 5010, 5011, 5012, 5013, 1116, 1117, 1118, 1119, 1121, 1122, 1129, 2002, 2003];
const states = ["off", "observed", "no_current_report", "changed", "pending", "offline", "unconfirmed", "paused", "upgrade"];
const label = (key: string | number) => t(("agents.defender." + key) as MessageKey);

function Observation({ value, timeZone }: { value: NonNullable<DefenderPlan["observation"]>; timeZone: string }) {
  const journal = ["read", "partial", "disabled", "denied"].includes(value.journal) ? value.journal : "unavailable";
  const found = DEFENDER_EVENTS.filter(id => Number.isSafeInteger(value.counts[id]) && value.counts[id] > 0);
  return <>
    <p>{formatDateTime(value.observed_at, timeZone)}</p>
    <dl>
      {flags.map(key => {
        const actual = value.snapshot.state === "available" ? value.snapshot.components[key] : null;
        return <div key={key}><dt>{label(key)}</dt><dd>{key === "tamper_protected" && actual == null ? "—" : label(actual === true ? "on" : actual === false ? "offValue" : "unknown")}</dd></div>;
      })}
      <div><dt>{label("engine")}</dt><dd>{value.engine_version && /^[0-9]{1,5}(\.[0-9]{1,5}){3}$/.test(value.engine_version)
        ? value.engine_version : label("unknown")}</dd></div>
    </dl>
    <p>{formatDateTime(value.from_utc, timeZone)} – {formatDateTime(value.observed_at, timeZone)}</p>
    <p>{label(journal)}</p>
    {(journal === "read" || journal === "partial") && (
      found.length ? <ul>{found.map(id => <li key={id}>{id} · {label(id)} · <strong>{value.counts[id]}</strong></li>)}</ul> : <p>{label("empty")}</p>
    )}
  </>;
}

export function useDefenderAudit({
  sessionKey,
  agentId,
  revision,
  disabled = false,
  onError,
}: {
  sessionKey?: string;
  agentId: string;
  revision: number;
  disabled?: boolean;
  onError?: () => void;
}) {
  const identity = JSON.stringify([sessionKey, agentId, revision]);
  const [confirmState, setConfirmState] = useState<{ identity: string; enabled: boolean; digest: string }>();
  const [busy, setBusy] = useState(false);
  const [failedIdentity, setFailedIdentity] = useState<string>();
  const [expired, setExpired] = useState(0);
  const confirm = confirmState?.identity === identity ? confirmState : undefined;
  const failed = failedIdentity === identity;
  const request = { agent_id: agentId, expected_revision: revision };
  const current = useQuery({
    queryKey: ["defender-status", sessionKey, agentId, revision],
    queryFn: () => api.previewDefender({ ...request, defender_observation: null }),
    refetchInterval: 30_000, retry: false, staleTime: 0, gcTime: 0,
  });
  const plan = current.data;
  const deadline = current.dataUpdatedAt + 1000 * (plan?.fresh_seconds ?? 0);
  useEffect(() => {
    if (!plan?.observation) return;
    const handle = setTimeout(() => setExpired(deadline), Math.max(0, deadline - Date.now()));
    return () => clearTimeout(handle);
  }, [plan, deadline]);

  const hidden = !current.isError && (!plan || plan.state === "hidden" || plan.state === "unsupported");
  const active = Boolean(!current.isError && !current.isFetching && current.isFetchedAfterMount && plan && states.includes(plan.state));
  const observation = active && plan!.state === "observed" && plan!.enabled && deadline > Math.max(Date.now(), expired)
    && plan!.observation?.revision === revision ? plan!.observation : null;
  const canToggle = Boolean(active && (plan!.enabled || plan!.state === "off"));
  const checked = Boolean(active && plan!.enabled);

  let statusText = "—";
  let statusTone: AuditRowTone = "muted";
  if (active && plan) {
    if (plan.enabled === true) {
      statusText = t("agents.auditTable.enabled");
      statusTone = "ok";
    } else if (plan.state === "off") {
      statusText = t("agents.auditTable.disabled");
      statusTone = "muted";
    }
  }

  async function requestToggle(enabled: boolean) {
    if (!canToggle || busy || disabled || !plan || enabled === Boolean(plan.enabled)) return;
    setBusy(true);
    setFailedIdentity(undefined);
    try {
      const body = { ...request, defender_observation: enabled };
      const preview = await api.previewDefender(body);
      if (!preview.can_apply || !preview.plan_sha256 || preview.enabled !== plan.enabled) throw new Error();
      setConfirmState({ identity, enabled, digest: preview.plan_sha256 });
    } catch {
      setConfirmState(undefined);
      setFailedIdentity(identity);
      onError?.();
      await current.refetch();
    } finally { setBusy(false); }
  }

  async function confirmToggle() {
    if (!confirm || busy || disabled || !plan) return;
    setBusy(true);
    setFailedIdentity(undefined);
    try {
      const body = { ...request, defender_observation: confirm.enabled };
      const saved = await api.applyDefender({ ...body, plan_sha256: confirm.digest });
      if (saved.status !== "saved" || saved.enabled !== confirm.enabled) throw new Error();
      setConfirmState(undefined);
      await current.refetch();
    } catch {
      setConfirmState(undefined);
      setFailedIdentity(identity);
      onError?.();
      await current.refetch();
    } finally { setBusy(false); }
  }

  return {
    current,
    plan,
    hidden,
    active,
    observation,
    canToggle,
    checked,
    statusText,
    statusTone,
    confirm,
    busy,
    failed,
    requestToggle,
    confirmToggle,
    cancelConfirm: () => setConfirmState(undefined),
  };
}

export type DefenderAuditState = ReturnType<typeof useDefenderAudit>;

export function DefenderDetails({ state, timeZone }: { state: DefenderAuditState; timeZone: string }) {
  const { current, plan, active, observation, failed } = state;
  return <div className="sli-agent-audit-subpanel">
    {current.isFetching && <p role="status">{t("agents.auditPlan.checkPending")}</p>}
    {(current.isError || failed) && <p role="alert">{label("failed")}</p>}
    {active && plan && <p role="status">{label(plan.state === "observed" && !observation ? "no_current_report" : plan.state)}</p>}
    {observation && <Observation value={observation} timeZone={timeZone}/>}
  </div>;
}

export function DefenderStatus({
  sessionKey,
  agentId,
  revision,
  timeZone,
  canManage = true,
  disabled = false,
}: {
  sessionKey?: string;
  agentId: string;
  revision: number;
  timeZone: string;
  canManage?: boolean;
  disabled?: boolean;
}) {
  const effectiveDisabled = !canManage || disabled;
  const state = useDefenderAudit({ sessionKey, agentId, revision, disabled: effectiveDisabled });
  if (state.hidden) return null;
  const { plan, canToggle, checked, confirm, busy } = state;
  return <div className="sli-agent-audit-subpanel">
    <div className="sli-agent-audit-fw-row">
      <span>{t("agents.auditTable.ws.defender.title")}</span>
      <Switch className="sli-ds-switch" aria-label={t("agents.auditTable.ws.defender.title")}
        isSelected={checked} isDisabled={effectiveDisabled || busy || !canToggle}
        onChange={next => { void state.requestToggle(next); }}>
        <span className="sli-ds-switch__track" aria-hidden="true"/>
      </Switch>
    </div>
    <DefenderDetails state={state} timeZone={timeZone}/>
    {canToggle && confirm && plan && confirm.enabled !== Boolean(plan.enabled) && <>
      <p>{label(confirm.enabled ? "start" : "clear")}</p>
      <p>Microsoft-Windows-Windows Defender/Operational · {DEFENDER_EVENTS.join(", ")}</p>
      <div className="sli-ds-form__actions">
        <button type="button" className="sli-ds-button" disabled={busy} onClick={state.cancelConfirm}>{t("pluginPage.checks.cancel")}</button>
        <button type="button" className="sli-ds-button" disabled={busy || effectiveDisabled} onClick={() => { void state.confirmToggle(); }}>{label("confirm")}</button>
      </div>
    </>}
  </div>;
}

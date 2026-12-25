import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import type { AppControlAction, AppControlInput, AppControlLog, AppControlPlan, OutlookProcessMatch } from "../../api/agent-audit-types";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import type { AuditRowTone } from "./audit-settings-table";

const appControlLogs = {
  deployment: "Microsoft-Windows-AppLocker/Packaged app-Deployment",
  script: "Microsoft-Windows-AppLocker/MSI and Script",
  integrity: "Microsoft-Windows-CodeIntegrity/Operational",
};
const ntlmProvider = "Microsoft-Windows-NTLM";
const smbProvider = "Microsoft-Windows-SMBClient";
const logs = { ...appControlLogs, outlook_ntlm: ntlmProvider + "/Operational", smb_client: smbProvider + "/Security" };
const ids = { deployment: [8023, 8039, 8040], script: [8029, 8039, 8040], integrity: [3076, 3077, 3089], outlook_ntlm: [4020, 4021], smb_client: [31017] };
const matches: OutlookProcessMatch[] = ["classic_path", "new_path", "classic_name", "new_name", "outlook_stem", "olk_stem"];
const label = (key: string | number) => t(("agents.appControl." + key) as MessageKey);
type Props = { sessionKey?: string; agentId: string; revision: number; timeZone: string; canManage?: boolean; disabled?: boolean };
type Observation = NonNullable<AppControlPlan["observation"]>;

function confirmedSmb(observation?: Observation | null) {
  const version = observation?.event_version;
  return observation?.provider === smbProvider && observation.channel === logs.smb_client
    && observation.supported.length === 1 && observation.supported[0] === 31017
    && typeof version === "number" && Number.isInteger(version) && version >= 0 && version <= 255;
}

function OutlookSample({ observation, timeZone }: { observation: Observation; timeZone: string }) {
  if (observation.provider !== ntlmProvider || observation.channel !== logs.outlook_ntlm
    || !observation.enhanced_logging || !ids.outlook_ntlm.every(id => observation.supported.includes(id)))
    return <p role="alert">{label("failed")}</p>;
  const events = observation.events.filter(item => ids.outlook_ntlm.includes(item.id)
    && item.process_match && matches.includes(item.process_match));
  if (events.length !== observation.events.length) return <p role="alert">{label("failed")}</p>;
  return <>
    <p>{label("outlook.sample")}</p>
    <p>{formatDateTime(observation.from_utc, timeZone)} – {formatDateTime(observation.observed_at, timeZone)}</p>
    {events.length > 0 ? <>
      <ul>{matches.map(match => {
        const subset = events.filter(item => item.process_match === match);
        return subset.length > 0 && <li key={match}><span>{label("outlook." + match)}</span>
          <ul>{ids.outlook_ntlm.map(id => {
            const count = subset.filter(item => item.id === id).length;
            return count > 0 && <li key={id}>{id} · {label(id)} · <strong>{count}</strong></li>;
          })}</ul>
        </li>;
      })}</ul>
      <div className="sli-app-control-records">
        <strong>{label("records")}</strong>
        <ul>{events.map(item => <li key={item.record}>
          {formatDateTime(item.at, timeZone)} · {item.id} · #{item.record} · {label("outlook." + item.process_match)}
        </li>)}</ul>
      </div>
    </> : <p>{label(observation.status === "partial" ? "outlook.incomplete" : "outlook.empty")}</p>}
  </>;
}

function Sample({ observation, log, timeZone }: { observation: Observation; log: AppControlLog; timeZone: string }) {
  const events = observation.events.filter(item => ids[log].includes(item.id) && observation.supported.includes(item.id));
  return <>
    <p>{formatDateTime(observation.from_utc, timeZone)} – {formatDateTime(observation.observed_at, timeZone)}</p>
    {events.length ? <ul>{ids[log].map(id => {
      const count = events.filter(item => item.id === id).length;
      return count > 0 ? <li key={id}>{id} · {label(id)} · <strong>{count}</strong></li> : null;
    })}</ul> : <p>{label(log !== "smb_client" ? "empty" : observation.status === "partial" ? "smb.incomplete" : "smb.empty")}</p>}
    {events.length > 0 && <div className="sli-app-control-records">
      <strong>{label("records")}</strong>
      <ul>{events.map(item => {
        const linked = item.id === 3089 && item.activity
          ? events.filter(other => other.activity === item.activity && (other.id === 3076 || other.id === 3077)) : [];
        return <li key={item.record}>{formatDateTime(item.at, timeZone)} · {item.id} · #{item.record}
          {item.id === 3089 && (linked.length === 1 ? " → " + linked[0].id + " #" + linked[0].record : " · " + label("unlinked"))}
        </li>;
      })}</ul>
    </div>}
  </>;
}

export function useAppControlAudit({
  sessionKey,
  agentId,
  revision,
  log,
}: {
  sessionKey?: string;
  agentId: string;
  revision: number;
  log: AppControlLog;
}) {
  const outlook = log === "outlook_ntlm";
  const smb = log === "smb_client";
  const input = (action: AppControlAction): AppControlInput =>
    ({ agent_id: agentId, expected_revision: revision, app_control: log, action });
  const current = useQuery({
    queryKey: ["app-control-status", sessionKey, agentId, revision, log],
    queryFn: () => api.previewAppControl(input("inspect")),
    refetchInterval: 30_000, retry: false, staleTime: 0, gcTime: 0,
  });
  const plan = current.data;
  const valid = Boolean(
    plan && !current.isError && current.isFetchedAfterMount
    && plan.revision === revision && plan.channel === logs[log]
    && (!outlook || plan.provider === ntlmProvider)
    && (!smb || plan.provider === smbProvider),
  );
  const hidden = Boolean(
    !current.isError && (
      !plan
      || plan.state === "hidden"
      || plan.state === "unsupported"
      || (valid && !plan.subscribed && !plan.restore_required
        && plan.state === "observed" && plan.observation?.status === "unsupported")
    ),
  );

  let statusText = "—";
  let statusTone: AuditRowTone = "muted";
  if (valid && plan && !current.isFetching) {
    if (plan.subscribed === true) {
      statusText = t("agents.auditTable.enabled");
      statusTone = "ok";
    } else if (plan.subscribed === false && (plan.state === "observed" || plan.state === "off")) {
      statusText = t("agents.auditTable.disabled");
      statusTone = "muted";
    }
  }

  return { current, plan, valid, hidden, statusText, statusTone, log };
}

export type AppControlAuditState = ReturnType<typeof useAppControlAudit>;

function Channel({
  sessionKey,
  agentId,
  revision,
  timeZone,
  log,
  canManage = true,
  disabled = false,
  audit,
}: Props & { log: AppControlLog; audit?: AppControlAuditState }) {
  const outlook = log === "outlook_ntlm";
  const smb = log === "smb_client";
  const [confirm, setConfirm] = useState<{ action: AppControlAction; digest: string; selected: number[] }>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [expired, setExpired] = useState(0);
  const controlsDisabled = !canManage || disabled;
  const input = (action: AppControlAction): AppControlInput =>
    ({ agent_id: agentId, expected_revision: revision, app_control: log, action });
  const localAudit = useQuery({
    queryKey: ["app-control-status", sessionKey, agentId, revision, log],
    queryFn: () => api.previewAppControl(input("inspect")),
    enabled: !audit,
    refetchInterval: 30_000, retry: false, staleTime: 0, gcTime: 0,
  });
  const current = audit?.current ?? localAudit;
  const plan = current.data;
  const deadline = current.dataUpdatedAt + 1000 * (plan?.fresh_seconds ?? 0);
  useEffect(() => {
    if (!plan?.observation) return;
    const handle = setTimeout(() => setExpired(deadline), Math.max(0, deadline - Date.now()));
    return () => clearTimeout(handle);
  }, [plan, deadline]);
  if (current.isFetching) return <p role="status">{t("agents.auditPlan.checkPending")}</p>;
  if (plan?.state === "hidden") return <p role="status">{label("hidden")}</p>;
  if (!plan || current.isError || !current.isFetchedAfterMount || plan.revision !== revision || plan.channel !== logs[log]
    || outlook && plan.provider !== ntlmProvider || smb && plan.provider !== smbProvider)
    return <p role="alert">{label("failed")}</p>;
  const observation = plan.state === "observed" && deadline > Math.max(expired, Date.now()) ? plan.observation : null;
  const reported = observation && (observation.status === "read" || observation.status === "partial") && plan.subscribed;
  if (smb && observation && (observation.channel !== logs.smb_client || observation.provider !== smbProvider
    || ["available", "disabled", "read", "partial"].includes(observation.status) && !confirmedSmb(observation)
    || observation.events.some(item => item.id !== 31017 || item.activity != null || item.process_match != null)))
    return <p role="alert">{label("failed")}</p>;
  const actions: AppControlAction[] = [];
  if (plan.can_probe) actions.push("probe");
  if (plan.subscribed) actions.push("stop");
  if (observation && plan.can_enable && (!smb || confirmedSmb(observation) && observation.status === "disabled"
    && observation.owner === "ok" && !plan.excluded)) actions.push("enable");
  if (observation && plan.can_subscribe && (!smb || confirmedSmb(observation) && observation.status === "available"
    && !plan.excluded)) actions.push("subscribe");
  if (observation && plan.can_restore) actions.push("restore");

  async function change(action: AppControlAction) {
    if (busy || controlsDisabled || !actions.includes(action)) return;
    setBusy(true);
    setFailed(false);
    try {
      if (confirm?.action === action) {
        const saved = await api.applyAppControl({ ...input(action), plan_sha256: confirm.digest });
        if (saved.status !== "saved" || saved.subscribed !== (action === "subscribe")) throw new Error();
        setConfirm(undefined);
        await current.refetch();
      } else {
        const preview = await api.previewAppControl(input(action));
        if (!preview.can_apply || !preview.plan_sha256 || preview.channel !== logs[log] || preview.revision !== revision
          || smb && (preview.provider !== smbProvider || (action === "enable" || action === "subscribe")
            && (!confirmedSmb(preview.observation) || preview.observation?.event_version !== observation?.event_version))
          || outlook && (preview.provider !== ntlmProvider || (action === "enable" || action === "subscribe")
            && (!preview.observation?.enhanced_logging || preview.observation.supported.join() !== ids.outlook_ntlm.join())))
          throw new Error();
        setConfirm({ action, digest: preview.plan_sha256, selected: preview.observation?.supported ?? [] });
      }
    } catch {
      setConfirm(undefined);
      setFailed(true);
      await current.refetch();
    } finally { setBusy(false); }
  }

  return <>
    <p>{logs[log]}</p>
    <p>{label(plan.subscribed ? "subscribed" : "unsubscribed")}</p>
    {plan.restore_required && <p role="status">{label("outstanding")}</p>}
    {plan.excluded && <p>{outlook ? label("outlook.excluded") : t("agents.workstationAudit.excludedByProfile")}</p>}
    {failed && <p role="alert">{label("failed")}</p>}
    {observation ? <>
      <p role="status">{label(outlook && observation.status === "unsupported" ? "outlook.unsupported"
        : smb && (observation.status === "unsupported" || observation.status === "changed")
          ? "smb." + observation.status : observation.status)} · {formatDateTime(observation.observed_at, timeZone)}</p>
      {smb && confirmedSmb(observation) && <p>{t("agents.appControl.smb.version", { version: String(observation.event_version) })}</p>}
      {outlook && observation.enhanced_logging === true && ["available", "disabled", "read", "partial"].includes(observation.status)
        && <p>{label("outlook.allowed")}</p>}
      {Math.abs(observation.clock_difference_seconds ?? 0) >= 5 && <p>{t("agents.appControl.clock", {
        seconds: String(observation.clock_difference_seconds),
      })}</p>}
      <p>{label("owner." + observation.owner)} · {label("management." + observation.management)}</p>
      {observation.supported.length > 0 && <p>{label("supported")} · {observation.supported.join(", ")}</p>}
      {reported && (outlook ? <OutlookSample observation={observation} timeZone={timeZone}/> : <>
        <p>{label("sample")}</p>
        <Sample observation={observation} log={log} timeZone={timeZone}/>
      </>)}
    </> : <p role="status">{label(plan.state === "observed" ? "no_current_report" : plan.state)}</p>}
    {confirm && actions.includes(confirm.action) ? <>
      <p><strong>{label(confirm.action)}</strong> · {logs[log]}</p>
      <p>{label(outlook && confirm.action === "subscribe" ? "outlook.subscribe"
        : smb && (confirm.action === "subscribe" || confirm.action === "enable") ? "smb." + confirm.action : "explain." + confirm.action)}</p>
      {(confirm.action === "enable" || confirm.action === "subscribe") && <ul>
        {confirm.selected.map(id => <li key={id}>{id} · {label(id)}</li>)}
      </ul>}
      <div className="sli-ds-form__actions">
        <button type="button" className="sli-ds-button" disabled={busy} onClick={() => setConfirm(undefined)}>{t("pluginPage.checks.cancel")}</button>
        <button type="button" className="sli-ds-button" disabled={busy || controlsDisabled} onClick={() => change(confirm.action)}>{label("confirm")}</button>
      </div>
    </> : <div className="sli-ds-form__actions">
      {actions.map(action => <button type="button" key={action} className="sli-ds-button" disabled={busy || controlsDisabled}
        onClick={() => change(action)}>{label(action)}</button>)}
    </div>}
  </>;
}

export function AppControlStatus(props: Props & {
  log?: AppControlLog;
  onLogChange?: (log: AppControlLog) => void;
  audit?: AppControlAuditState;
}) {
  const [localLog, setLocalLog] = useState<AppControlLog>("integrity");
  const log = props.log ?? localLog;
  const setLog = props.onLogChange ?? setLocalLog;
  return <div className="sli-app-control-channel">
    <label>{label("channel")}{" "}
      <select value={log} onChange={event => setLog(event.target.value as AppControlLog)}>
        {Object.keys(appControlLogs).map(key => <option key={key} value={key}>{label(key)}</option>)}
      </select>
    </label>
    <Channel {...props} log={log} key={log}/>
  </div>;
}

export function OutlookNtlmStatus(props: Props & { audit?: AppControlAuditState }) {
  return <div className="sli-app-control-channel sli-outlook-ntlm">
    <Channel {...props} log="outlook_ntlm"/>
  </div>;
}

export function SmbClientStatus(props: Props & { audit?: AppControlAuditState }) {
  return <div className="sli-app-control-channel sli-smb-client">
    <Channel {...props} log="smb_client"/>
  </div>;
}

import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import type { DefenderPlan } from "../../api/agent-audit-types";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";

const flags = ["antivirus_enabled", "real_time_protection_enabled", "behavior_monitor_enabled",
  "ioav_protection_enabled", "nis_enabled", "tamper_protected"];
const events = [5000, 5001, 5004, 5007, 5009, 5010, 5011, 5012, 5013, 1116, 1117, 1118, 1119, 1121, 1122, 1129, 2002, 2003];
const states = ["off", "observed", "no_current_report", "changed", "pending", "offline", "unconfirmed", "paused", "upgrade"];
const label = (key: string | number) => t(("agents.defender." + key) as MessageKey);

function Observation({ value, timeZone }: { value: NonNullable<DefenderPlan["observation"]>; timeZone: string }) {
  const journal = ["read", "partial", "disabled", "denied"].includes(value.journal) ? value.journal : "unavailable";
  const found = events.filter(id => Number.isSafeInteger(value.counts[id]) && value.counts[id] > 0);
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
    {(journal === "read" || journal === "partial") && <>
      {found.length ? <ul>{found.map(id => <li key={id}>{id} · {label(id)} · <strong>{value.counts[id]}</strong></li>)}</ul> : <p>{label("empty")}</p>}
      <p>{label("interpret")}</p>
    </>}
  </>;
}

export function DefenderStatus({ agentId, revision, timeZone }: { agentId: string; revision: number; timeZone: string }) {
  const [open, setOpen] = useState(false);
  const [confirm, setConfirm] = useState<{ enabled: boolean; digest: string }>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [expired, setExpired] = useState(0);
  const request = { agent_id: agentId, expected_revision: revision };
  const current = useQuery({
    queryKey: ["defender-status", agentId, revision], enabled: open,
    queryFn: () => api.previewDefender({ ...request, defender_observation: null }),
    refetchInterval: 30_000, retry: false, staleTime: 0, gcTime: 0,
  });
  const plan = current.data;
  const deadline = current.dataUpdatedAt + 1000 * (plan?.fresh_seconds ?? 0);
  useEffect(() => {
    if (!open || !plan?.observation) return;
    const handle = setTimeout(() => setExpired(deadline), Math.max(0, deadline - Date.now()));
    return () => clearTimeout(handle);
  }, [open, plan, deadline]);
  if (plan?.state === "hidden") return null;
  const active = !current.isError && !current.isFetching && current.isFetchedAfterMount && plan && states.includes(plan.state);
  const observation = active && plan.state === "observed" && plan.enabled && deadline > Math.max(Date.now(), expired)
    && plan.observation?.revision === revision ? plan.observation : null;
  const action = active && (plan.enabled || plan.state === "off");
  async function change() {
    if (!action || busy) return;
    setBusy(true);
    setFailed(false);
    try {
      const enabled = !plan.enabled;
      const body = { ...request, defender_observation: enabled };
      if (confirm && confirm.enabled === enabled) {
        const saved = await api.applyDefender({ ...body, plan_sha256: confirm.digest });
        if (saved.status !== "saved" || saved.enabled !== enabled) throw new Error();
        setConfirm(undefined);
        await current.refetch();
      } else {
        const preview = await api.previewDefender(body);
        if (!preview.can_apply || !preview.plan_sha256 || preview.enabled !== plan.enabled) throw new Error();
        setConfirm({ enabled, digest: preview.plan_sha256 });
      }
    } catch {
      setConfirm(undefined);
      setFailed(true);
      await current.refetch();
    } finally { setBusy(false); }
  }
  return <details onToggle={event => { setOpen(event.currentTarget.open); setConfirm(undefined); }}>
    <summary>{label("title")}</summary>
    {open && <>
      <p>{label("scope")}</p>
      {current.isFetching && <p role="status">{t("agents.auditPlan.checkPending")}</p>}
      {(current.isError || failed) && <p role="alert">{label("failed")}</p>}
      {active && <p role="status">{label(plan.state === "observed" && !observation ? "no_current_report" : plan.state)}</p>}
      {observation && <Observation value={observation} timeZone={timeZone}/>}
      {action && (confirm && confirm.enabled !== plan.enabled ? <>
        <p>{label(confirm.enabled ? "start" : "clear")}</p>
        <p>Microsoft-Windows-Windows Defender/Operational · {events.join(", ")}</p>
        <button type="button" className="sli-ds-button" disabled={busy} onClick={() => setConfirm(undefined)}>{t("pluginPage.checks.cancel")}</button>{" "}
        <button type="button" className="sli-ds-button" disabled={busy} onClick={change}>{label("confirm")}</button>
      </> : <button type="button" className="sli-ds-button" disabled={busy} onClick={change}>{label(plan.enabled ? "stop" : "start")}</button>)}
    </>}
  </details>;
}

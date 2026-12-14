import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import type { WorkstationSysmonChange, WorkstationSysmonPlan } from "../../api/agent-audit-types";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";

type Props = { sessionKey?: string; agentId: string; revision: number; timeZone: string };
const states: Record<Exclude<WorkstationSysmonPlan["state"], "hidden" | "recent">, MessageKey> = {
  off: "agents.sysmon.off", probing: "agents.sysmon.probing", expired: "agents.sysmon.expired", changed: "agents.sysmon.changed",
  stale: "agents.sysmon.stale", waiting: "agents.sysmon.waiting", read: "agents.sysmon.read", gap: "agents.sysmon.gap",
  available: "agents.sysmon.available", denied: "agents.sysmon.denied", unavailable: "agents.sysmon.unavailable",
  unsupported: "agents.sysmon.unsupported", disabled: "agents.sysmon.disabled", missing: "agents.sysmon.missing",
  clock: "agents.sysmon.clock", pending: "agents.auditPlan.checkPending", offline: "agents.defender.offline",
  unconfirmed: "agents.workstationAudit.roleUnconfirmed", paused: "agents.workstationAudit.collectionPaused",
  upgrade: "agents.auditPlan.upgrade", excluded: "agents.workstationAudit.excludedByProfile",
};
const actions = {
  probe: ["agents.sysmon.probe", "agents.sysmon.probePreview", "agents.sysmon.probeConfirm"],
  subscribe: ["agents.sysmon.subscribe", "agents.sysmon.subscribePreview", "agents.sysmon.subscribeConfirm"],
  stop: ["agents.sysmon.stop", "agents.sysmon.stopPreview", "agents.sysmon.stopConfirm"],
} as const;
const reasons = {
  missing: "agents.sysmon.noHash", other: "agents.sysmon.otherHash", invalid: "agents.sysmon.invalidHash",
} as const;

// Do not put file paths or hashes in the shared query cache. Drop them when the panel closes.
function Observations({ agentId, revision, timeZone }: Props) {
  const [rows, setRows] = useState<WorkstationSysmonPlan["events"] | null>();
  useEffect(() => {
    let current = true;
    void api.previewWorkstationSysmon({ agent_id: agentId, expected_revision: revision, sysmon_1: "recent" })
      .then(result => { if (current) setRows(result.state === "recent" && result.events ? result.events : null); })
      .catch(() => { if (current) setRows(null); });
    return () => { current = false; };
  }, [agentId, revision]);
  if (rows === null) return <p role="alert">{t("agents.auditPlan.error")}</p>;
  if (!rows) return <p role="status">{t("agents.auditPlan.checkPending")}</p>;
  if (!rows.length) return <p>{t("agents.sysmon.empty")}</p>;
  return <>
    <p>{t("agents.sysmon.source")}</p>
    <ol style={{ overflowWrap: "anywhere" }}>
      {rows.map(row => <li key={row.at + "-" + row.record}>
        <time dateTime={row.at}>{formatDateTime(row.at, timeZone)}</time>{" · "}
        {t("agents.sysmon.record", { id: row.record })}<br/>
        <bdi>{row.image}</bdi><br/>
        {row.hash_status === "present" && row.sha256 && /^[0-9a-f]{64}$/.test(row.sha256)
          ? <code>{row.sha256}</code>
          : <span>{t(row.hash_status === "present" ? "agents.sysmon.invalidHash" : reasons[row.hash_status])}</span>}
      </li>)}
    </ol>
  </>;
}

export function WorkstationSysmonStatus(props: Props) {
  const { sessionKey, agentId, revision, timeZone } = props;
  const [open, setOpen] = useState(false);
  const [history, setHistory] = useState(false);
  const [confirm, setConfirm] = useState<{ action: WorkstationSysmonChange; digest: string }>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const request = { agent_id: agentId, expected_revision: revision };
  const current = useQuery({
    queryKey: ["workstation-sysmon", sessionKey, agentId, revision],
    queryFn: () => api.previewWorkstationSysmon({ ...request, sysmon_1: "inspect" }), enabled: open,
    refetchInterval: 30_000, retry: false, staleTime: 0, gcTime: 0,
  });
  const plan = current.isFetchedAfterMount && !current.isError && !current.isFetching ? current.data : undefined;
  const status = plan && plan.state !== "hidden" && plan.state !== "recent" ? states[plan.state] : undefined;
  if (plan && !status) return null;
  const allowed = (action: WorkstationSysmonChange) => action === "probe" ? plan?.can_probe
    : action === "subscribe" ? plan?.can_subscribe : plan?.can_stop;
  async function change(action: WorkstationSysmonChange) {
    if (busy || !plan || !allowed(action)) return;
    setBusy(true);
    setFailed(false);
    setHistory(false);
    const input = { ...request, sysmon_1: action };
    try {
      if (!confirm || !allowed(confirm.action)) {
        const preview = await api.previewWorkstationSysmon(input);
        if (!preview.can_apply || !preview.plan_sha256 || preview.state !== plan.state || preview.limit !== plan.limit)
          throw new Error();
        setConfirm({ action, digest: preview.plan_sha256 });
      } else if (action === confirm.action) {
        const saved = await api.applyWorkstationSysmon({ ...input, plan_sha256: confirm.digest });
        if (saved.status !== "saved" || saved.enabled !== (action === "subscribe")) throw new Error();
        setConfirm(undefined);
        await current.refetch();
      }
    } catch {
      setConfirm(undefined);
      setFailed(true);
      await current.refetch();
    } finally { setBusy(false); }
  }

  return <details onToggle={event => {
    setOpen(event.currentTarget.open);
    setConfirm(undefined);
    setHistory(false);
  }}>
    <summary>{t("agents.sysmon.title")}</summary>
    {open && <>
      <p>{t("agents.sysmon.scope")}</p>
      {current.isFetching && <p role="status">{t("agents.auditPlan.checkPending")}</p>}
      {(current.isError || failed) && <p role="alert">{t("agents.auditPlan.error")}</p>}
      {plan && status && <>
        <p role="status">{t(status)}</p>
        {plan.received_at && <p>{t("agents.sysmon.received", { date: formatDateTime(plan.received_at, timeZone) })}</p>}
        {plan.enabled && plan.summary && <>
          <p>{t("agents.sysmon.summary", { count: plan.summary.count, present: plan.summary.present, omitted: plan.summary.omitted })}</p>
          {plan.summary.more && <p>{t("agents.sysmon.more")}</p>}
        </>}
        {confirm && allowed(confirm.action) ? <>
          {confirm.action === "subscribe" && <p role="alert">{t("agents.sysmon.privacy")}</p>}
          <p>{t(actions[confirm.action][1], { limit: plan.limit ?? 0 })}</p>
          <button className="sli-ds-button" type="button" disabled={busy} onClick={() => setConfirm(undefined)}>
            {t("pluginPage.checks.cancel")}</button>{" "}
          <button className="sli-ds-button" type="button" disabled={busy} onClick={() => void change(confirm.action)}>
            {t(actions[confirm.action][2])}</button>
        </> : <>
          {(["probe", "subscribe", "stop"] as const).map(action => allowed(action) &&
            <button key={action} className="sli-ds-button" type="button" disabled={busy} onClick={() => void change(action)}>
              {t(actions[action][0])}</button>)}
          {plan.can_read && <>
            <button className="sli-ds-button" type="button" aria-expanded={history} disabled={busy} onClick={() => setHistory(!history)}>
              {t(history ? "agents.sysmon.hide" : "agents.sysmon.recent")}</button>
            {history && <Observations {...props}/>}
          </>}
        </>}
      </>}
    </>}
  </details>;
}

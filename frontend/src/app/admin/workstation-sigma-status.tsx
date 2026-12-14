import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import type { WorkstationSigmaPlan } from "../../api/agent-audit-types";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";

const states: Record<Exclude<WorkstationSigmaPlan["state"], "hidden">, MessageKey> = {
  off: "agents.stationSigma.off", active: "agents.stationSigma.active", expired: "agents.stationSigma.expired",
  changed: "agents.stationSigma.changed", rules: "agents.stationSigma.rules", pending: "agents.auditPlan.checkPending",
  offline: "agents.defender.offline", unconfirmed: "agents.workstationAudit.roleUnconfirmed",
  paused: "agents.workstationAudit.collectionPaused", upgrade: "agents.auditPlan.upgrade",
  excluded: "agents.workstationAudit.excludedByProfile",
};

type Props = { sessionKey?: string; agentId: string; revision: number; timeZone: string };

export function WorkstationSigmaStatus({ sessionKey, agentId, revision, timeZone }: Props) {
  const [open, setOpen] = useState(false);
  const [confirm, setConfirm] = useState<{ enabled: boolean; digest: string }>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const request = { agent_id: agentId, expected_revision: revision };
  const current = useQuery({
    queryKey: ["workstation-sigma", sessionKey, agentId, revision],
    queryFn: () => api.previewWorkstationSigma({ ...request, sigma_4688: null }), enabled: open,
    refetchInterval: 30_000, retry: false, staleTime: 0, gcTime: 0,
  });
  const plan = current.isFetchedAfterMount && !current.isError && !current.isFetching ? current.data : undefined;
  if (plan?.state === "hidden") return null;
  const counts = plan?.counters;
  const allowed = (enabled: boolean) => enabled ? plan?.can_enable : plan?.can_stop;
  async function change(enabled: boolean) {
    if (!plan || busy || !allowed(enabled)) return;
    setBusy(true);
    setFailed(false);
    const input = { ...request, sigma_4688: enabled };
    try {
      if (!confirm || !allowed(confirm.enabled)) {
        const preview = await api.previewWorkstationSigma(input);
        if (!preview.can_apply || !preview.plan_sha256 || preview.state !== plan.state || preview.rules !== plan.rules)
          throw new Error();
        setConfirm({ enabled, digest: preview.plan_sha256 });
      } else if (enabled === confirm.enabled) {
        const saved = await api.applyWorkstationSigma({ ...input, plan_sha256: confirm.digest });
        if (saved.status !== "saved" || saved.enabled !== enabled) throw new Error();
        setConfirm(undefined);
        await current.refetch();
      }
    } catch {
      setConfirm(undefined);
      setFailed(true);
      await current.refetch();
    } finally { setBusy(false); }
  }

  return <details onToggle={event => { setOpen(event.currentTarget.open); setConfirm(undefined); }}>
    <summary>{t("agents.stationSigma.title")}</summary>
    {open && <>
      <p>{t("agents.stationSigma.scope")}</p>
      {current.isFetching && <p role="status">{t("agents.auditPlan.checkPending")}</p>}
      {(current.isError || failed) && <p role="alert">{t("agents.auditPlan.error")}</p>}
      {plan && <>
        <p role="status">{t(states[plan.state] ?? "agents.auditPlan.error")}</p>
        {typeof plan.rules === "number" && <p>{t("agents.stationSigma.ruleCount", { count: plan.rules })}</p>}
        {plan.enabled && plan.until_utc && <p>{t("agents.stationSigma.until", { date: formatDateTime(plan.until_utc, timeZone) })}</p>}
        {counts && counts.observed > 0 ? <>
          <dl>
            {(["observed", "image", "evaluated", "matches", "unavailable", "too_long"] as const).map(key =>
              <div key={key}><dt>{t(("agents.stationSigma." + key) as MessageKey)}</dt><dd>{counts[key]}</dd></div>)}
          </dl>
          {counts.last_seen && <p>{t("agents.stationSigma.last", { date: formatDateTime(counts.last_seen, timeZone) })}</p>}
          {counts.unavailable > 0 && <p>{t("agents.stationSigma.incomplete")}</p>}
          {counts.evaluated + counts.unavailable < counts.observed && <p>{t("agents.stationSigma.waiting")}</p>}
        </> : plan.enabled && <p>{t("agents.stationSigma.empty")}</p>}
        {confirm && allowed(confirm.enabled) ? <>
          {confirm.enabled && <p role="alert">{t("agents.stationSigma.privacy")}</p>}
          <p>{t(confirm.enabled ? "agents.stationSigma.preview" : "agents.stationSigma.withdraw")}</p>
          <button className="sli-ds-button" type="button" disabled={busy} onClick={() => setConfirm(undefined)}>{t("pluginPage.checks.cancel")}</button>{" "}
          <button className="sli-ds-button" type="button" disabled={busy} onClick={() => void change(confirm.enabled)}>
            {t(confirm.enabled ? "agents.stationSigma.confirm" : "agents.stationSigma.confirmStop")}
          </button>
        </> : <>
          {plan.can_enable && <button className="sli-ds-button" type="button" disabled={busy} onClick={() => void change(true)}>
            {t("agents.stationSigma.start")}</button>}
          {plan.can_stop && <button className="sli-ds-button" type="button" disabled={busy} onClick={() => void change(false)}>
            {t("agents.stationSigma.stop")}</button>}
        </>}
      </>}
    </>}
  </details>;
}

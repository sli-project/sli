import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { CaChange, CaPlan, CaRequest, CaResponse } from "../../api/certificate-authority-types";
import { Button } from "../../design-system";
import { t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";

type Props = { agentId: string; sessionKey: string; revision: number; timeZone: string };
const actions = {
  probe: ["agents.ca.previewProbe", "agents.ca.helpProbe", "agents.ca.confirmProbe"],
  subscribe: ["agents.ca.previewSubscribe", "agents.ca.helpSubscribe", "agents.ca.confirmSubscribe"],
  stop: ["agents.ca.previewStop", "agents.ca.helpStop", "agents.ca.confirmStop"],
} as const;

function valid(plan: CaResponse | undefined, revision: number): plan is CaPlan {
  return !!plan && plan.state !== "hidden" && plan.revision === revision && plan.channel === "Security"
    && plan.provider === "Microsoft-Windows-Security-Auditing" && plan.window_hours === 24 && plan.limit === 64
    && Array.isArray(plan.event_ids) && plan.event_ids.join() === "4882,4885"
    && Array.isArray(plan.events) && plan.events.length <= 64 && plan.events.every(row =>
      (row.id === 4882 || row.id === 4885) && /^[1-9][0-9]{0,18}$/.test(row.record) && Number.isFinite(Date.parse(row.at)));
}

function Source({ agentId, revision, sessionKey, timeZone, onRevision }: Props & { onRevision: (revision: number) => void }) {
  const [confirm, setConfirm] = useState<{ action: CaChange; digest: string }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const [expired, setExpired] = useState(0);
  const input = (action: CaRequest["action"]): CaRequest => ({ agent_id: agentId, expected_revision: revision, action });
  const current = useQuery({
    queryKey: ["agent-ca-status", sessionKey, agentId, revision],
    queryFn: () => api.previewCertificateAuthority(input("inspect")),
    retry: false, staleTime: 0, gcTime: 0, refetchInterval: 30_000,
  });
  const plan = current.data;
  const deadline = current.dataUpdatedAt + 1000 * (valid(plan, revision) ? plan.fresh_seconds ?? 0 : 0);
  useEffect(() => {
    if (deadline <= current.dataUpdatedAt) return;
    const timer = setTimeout(() => setExpired(deadline), Math.max(0, deadline - Date.now()));
    return () => clearTimeout(timer);
  }, [deadline, current.dataUpdatedAt]);

  if (current.isPending) return <p role="status">{t("agents.ca.loading")}</p>;
  if (plan?.state === "hidden" || current.error instanceof ApiResponseError && current.error.status === 403)
    return <p role="status">{t("agents.ca.hidden")}</p>;
  if (!valid(plan, revision) || current.isError || !current.isFetchedAfterMount)
    return <p role="alert">{t("agents.ca.error")}</p>;
  const fresh = deadline > Math.max(expired, Date.now());
  const sampled = fresh && plan.subscribed && (plan.state === "read" || plan.state === "partial");
  const state = !fresh && plan.observed_at ? "stale" : plan.state;
  const available: CaChange[] = [];
  if (plan.can_probe && !plan.subscribed) available.push("probe");
  if (plan.can_subscribe && fresh && plan.state === "available" && !plan.subscribed) available.push("subscribe");
  if (plan.can_stop) available.push("stop");

  async function change(action: CaChange) {
    if (busy || !available.includes(action)) return;
    setBusy(true);
    setError(false);
    try {
      if (confirm?.action === action) {
        const result = await api.applyCertificateAuthority({ ...input(action), plan_sha256: confirm.digest });
        if (result.status !== "saved" || result.subscribed !== (action === "subscribe")
          || !("revision" in result) || typeof result.revision !== "number"
          || !Number.isSafeInteger(result.revision) || result.revision < revision) throw new Error();
        setConfirm(undefined);
        if (result.revision === revision) await current.refetch();
        else onRevision(result.revision);
      } else {
        const preview = await api.previewCertificateAuthority(input(action));
        if (!valid(preview, revision) || !preview.can_apply || !/^[a-f0-9]{64}$/.test(preview.plan_sha256)
          || action === "subscribe" && (!preview.can_subscribe || preview.state !== "available" || !preview.fresh_seconds))
          throw new Error();
        setConfirm({ action, digest: preview.plan_sha256 });
      }
    } catch {
      setConfirm(undefined);
      setError(true);
      await current.refetch();
    } finally {
      setBusy(false);
    }
  }

  return <>
    <p role="status">{t(`agents.ca.${state}`)}</p>
    {plan.received_at && plan.age_seconds != null && plan.age_seconds >= 0 &&
      <p>{t("agents.ca.received", { time: formatDateTime(plan.received_at, timeZone), age: plan.age_seconds })}</p>}
    {sampled && plan.from_utc && plan.observed_at && <>
      <p>{t("agents.ca.period", { from: formatDateTime(plan.from_utc, timeZone), to: formatDateTime(plan.observed_at, timeZone) })}</p>
      {plan.events.length ? <details>
        <summary>{t("agents.ca.list", { count: plan.events.length })}</summary>
        <ul>{plan.events.map(row => <li key={row.record}>{t("agents.ca.entry", {
          time: formatDateTime(row.at, timeZone), id: row.id, record: row.record,
        })}</li>)}</ul>
      </details> : <p>{t("agents.ca.empty")}</p>}
    </>}
    {error && <p role="alert">{t("agents.ca.error")}</p>}
    {confirm && available.includes(confirm.action) ? <>
      <p>{t(actions[confirm.action][1])}</p>
      <div className="sli-ds-form__actions">
        <Button variant="primary" disabled={busy} onClick={() => void change(confirm.action)}>{t(actions[confirm.action][2])}</Button>
        <Button disabled={busy} onClick={() => setConfirm(undefined)}>{t("agents.cancel")}</Button>
      </div>
    </> : <div className="sli-ds-form__actions">
      {available.map(action => <Button key={action} disabled={busy} onClick={() => void change(action)}>{t(actions[action][0])}</Button>)}
      <Button disabled={busy || current.isFetching} onClick={() => void current.refetch()}>{t("agents.ca.refresh")}</Button>
    </div>}
  </>;
}

export function CertificateAuthorityStatus(props: Props) {
  const [open, setOpen] = useState(false);
  const [revision, setRevision] = useState(props.revision);
  return <details onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>{t("agents.ca.title")}</summary>
    {open && <div className="sli-app-control-channel">
      <p>{t("agents.ca.scope")}</p>
      <p>{t("agents.ca.codes")}</p>
      <Source {...props} revision={revision} onRevision={setRevision}/>
    </div>}
  </details>;
}

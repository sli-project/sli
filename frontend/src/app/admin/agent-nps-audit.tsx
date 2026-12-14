import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, ApiResponseError, type AgentItem } from "../../api/client";
import type { NpsAuditPlan, NpsAuditRequest, NpsPacketStatus } from "../../api/nps-audit-types";
import { Button, FactList } from "../../design-system";
import { t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";

const mask = (value: number | null) => t(value === 3 ? "agents.auditMask.both" : value === 2 ? "agents.auditMask.failure"
  : value === 1 ? "agents.auditMask.success" : value === 0 ? "agents.auditMask.none" : "agents.auditMask.unknown");

function observedState(observation: NonNullable<NpsAuditPlan["windows"]>) {
  if (observation.state !== "missing") return t(`agents.auditPlan.${observation.state}`);
  return t(observation.actual_mask === 1 ? "agents.npsAudit.failureMissing" : observation.actual_mask === 2
    ? "agents.npsAudit.successMissing" : "agents.npsAudit.maskMissing");
}

function PacketReceipt({ packet, timeZone, security = false }: {
  packet: NpsPacketStatus; timeZone: string; security?: boolean;
}) {
  const confirmed = packet.state === "received" || packet.state === "stale";
  const collecting = confirmed || packet.state === "unconfirmed";
  const label = t(`agents.npsAudit.packet.${packet.state}`);
  return <>
    <FactList facts={[
      { label: t("agents.npsAudit.packet.mode"), value: collecting ? t("agents.npsAudit.packet.active") : label },
      ...(security && confirmed && packet.observed_at ? [{
        label: t(packet.observation_stale ? "agents.npsAudit.packet.lastCheckOld" : "agents.npsAudit.packet.lastCheck"),
        value: formatDateTime(packet.observed_at, timeZone),
      }] : []),
      ...(collecting ? [{ label: t("agents.npsAudit.packet.label"), value: confirmed && packet.received_at
        ? `${label} · ${formatDateTime(packet.received_at, timeZone)}` : label }] : []),
    ]}/>
    {confirmed ? <p>{t(security ? "agents.npsAudit.packet.note" : "agents.npsAudit.packet.accountingNote")}</p> : null}
  </>;
}

export function AgentNpsAudit({ agent, timeZone, onSaved }: {
  agent: AgentItem; timeZone: string; onSaved: () => Promise<void>;
}) {
  const request = (action: NpsAuditRequest["action"]): NpsAuditRequest =>
    ({ action, agent_id: agent.id, expected_revision: agent.policy_revision });
  const status = useQuery({
    queryKey: ["agent-nps-audit", agent.id, agent.policy_revision],
    queryFn: () => api.npsAuditPlan(request("inspect")),
    refetchInterval: 15_000,
  });
  const [preview, setPreview] = useState<{ plan: NpsAuditPlan; input: NpsAuditRequest }>();
  const [savedRevision, setSavedRevision] = useState<number>();
  const prepare = useMutation({ mutationFn: async (action: NpsAuditRequest["action"]) => {
    const input = request(action);
    return { input, plan: await api.npsAuditPlan(input) };
  }, onSuccess: setPreview });
  const apply = useMutation({ mutationFn: ({ input, plan }: NonNullable<typeof preview>) =>
    api.applyNpsAuditPlan({ ...input, plan_sha256: plan.plan_sha256 }),
  onSuccess: async (result) => { setSavedRevision(result.policy_revision); setPreview(undefined); await onSaved(); },
  onError: () => { setPreview(undefined); } });
  const displayed = preview?.plan ?? status.data;
  const busy = prepare.isPending || apply.isPending;
  const error = apply.error || prepare.error || status.error;
  const changed = preview !== undefined && preview.plan.policy_revision !== agent.policy_revision;
  const observation = displayed?.windows;
  const inspection = !status.error && !changed && status.data?.policy_revision === agent.policy_revision
    && status.data.availability === displayed?.availability && agent.status === "active" ? status.data : undefined;

  return <section className="sli-agent-audit-plan" aria-label={t("agents.npsAudit.title")}>
    <h3>{t("agents.npsAudit.title")}</h3>
    {displayed ? <>
      <p>{t(`agents.npsAudit.availability.${displayed.availability}`)}</p>
      {inspection?.availability === "ready" && inspection.security_packet
        ? <PacketReceipt packet={inspection.security_packet} timeZone={timeZone} security/> : null}
      {observation ? <>
        <p>{t("agents.npsAudit.eventPurpose", { events: displayed.event_ids.join(", ") })}</p>
        <FactList facts={[
          { label: t("agents.npsAudit.service"), value: t(`agents.npsAudit.service.${observation.service}`) },
          { label: t("agents.auditNow"), value: mask(observation.actual_mask) },
          { label: t("agents.auditNeeded"), value: mask(3) },
          { label: t("agents.status"), value: [observedState(observation), observation.policy_name].filter(Boolean).join(" · ") },
          { label: t("agents.npsAudit.consent"), value: t(displayed.manage ? "agents.on" : "agents.off") },
          ...(displayed.observed_at ? [{ label: t("agents.npsAudit.observed"), value: formatDateTime(displayed.observed_at, timeZone) }] : []),
          ...(observation.enabled_at ? [{ label: t("agents.npsAudit.enabled"), value: formatDateTime(observation.enabled_at, timeZone) }] : []),
        ]}/>
      </> : null}
      {savedRevision !== undefined ? <p role="status">{t(agent.policy_revision === savedRevision && displayed.observed_at
        ? "agents.auditPlan.received" : "agents.auditPlan.pending", { revision: savedRevision })}</p> : null}
      {preview ? <section className="sli-agent-audit-preview" aria-label={t("agents.auditPlan.preview")}>
        <h4>{t("agents.auditPlan.preview")}</h4>
        <p>{t(preview.input.action === "restore" ? "agents.npsAudit.restoreHelp" : "agents.npsAudit.enableHelp")}</p>
        {preview.plan.proposed_mask !== null ? <p>{t("agents.npsAudit.proposedMask")} · {mask(preview.plan.proposed_mask)}</p> : null}
        {changed ? <p role="alert">{t("agents.auditPlan.stale")}</p> : null}
        <div className="sli-ds-form__actions">
          <Button disabled={busy} onClick={() => setPreview(undefined)}>{t("agents.cancel")}</Button>
          <Button variant="primary" disabled={busy || changed || !preview.plan.can_apply} onClick={() => apply.mutate(preview)}>
            {t(preview.input.action === "restore" ? "agents.npsAudit.confirmRestore" : "agents.auditPlan.apply")}
          </Button>
        </div>
      </section> : displayed.can_enable || displayed.can_restore ? <div className="sli-ds-form__actions">
        {displayed.can_enable ? <Button disabled={busy} onClick={() => { apply.reset(); prepare.mutate("enable"); }}>{t("agents.npsAudit.previewEnable")}</Button> : null}
        {displayed.can_restore ? <Button disabled={busy} onClick={() => { apply.reset(); prepare.mutate("restore"); }}>{t("agents.npsAudit.previewRestore")}</Button> : null}
      </div> : null}
      {displayed.availability !== "hidden" ? <section className="sli-agent-audit-consents">
        <h4>{t("agents.npsAudit.accounting")}</h4>
        <p>{t(`agents.npsAudit.accounting.${displayed.accounting_state}`)}</p>
        {displayed.accounting_checked_at ? <p>{formatDateTime(displayed.accounting_checked_at, timeZone)}</p> : null}
        {inspection?.accounting_packet && !["not_assigned", "route_unavailable"].includes(inspection.accounting_state)
          ? <PacketReceipt packet={inspection.accounting_packet} timeZone={timeZone}/> : null}
      </section> : null}
    </> : !error ? <p role="status">{t("agents.npsAudit.loading")}</p> : null}
    {error ? <p role="alert">{t(error instanceof ApiResponseError && ["agent_nps_audit_changed", "agent_policy_revision_conflict"].includes(error.code ?? "")
      ? "agents.auditPlan.stale" : "agents.npsAudit.error")}</p> : null}
  </section>;
}

import { useState } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { api, type AgentItem, type AgentPolicyAuditEntry } from "../../api/client";
import { Button, FactList } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { AuditPlanGroups } from "./agent-audit-plan";

const actionNames = {
  module_assign: "agents.auditModule", policy_update: "agents.auditPolicy", policy_ack: "agents.auditAck",
} as const;

function historyActor(actor: string) {
  if (actor.startsWith("agent:")) return t("agents.history.agent");
  if (actor === "enrollment" || actor.startsWith("enrollment:") || actor.startsWith("system:agent-registration")) return t("agents.history.installation");
  if (actor.startsWith("system:")) return t("agents.history.system");
  if (actor.startsWith("api_key:")) return t("agents.history.apiKey");
  if (/^[\p{L}\p{N}_.-]{1,64}$/u.test(actor) && !/^(?:\d+|[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}|[\da-f]{32,})$/i.test(actor)) return actor;
  return t("agents.history.admin");
}

export function AgentHistory({ agent, timeZone }: { agent: AgentItem; timeZone: string }) {
  const [showAll, setShowAll] = useState(false);
  const cursor = agent.policy_audit_next_cursor;
  const earlier = useInfiniteQuery({
    queryKey: ["agent-policy-history", agent.id, cursor],
    initialPageParam: cursor ?? "",
    queryFn: ({ pageParam }) => api.agentPolicyHistory(agent.id, pageParam),
    getNextPageParam: (page) => page.policy_audit_next_cursor ?? undefined,
    enabled: showAll && Boolean(cursor),
    retry: false,
  });
  const entries = [...(agent.policy_audit ?? []), ...(earlier.data?.pages.flatMap((page) => page.policy_audit) ?? [])];
  const groups: Array<{ entry: AgentPolicyAuditEntry; details: string; count: number }> = [];
  for (const entry of entries) {
    const previous = groups.at(-1);
    const details = JSON.stringify(entry.action === "policy_ack" && entry.details.kind !== "certificate_authority"
      ? entry.details.applied_collection_state : entry.details) ?? "";
    if (previous && previous.entry.action === entry.action && previous.entry.actor === entry.actor && previous.details === details) {
      previous.count++;
    } else {
      groups.push({ entry, details, count: 1 });
    }
  }
  return <section>
      {groups.length ? <ul>{(showAll ? groups : groups.slice(0, 5)).map(({ entry, count }) => <li key={entry.id}>
        {t(entry.details.kind === "certificate_authority"
          ? entry.action === "policy_ack" ? "agents.ca.historyAck" : entry.details.action === "probe" ? "agents.ca.historyProbe"
            : entry.details.action === "subscribe" ? "agents.ca.historyStart" : "agents.ca.historyStop"
          : entry.details.kind === "windows_audit_plan" ? "agents.auditPlan.history"
          : entry.details.kind === "dc_role_confirmation" ? "agents.auditPlan.roleHistory" : actionNames[entry.action])} · {formatDateTime(entry.occurred_at, timeZone, { withYear: false })}
        {entry.action === "policy_ack" && entry.actor.startsWith("agent:") ? null : <> · {historyActor(entry.actor)}</>}
        {entry.details.kind === "windows_audit_plan" ? <> · <AuditPlanGroups value={entry.details.groups}/></> : null}
        {count > 1 ? ` · ×${count}` : null}
      </li>)}</ul> : null}
      {!showAll && (groups.length > 5 || cursor) ? <Button onClick={() => setShowAll(true)}>{t("agents.history.showAll")}</Button> : null}
      {showAll && earlier.isFetching ? <p role="status">{t("agents.history.loading")}</p> : null}
      {showAll && earlier.isError ? <p role="alert">{t("agents.history.loadError")}</p> : null}
      {showAll && earlier.isError && !earlier.data ? <Button onClick={() => void earlier.refetch()}>{t("agents.history.retry")}</Button> : null}
      {showAll && earlier.hasNextPage ? <Button disabled={earlier.isFetching} onClick={() => void earlier.fetchNextPage()}>
        {t(earlier.isFetchNextPageError ? "agents.history.retry" : "agents.history.showEarlier")}
      </Button> : null}
  </section>;
}

export function AgentTechnicalDetails({ agent, timeZone }: { agent: AgentItem; timeZone: string }) {
  const [open, setOpen] = useState(false);
  const [copyStatus, setCopyStatus] = useState<{ label: string; copied: boolean }>();
  const copyable = (key: MessageKey, value: string) => {
    const label = t(key);
    return <div className="sli-ds-header__actions"><code className="sli-ds-list__copy">{value}</code>
      <Button aria-label={t("agents.technicalCopy", { label })} onClick={async () => {
        try { await navigator.clipboard.writeText(value); setCopyStatus({ label, copied: true }); }
        catch { setCopyStatus({ label, copied: false }); }
      }}>{t("agents.copy")}</Button>
    </div>;
  };
  return <section>
    <Button variant="ghost" aria-expanded={open} onClick={() => { setOpen(!open); setCopyStatus(undefined); }}>
      <span aria-hidden="true">{open ? "▾" : "▸"}</span>{t("agents.technicalDetails")}
    </Button>
    {open ? <>
      {agent.certificates.map((cert, index) => {
        const date = formatDateTime(cert.not_after, timeZone);
        return <div key={cert.serial}>
          <p>{agent.certificates.length > 1 ? t("agents.certificateNumber", { number: index + 1, date }) : t("agents.certificateExpires", { date })}
            {cert.revoked_at ? ` · ${t("agents.revoked")}` : ""}</p>
          <FactList facts={[
            { label: t("agents.certificateSerial"), value: copyable("agents.certificateSerial", cert.serial) },
          ]}/>
        </div>;
      })}
      {copyStatus ? <p role={copyStatus.copied ? "status" : "alert"}>
        {t(copyStatus.copied ? "agents.technicalCopied" : "agents.technicalCopyError", { label: copyStatus.label })}
      </p> : null}
    </> : null}
  </section>;
}

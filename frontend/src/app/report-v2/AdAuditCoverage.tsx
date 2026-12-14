import { Icon } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { useTimeZone } from "../../shared/time-zone";

type Row = Record<string, unknown>;
const copy = (key: string) => t(`reports.ad.state.${key}` as MessageKey);

export function AdAuditCoverage({ coverage, ldap, rows, more, canManage }: {
  coverage: Row; ldap: boolean; rows: Row[]; more: boolean; canManage: boolean;
}) {
  const { timeZone } = useTimeZone();
  const key = ldap ? "ldap_sources" : "ntlm_sources";
  const sources = Array.isArray(coverage[key]) ? coverage[key] as Row[] : [];
  const records = rows.reduce((total, row) => total + Number(row.occurrences ?? 0), 0);
  const incomplete = coverage.policy_incomplete === true;
  const direct = sources.some(source => typeof source.agent_id === "string");
  return <section aria-label={copy("ldap_coverage")}>
    {incomplete && <p role="status"><Icon name="warning"/> {copy(ldap ? "ldap_incomplete" : "ntlm_incomplete")}</p>}
    {rows.length > 0 && <p>
      <strong>{t(more ? "reports.ad.state.source_loaded" : "reports.ad.state.source_received", { count: records })}</strong>
      {" "}{copy(ldap ? "ldap_scope" : "ntlm_scope")}
    </p>}
    {sources.length > 0 && <details>
      <summary>{copy("ldap_coverage")}</summary>
      <ul>{sources.map((source, index) => <li key={index}>
        {String(source.controller)} · {copy(source.state === "not_assigned" && !ldap
          ? "ntlm_not_assigned" : `ldap_state.${String(source.state)}`)}
        {typeof source.channel_enabled === "boolean" && <> · {copy(source.channel_enabled ? "source_on" : "source_off")}</>}
        {typeof source.level === "number" && <> · {t("agents.auditPlan.ldapLevel", { level: source.level })}</>}
        {typeof source.checked_at === "string" && <> · {t("reports.ad.state.source_checked", {
          at: formatDateTime(source.checked_at, timeZone),
        })}</>}
        {canManage && typeof source.agent_id === "string" &&
          <> · <a href={`/app/agents?agent_id=${encodeURIComponent(source.agent_id)}&configure=audit`}>{copy("ldap_open_agents")}</a></>}
      </li>)}</ul>
      {coverage[key + "_limited"] === true && <p>{copy("ldap_coverage_limited")}</p>}
    </details>}
    {canManage && sources.length > 0 && <details>
      <summary>{t("agents.auditPlan.sourceHelp")}</summary>
      <p>{t(ldap ? "agents.auditPlan.ldapHelp" : "agents.auditPlan.ntlmHelp")}</p>
      <p>{t("agents.auditPlan.sourceRecheck")}</p>
      {!direct && <a href="/app/agents">{copy("ldap_open_agents")}</a>}
    </details>}
  </section>;
}

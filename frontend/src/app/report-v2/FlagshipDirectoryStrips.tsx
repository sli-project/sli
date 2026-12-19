import { FlagshipCard, SegmentedHealthBar } from "../../design-system";
import { t } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { userDeviations, userDisplayText, userObjects } from "../../plugins/ad/UserChecks";
import type { ReportResultDto } from "../../api/report-v2-types";
import { computerRole } from "../../plugins/ad/ComputerChecks";

type Row = Record<string, unknown>;

const text = (value: unknown) => (typeof value === "string" && value.trim() ? value.trim() : "");
const record = (value: unknown): Row => (value && typeof value === "object" ? (value as Row) : {});

const EOL_OS_RE = /Windows\s*(Server\s*)?(2000|2003|2008|2012|XP|Vista|7|8(\.1)?)\b/i;

export function UsersFlagshipStrip({
  result,
  selectedCheck,
  onFilterCheck,
}: {
  result?: ReportResultDto;
  selectedCheck?: string;
  onFilterCheck?: (checkKey: string) => void;
}) {
  const coverage = result?.coverage;
  if (!result || !coverage || typeof coverage.affected_objects !== "number") return null;
  const flaggedCount = coverage.affected_objects;
  const privilegedCount = typeof coverage.tier0_accounts === "number" ? coverage.tier0_accounts : undefined;
  const topRisks = (result.filter_options.check ?? []).flatMap(option => {
    const [reason] = userDeviations({ review_reasons: [{ key: option.value, label: option.label }] });
    if (reason?.key === "privileged_password_never_expires")
      reason.label = t("reports.v2.ad.users.v2.params.reason.options.privileged_password_never_expires");
    return reason && typeof option.count === "number" && option.count > 0 ? [{ ...reason, count: option.count }] : [];
  }).sort((a, b) => b.count - a.count).slice(0, 5);
  const maxRisk = Math.max(1, ...topRisks.map((r) => r.count));
  const topGroups = userObjects(coverage.tier0_groups).flatMap(group => {
    const name = userDisplayText(group.name);
    return name && typeof group.count === "number" ? [[name, group.count] as const] : [];
  });
  const maxGroup = Math.max(1, ...topGroups.map(([, c]) => c));
  const amount = (value: unknown) => typeof value === "number" ? formatNumber(value) : "—";

  return (
    <section className="sli-ds-flagship-grid-3" data-users-noc-strip>
      <FlagshipCard title={t("flagship.users.risks")} count={formatNumber(flaggedCount)}>
        <div className="sli-ds-matrix">
          {topRisks.length > 0 ? topRisks.map((item) => {
            const pct = Math.max(8, Math.round((item.count / maxRisk) * 100));
            const interactive = Boolean(onFilterCheck && item.key);
            const rowKey = item.key || item.label;
            const inner = (
              <>
                <span className="sli-ds-matrix__label" title={item.label}>{`${item.label} (${formatNumber(item.count)})`}</span>
                <div className="sli-ds-bar-track">
                  <div className="sli-ds-bar-fill" data-tone="warning" style={{ width: `${pct}%` }} />
                </div>
                <span className="sli-ds-matrix__num" data-tone="muted">{formatNumber(item.count)}</span>
              </>
            );
            return interactive ? (
              <button key={rowKey} type="button" className="sli-ds-matrix__row"
                aria-pressed={selectedCheck === item.key}
                onClick={() => onFilterCheck!(item.key)}>
                {inner}
              </button>
            ) : (
              <div key={rowKey} className="sli-ds-matrix__row" style={{ cursor: "default" }}>
                {inner}
              </div>
            );
          }) : <div className="sli-ds-muted">{t("flagship.ad.noDeviations")}</div>}
        </div>
      </FlagshipCard>

      <FlagshipCard title={t("flagship.users.privGroups")} count={amount(privilegedCount)}>
        {topGroups.length > 0 ? (
          <div className="sli-ds-matrix">
            {topGroups.map(([name, cnt]) => {
              const pct = Math.max(8, Math.round((cnt / maxGroup) * 100));
              return (
                <div key={name} className="sli-ds-matrix__row" style={{ cursor: "default" }} title={name}>
                  <span className="sli-ds-matrix__label">{`${name} · ${formatNumber(cnt)}`}</span>
                  <div className="sli-ds-bar-track">
                    <div className="sli-ds-bar-fill" style={{ width: `${pct}%` }} />
                  </div>
                  <span className="sli-ds-matrix__num" data-tone="muted">{formatNumber(cnt)}</span>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="sli-ds-kv-grid">
            <div className="sli-ds-kv-grid__item">
              <span className="sli-ds-kv-grid__label">{t("flagship.users.privGroups")}</span>
              <span className="sli-ds-kv-grid__val">{amount(privilegedCount)}</span>
            </div>
            <div className="sli-ds-kv-grid__item">
              <span className="sli-ds-kv-grid__label">{t("flagship.users.risks")}</span>
              <span className="sli-ds-kv-grid__val" data-tone={flaggedCount > 0 ? "danger" : undefined}>{formatNumber(flaggedCount)}</span>
            </div>
          </div>
        )}
      </FlagshipCard>

      <FlagshipCard title={t("flagship.users.activity")} count={amount(coverage.population)}>
        <div className="sli-ds-kv-grid">
          <div className="sli-ds-kv-grid__item">
            <span className="sli-ds-kv-grid__label">{t("flagship.users.risks")}</span>
            <span className="sli-ds-kv-grid__val" data-tone={flaggedCount > 0 ? "danger" : undefined}>{formatNumber(flaggedCount)}</span>
          </div>
          <div className="sli-ds-kv-grid__item">
            <span className="sli-ds-kv-grid__label">{t("flagship.users.privGroups")}</span>
            <span className="sli-ds-kv-grid__val">{amount(privilegedCount)}</span>
          </div>
          <div className="sli-ds-kv-grid__item">
            <span className="sli-ds-kv-grid__label">{t("reports.ad.users.card.enabled")}</span>
            <span className="sli-ds-kv-grid__val">{amount(coverage.enabled_accounts)}</span>
          </div>
          <div className="sli-ds-kv-grid__item">
            <span className="sli-ds-kv-grid__label">{t("reports.ad.users.card.disabled")}</span>
            <span className="sli-ds-kv-grid__val">{amount(coverage.disabled_accounts)}</span>
          </div>
        </div>
      </FlagshipCard>
    </section>
  );
}

export function ComputersFlagshipStrip({
  rows,
  agents,
  onSelect,
}: {
  rows: Row[];
  agents?: unknown;
  onSelect?: (row: Row) => void;
}) {
  if (!rows.length) return null;

  const osCounts = new Map<string, { label: string; count: number; eol: boolean }>();
  const counts = record(agents);
  const enabled = counts.enabled;
  const agentOnline = counts.installed;
  const agentOffline = counts.silent;
  const agentAbsent = counts.absent;
  const knownAgents = typeof enabled === "number" && typeof agentOnline === "number"
    && typeof agentOffline === "number" && typeof agentAbsent === "number"
    && agentOnline + agentOffline + agentAbsent === enabled;
  const roleCounts = userObjects(counts.roles).flatMap(item => {
    const role = item.role === "unknown" ? t("reports.v2.ad.computers.v6.params.type.options.unknown") : computerRole(item.role);
    return role && typeof item.count === "number" ? [[role, item.count] as const] : [];
  });
  let eolTotal = 0;
  const flaggedRows: { row: Row; name: string; count: number; eol: boolean }[] = [];

  for (const row of rows) {
    const rawOs = text(row.operating_system);
    const os = rawOs && !/^(unknown|none|null|неизвестно)$/i.test(rawOs) ? rawOs : "";
    const isEol = Boolean(os && EOL_OS_RE.test(os));
    if (os) {
      const cur = osCounts.get(os) ?? { label: os, count: 0, eol: isEol };
      cur.count++;
      osCounts.set(os, cur);
      if (isEol) eolTotal++;
    }

    const reasons = userObjects(row.review_reasons).length
      ? userObjects(row.review_reasons)
      : userObjects(row.reasons);
    if (reasons.length > 0 || isEol) {
      const hostName = text(row.display_name) || text(row.dns_host_name) || "—";
      flaggedRows.push({ row, name: hostName, count: Math.max(1, reasons.length), eol: isEol });
    }
  }

  const topOs = [...osCounts.values()].sort((a, b) => Number(b.eol) - Number(a.eol) || b.count - a.count).slice(0, 5);
  const maxOs = Math.max(1, ...topOs.map((o) => o.count));
  const topRoles = roleCounts.sort((a, b) => b[1] - a[1]).slice(0, 4);
  const maxRole = Math.max(1, ...topRoles.map(([, c]) => c));
  const topFlagged = flaggedRows.sort((a, b) => b.count - a.count || Number(b.eol) - Number(a.eol)).slice(0, 4);

  return (
    <section className="sli-ds-flagship-grid-3" data-computers-noc-strip>
      <FlagshipCard
        title={t("flagship.computers.os")}
        meta={eolTotal > 0 ? <span>{t("flagship.computers.eolMeta", { count: formatNumber(eolTotal) })}</span> : undefined}
        count={formatNumber(osCounts.size)}
      >
        <div className="sli-ds-matrix">
          {topOs.length > 0 ? topOs.map((item) => {
            const pct = Math.max(8, Math.round((item.count / maxOs) * 100));
            return (
              <div key={item.label} className="sli-ds-matrix__row" style={{ cursor: "default" }} title={item.label}>
                <span className="sli-ds-matrix__label">{`${item.label} · ${formatNumber(item.count)}`}</span>
                <div className="sli-ds-bar-track">
                  <div className="sli-ds-bar-fill" data-tone={item.eol ? "danger" : undefined} style={{ width: `${pct}%` }} />
                </div>
                <span className="sli-ds-matrix__num" data-tone={item.eol ? "danger" : "muted"}>{formatNumber(item.count)}</span>
              </div>
            );
          }) : <div className="sli-ds-muted">{t("table.noValue")}</div>}
        </div>
      </FlagshipCard>

      <FlagshipCard title={t("flagship.computers.agents")} count={knownAgents ? `${formatNumber(agentOnline + agentOffline)}/${formatNumber(enabled)}` : "—"}>
        {knownAgents
          ? <SegmentedHealthBar fail={agentOffline} ok={agentOnline} info={agentAbsent} /> : null}
        <div className="sli-ds-matrix">
          {topRoles.map(([roleLabel, cnt]) => {
            const pct = Math.max(8, Math.round((cnt / maxRole) * 100));
            return (
              <div key={roleLabel} className="sli-ds-matrix__row" style={{ cursor: "default" }}>
                <span className="sli-ds-matrix__label">{`${roleLabel} · ${formatNumber(cnt)}`}</span>
                <div className="sli-ds-bar-track">
                  <div className="sli-ds-bar-fill" style={{ width: `${pct}%` }} />
                </div>
                <span className="sli-ds-matrix__num" data-tone="muted">{formatNumber(cnt)}</span>
              </div>
            );
          })}
        </div>
      </FlagshipCard>

      <FlagshipCard title={t("flagship.computers.attention")} count={formatNumber(flaggedRows.length)}>
        <div className="sli-ds-matrix">
          {topFlagged.length > 0 ? topFlagged.map((item, idx) => {
            const shortHost = item.name.split(".")[0];
            const label = `${shortHost} · ${formatNumber(item.count)}`;
            return onSelect ? (
              <button key={`${item.name}:${idx}`} type="button" className="sli-ds-matrix__row sli-ds-matrix__row--split"
                title={item.name} onClick={() => onSelect(item.row)}>
                <span className="sli-ds-matrix__label">{label}</span>
                <span className="sli-ds-matrix__num" data-tone={item.eol ? "danger" : "warning"}>
                  {item.eol ? "EoL" : `${formatNumber(item.count)} ✕`}
                </span>
              </button>
            ) : (
              <div key={`${item.name}:${idx}`} className="sli-ds-matrix__row sli-ds-matrix__row--split" style={{ cursor: "default" }} title={item.name}>
                <span className="sli-ds-matrix__label">{label}</span>
                <span className="sli-ds-matrix__num" data-tone={item.eol ? "danger" : "warning"}>
                  {item.eol ? "EoL" : `${formatNumber(item.count)} ✕`}
                </span>
              </div>
            );
          }) : <div className="sli-ds-muted">{t("flagship.computers.noIssues")}</div>}
        </div>
      </FlagshipCard>
    </section>
  );
}

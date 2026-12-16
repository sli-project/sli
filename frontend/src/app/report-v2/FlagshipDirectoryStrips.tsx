import { FlagshipCard, SegmentedHealthBar } from "../../design-system";
import { t } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { userDeviations, userDisplayText, userObjects } from "../../plugins/ad/UserChecks";
import { computerRole } from "../../plugins/ad/ComputerChecks";

type Row = Record<string, unknown>;

const text = (value: unknown) => (typeof value === "string" && value.trim() ? value.trim() : "");
const record = (value: unknown): Row => (value && typeof value === "object" ? (value as Row) : {});

const EOL_OS_RE = /Windows\s*(Server\s*)?(2000|2003|2008|2012|XP|Vista|7|8(\.1)?)\b/i;

export function UsersFlagshipStrip({
  rows,
  selectedCheck,
  onFilterCheck,
}: {
  rows: Row[];
  selectedCheck?: string;
  onFilterCheck?: (checkKey: string) => void;
}) {
  if (!rows.length) return null;

  const riskCounts = new Map<string, { key: string; label: string; count: number; severe: boolean }>();
  const groupCounts = new Map<string, number>();
  let enabledCount = 0;
  let disabledCount = 0;
  let flaggedCount = 0;
  let flaggedEnabledCount = 0;
  let privilegedCount = 0;

  for (const row of rows) {
    const isDisabled = row.enabled === false;
    if (isDisabled) disabledCount++;
    else enabledCount++;

    const devs = userDeviations(row);
    if (devs.length > 0) {
      flaggedCount++;
      if (!isDisabled) flaggedEnabledCount++;
    }
    for (const dev of devs) {
      const k = dev.key || dev.label;
      const cur = riskCounts.get(k) ?? { key: dev.key, label: dev.label, count: 0, severe: false };
      cur.count++;
      if (dev.severity === "critical" || dev.severity === "high") cur.severe = true;
      riskCounts.set(k, cur);
    }

    const privGroups = Array.isArray(row.privilege_groups)
      ? row.privilege_groups
      : Array.isArray(row.direct_groups)
        ? row.direct_groups
        : Array.isArray(row.groups)
          ? row.groups
          : [];
    const seen = new Set<string>();
    for (const g of privGroups) {
      const name = typeof g === "string" ? userDisplayText(g) : userDisplayText(record(g).name);
      if (name && !seen.has(name)) {
        seen.add(name);
        groupCounts.set(name, (groupCounts.get(name) ?? 0) + 1);
      }
    }
    if (row.is_privileged === true || text(row.privilege_basis) || seen.size > 0) {
      privilegedCount++;
    }
  }

  const topRisks = [...riskCounts.values()].sort((a, b) => b.count - a.count).slice(0, 5);
  const maxRisk = Math.max(1, ...topRisks.map((r) => r.count));
  const topGroups = [...groupCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  const maxGroup = Math.max(1, ...topGroups.map(([, c]) => c));
  const cleanEnabled = Math.max(0, enabledCount - flaggedEnabledCount);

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
                  <div className="sli-ds-bar-fill" data-tone={item.severe ? "danger" : "warning"} style={{ width: `${pct}%` }} />
                </div>
                <span className="sli-ds-matrix__num" data-tone={item.severe ? "danger" : "muted"}>{formatNumber(item.count)}</span>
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

      <FlagshipCard title={t("flagship.users.privGroups")} count={formatNumber(privilegedCount)}>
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
              <span className="sli-ds-kv-grid__val">{formatNumber(privilegedCount)}</span>
            </div>
            <div className="sli-ds-kv-grid__item">
              <span className="sli-ds-kv-grid__label">{t("flagship.users.risks")}</span>
              <span className="sli-ds-kv-grid__val" data-tone={flaggedCount > 0 ? "danger" : undefined}>{formatNumber(flaggedCount)}</span>
            </div>
          </div>
        )}
      </FlagshipCard>

      <FlagshipCard title={t("flagship.users.activity")} count={formatNumber(rows.length)}>
        <SegmentedHealthBar fail={flaggedCount} ok={cleanEnabled} info={disabledCount} />
        <div className="sli-ds-kv-grid">
          <div className="sli-ds-kv-grid__item">
            <span className="sli-ds-kv-grid__label">{t("flagship.users.risks")}</span>
            <span className="sli-ds-kv-grid__val" data-tone={flaggedCount > 0 ? "danger" : undefined}>{formatNumber(flaggedCount)}</span>
          </div>
          <div className="sli-ds-kv-grid__item">
            <span className="sli-ds-kv-grid__label">{t("flagship.users.privGroups")}</span>
            <span className="sli-ds-kv-grid__val">{formatNumber(privilegedCount)}</span>
          </div>
          <div className="sli-ds-kv-grid__item">
            <span className="sli-ds-kv-grid__label">{t("reports.ad.users.card.enabled")}</span>
            <span className="sli-ds-kv-grid__val">{formatNumber(enabledCount)}</span>
          </div>
          <div className="sli-ds-kv-grid__item">
            <span className="sli-ds-kv-grid__label">{t("reports.ad.users.card.disabled")}</span>
            <span className="sli-ds-kv-grid__val">{formatNumber(disabledCount)}</span>
          </div>
        </div>
      </FlagshipCard>
    </section>
  );
}

export function ComputersFlagshipStrip({
  rows,
  onSelect,
}: {
  rows: Row[];
  onSelect?: (row: Row) => void;
}) {
  if (!rows.length) return null;

  const osCounts = new Map<string, { label: string; count: number; eol: boolean }>();
  const roleCounts = new Map<string, number>();
  let eolTotal = 0;
  let agentOnline = 0;
  let agentOffline = 0;
  let agentAbsent = 0;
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

    const role = computerRole(row.computer_type);
    if (role) roleCounts.set(role, (roleCounts.get(role) ?? 0) + 1);

    const agentState = text(record(row.sli_agent).state).toLowerCase();
    if (!agentState || agentState === "absent" || agentState === "none" || agentState === "not_installed") {
      agentAbsent++;
    } else if (agentState === "offline" || agentState === "stale" || agentState === "error" || agentState === "broken") {
      agentOffline++;
    } else {
      agentOnline++;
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
  const topRoles = [...roleCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4);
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

      <FlagshipCard title={t("flagship.computers.agents")} count={`${formatNumber(agentOnline)}/${formatNumber(rows.length)}`}>
        <SegmentedHealthBar fail={agentOffline} ok={agentOnline} info={agentAbsent} />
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

import { useState } from "react";
import type { ProblemsTrendData, TrendSeverity } from "../../api/home-period";
import { Button, Chart, Select } from "../../design-system";
import { agentAvailability, agentObservations, useAgentSetup } from "../admin/agent-state";
import { useEffectiveAccess } from "../App";
import { t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";

export const trendSeverities = ["critical", "high", "medium", "low"] as const;

export function trendBucket(data: ProblemsTrendData, index: number, zone: string) {
  const from = data.items[index].at;
  return { from, to: data.items[index + 1]?.at ?? data.to,
    label: formatDateTime(from, zone, { withYear: false, withTime: data.bucket === "hour" }) };
}

export function useTrendVisibility(user: string | undefined) {
  const key = user ? `sli.problems.trend.hidden.${user}` : null;
  const [choices, setChoices] = useState<Record<string, boolean>>({});
  const storageKey = key ?? "";
  const hidden = choices[storageKey] ?? (key !== null && localStorage.getItem(key) === "true");
  return { hidden, toggle: () => {
    setChoices((current) => ({ ...current, [storageKey]: !hidden }));
    if (key !== null) localStorage.setItem(key, String(!hidden));
  } };
}

function packetAge(at: string | null, checkedAtUtc?: string | null) {
  const checkedMs = typeof checkedAtUtc === "string" && Number.isFinite(Date.parse(checkedAtUtc)) ? Date.parse(checkedAtUtc) : null;
  const atMs = typeof at === "string" && Number.isFinite(Date.parse(at)) ? Date.parse(at) : null;
  if (checkedMs === null || atMs === null) return "—";
  const seconds = Math.floor((checkedMs - atMs) / 1000);
  if (!Number.isFinite(seconds) || seconds < 0) return "—";
  return seconds < 60 ? t("problems.trend.seconds", { count: seconds })
    : t("problems.trend.minutes", { count: formatNumber(Math.floor(seconds / 60)) });
}

function Controllers({ domain, onObject }: { domain?: string; onObject?: (value: string) => void }) {
  const access = useEffectiveAccess();
  const allowed = Boolean(access?.platform_owner || access?.capabilities.includes("access.manage"));
  const setup = useAgentSetup(allowed);
  const health = allowed && !setup.isError ? setup.data?.agent_collection : null;
  const hosts = [...agentObservations(health).values()]
    .filter(agent => agent.modules.some(m => m.module_id === "sli.windows.ad-dc")
      && (!domain || agent.domains.some(name => name.toLowerCase() === domain.toLowerCase())));
  return <table className="sli-ds-dc-table">
    <thead><tr>{(["controller", "lag", "rate", "issues"] as const).map(key =>
      <th key={key}>{t(`problems.trend.${key}`)}</th>)}</tr></thead>
    <tbody>{hosts.length ? hosts.map(agent => <tr key={agent.id}>
      <td><button onClick={() => onObject?.(agent.name)}>{agent.name}</button></td>
      <td>{agentAvailability(agent).state === "online" && <span className="sli-ds-dot-ok"/>}{packetAge(agent.last_packet_at, health?.checked_at_utc)}</td>
      <td>—</td><td>—</td>
    </tr>) : <tr><td colSpan={4}>—</td></tr>}</tbody>
  </table>;
}

export function ProblemsTrend({ data, zone, hidden, counts, onView, domain, onObject, search, onBucket, selected, severity, onSeverity, failed, retry }: {
  counts?: Record<string, unknown>; onView?: (value: string) => void;
  domain?: string; onObject?: (value: string) => void; search?: string;
  data?: ProblemsTrendData; zone: string; hidden: boolean;
  onBucket: (index: number) => void; selected: number; severity: string; onSeverity: (value: TrendSeverity) => void;
  failed: boolean; retry: () => void;
}) {
  const [mode, setMode] = useState("severity");
  const [controllers, setControllers] = useState(false);
  const bySeverity = mode === "severity";
  if (hidden) return null;
  if (!data) return failed ? <div role="alert">{t("problems.trend.loadFailed")} <Button onClick={retry}>{t("state.retry")}</Button></div> : null;
  const severityChoices = trendSeverities.map((key) => ({ key, label: key === "critical" ? t("problems.trend.critical") : t(`shell.severity.${key}`) }));
  const kindChoices = data.kinds.map(({ key, label }) => ({ key, label: key === "other" ? t("problems.trend.other") : label }));
  const choices = bySeverity ? severityChoices : kindChoices;
  const title = data.bucket === "hour" ? t("problems.trend.activeByHour")
    : [7, 30].includes(data.items.length) ? t("problems.trend.days", { count: data.items.length }) : t("problems.trend.activeByDay");
  const series = choices.map(({ key, label }) => ({ name: label,
    points: data.items.map((item) => ({ x: item.at,
      y: bySeverity ? item[key as TrendSeverity] : item.kinds[key] ?? 0,
      highlight: bySeverity ? item.new_by_severity[key as TrendSeverity] : item.new_by_kind[key] ?? 0 })),
  }));
  const labels = data.items.map(({ at }) => data.bucket === "hour"
    ? formatDateTime(at, zone, { timeOnly: true }) : formatDateTime(at, zone, { withTime: false, withYear: false }));
  const totals = data.items.map((item) => trendSeverities.reduce((total, key) => total + item[key], 0));
  const activityTooltip = (active: number, added: number) => t("problems.trend.activityTooltip", {
    active: formatNumber(active), new: formatNumber(added),
  });
  const open = data.open_by_severity;
  const maxObjects = Math.max(1, ...(data.top_objects?.map(row => row.count) ?? []));
  return <section data-problems-trend className="sli-ds-analytics-grid" aria-label={title}>
    <div className="sli-ds-analytics-widget">
      <div className="sli-ds-analytics-widget__head">
        <h2 className="sli-ds-analytics-widget__title">{t("problems.trend.open")}</h2>
        <div className="sli-ds-analytics-widget__actions"><span className="sli-ds-analytics-widget__count">{formatNumber(Object.values(open).reduce((sum, n) => sum + n, 0))}</span></div>
      </div>
      <div className="sli-ds-sev-matrix" data-trend-counters>
        {trendSeverities.map(key => <button key={key} className="sli-ds-sev-row" data-sev={key}
          aria-label={t(`problems.trend.count.${key}`, { count: formatNumber(open[key]) })}
          aria-pressed={severity === key} data-zero={open[key] === 0} onClick={() => onSeverity(key)}>
          <span className={`sli-ds-shape sli-ds-shape--${key}`}/>
          <span className="sli-ds-sev-row__label">{key === "critical" ? t("problems.trend.critical") : t(`shell.severity.${key}`)}</span>
          <span className="sli-ds-sev-row__bar-track"/>
          <span className="sli-ds-sev-row__count">{formatNumber(open[key])}</span>
        </button>)}
        <div className="sli-ds-sev-matrix__foot">
          {([["open","fresh"], ["active","work"], ["deferred","later"]] as const).map(([view, label]) => {
            const count = counts?.[view];
            return <button key={view} onClick={() => onView?.(view)}>{t(`problems.trend.${label}`)}: <strong>{typeof count === "number" ? formatNumber(count) : "—"}</strong></button>;
          })}
        </div>
      </div>
    </div>
    <div className="sli-ds-analytics-widget">
      <div className="sli-ds-analytics-widget__head" data-trend-heading>
        <h2 className="sli-ds-analytics-widget__title">{title}</h2>
        <div className="sli-ds-mini-tabs" role="group" aria-label={t("problems.trend.groupBy")}>
          <button aria-pressed={bySeverity} onClick={() => setMode("severity")}>{t("problems.trend.bySeverity")}</button>
          <button aria-pressed={!bySeverity} onClick={() => setMode("kind")}>{t("problems.trend.byKind")}</button>
        </div>
        <div className="sli-ds-chart-legend">{[true, false].map((keyedBySeverity) =>
          <div key={keyedBySeverity ? "severity" : "kind"} aria-hidden={keyedBySeverity !== bySeverity}>
            {(keyedBySeverity ? severityChoices : kindChoices).map(({ key, label }, index) =>
              <span key={key} className="sli-ds-legend-item"><span className="sli-ds-legend-swatch"
                style={{ background: keyedBySeverity ? `var(--sli-severity-${key})` : `var(--sli-kind-${index + 1}, var(--sli-text-muted))` }}/>{label}</span>)}
            {keyedBySeverity && <span className="sli-ds-legend-item"><span className="sli-ds-legend-swatch sli-ds-legend-swatch--ongoing"/>{t("problems.trend.repeats")}</span>}
          </div>)}</div>
      </div>
      <div className="sli-ds-chart-wrap">
        <Chart title={title} height={118} onBucketClick={onBucket} spec={{ kind: "timeseries", stacked: true, bars: true, series,
          buckets: { labels, totals, critical: data.items.map((item) => item.critical), selected, bySeverity, activityTooltip } }}/>
      </div>
    </div>
    <div className="sli-ds-analytics-widget" data-trend-objects>
      <div className="sli-ds-analytics-widget__head">
        <h2 className="sli-ds-analytics-widget__title">{t(controllers ? "problems.trend.dc" : "problems.trend.objects")}</h2>
        <div className="sli-ds-analytics-widget__actions"><div className="sli-ds-mini-tabs">
          <button aria-pressed={!controllers} onClick={() => setControllers(false)}>{t("problems.trend.objectsTab")}</button>
          <button aria-pressed={controllers} onClick={() => setControllers(true)}>{t("problems.trend.dcTab")}</button>
        </div></div>
      </div>
      {controllers ? <Controllers domain={domain} onObject={onObject}/> :
        <div className="sli-ds-top-list">{!data.top_objects ? "—" : !data.top_objects.length ? t("problems.trend.empty") :
          data.top_objects.map(row => {
            const events = row.events == null ? "—" : t("problems.trend.events", { count: formatNumber(row.events) });
            const severity = (row.severity === "critical" ? t("problems.trend.critical") : t(`shell.severity.${row.severity}`)).toLowerCase();
            const summary = `${events} · ${severity}`;
            return <button key={row.name} className="sli-ds-top-row" aria-pressed={row.name === search} onClick={() => onObject?.(row.name)}>
              <span className={`sli-ds-shape sli-ds-shape--${row.severity}`}/>
              <span><span className="sli-ds-top-row__name" title={row.name}>{row.name}</span>
                <span className="sli-ds-top-row__sub" title={summary}>{summary}</span></span>
              <span className="sli-ds-top-row__stat">
                <span className="sli-ds-top-row__num">{t(row.count === 1 ? "problems.trend.one" : "problems.trend.many", { count: formatNumber(row.count) })}</span>
                <span className="sli-ds-top-row__bar"><span style={{ width: `${row.count / maxObjects * 100}%`, background: `var(--sli-severity-${row.severity})` }}/></span>
              </span>
            </button>;
          })}</div>}
    </div>
    <div className="sli-ds-sr-only" data-trend-select>
      <Select label={t("problems.trend.bucket")} value={selected < 0 ? "" : String(selected)}
        onChange={(value) => onBucket(value === "" ? -1 : Number(value))}
        options={[{ value: "", label: t("filters.any") }, ...data.items.map((_, index) => ({ value: String(index), label: trendBucket(data, index, zone).label }))]}/>
    </div>
  </section>;
}

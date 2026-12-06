import { useState } from "react";
import type { ProblemsTrendData, TrendSeverity } from "../../api/home-period";
import { Button, Chart, FilterChips, Select, SeverityBadge } from "../../design-system";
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

export function ProblemsTrend({ data, zone, hidden, toggle, onBucket, selected, severity, onSeverity, failed, retry }: {
  data?: ProblemsTrendData; zone: string; hidden: boolean; toggle: () => void;
  onBucket: (index: number) => void; selected: number; severity: string; onSeverity: (value: TrendSeverity) => void;
  failed: boolean; retry: () => void;
}) {
  const [mode, setMode] = useState("severity");
  const bySeverity = mode === "severity";
  const choices = bySeverity
    ? trendSeverities.map((key) => ({ key, label: t(`shell.severity.${key}`) }))
    : data?.kinds.map(({ key, label }) => ({ key, label: key === "other" ? t("problems.trend.other") : label })) ?? [];
  const visibility = <Button variant="ghost" aria-expanded={!hidden} onClick={toggle}>
    {t(hidden ? "problems.trend.show" : "problems.trend.hide")}
  </Button>;
  if (hidden) return <div>{visibility}</div>;
  if (!data) return failed ? <div role="alert">{t("problems.trend.loadFailed")} <Button onClick={retry}>{t("state.retry")}</Button></div> : null;
  const title = t(data.bucket === "hour" ? "problems.trend.activeByHour" : "problems.trend.activeByDay");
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
  return <section data-problems-trend aria-label={title}>
    <div className="sli-ds-header__actions" data-trend-heading>
      <h2>{title}</h2>
      <FilterChips label={t("problems.trend.groupBy")} value={mode} onChange={setMode} items={[
        { key: "severity", label: t("problems.trend.bySeverity") }, { key: "kind", label: t("problems.trend.byKind") },
      ]}/>
      {visibility}
    </div>
    <div data-trend-body>
      <Chart title={title} height={140} onBucketClick={onBucket} spec={{ kind: "timeseries", stacked: true, bars: true, series,
        buckets: { labels, totals, critical: data.items.map((item) => item.critical), selected, bySeverity, activityTooltip } }}/>
      <div data-trend-counters role="group" aria-label={t("problems.queue.view.open")}>
        {trendSeverities.map((key) => {
          const label = t(`problems.trend.count.${key}`, { count: formatNumber(data.open_by_severity[key]) });
          return <Button key={key} variant="ghost" aria-label={label} aria-pressed={severity === key} onClick={() => onSeverity(key)}>
            <SeverityBadge severity={key} label={label}/>
          </Button>;
        })}
      </div>
    </div>
    <div className="sli-ds-sr-only" data-trend-select>
      <Select label={t("problems.trend.bucket")} value={selected < 0 ? "" : String(selected)}
        onChange={(value) => onBucket(value === "" ? -1 : Number(value))}
        options={[{ value: "", label: t("filters.any") }, ...data.items.map((_, index) => ({ value: String(index), label: trendBucket(data, index, zone).label }))]}/>
    </div>
  </section>;
}

import { useEffect, useMemo, useRef } from "react";
import * as echarts from "echarts/core";
import { BarChart, HeatmapChart, LineChart, ScatterChart } from "echarts/charts";
import { GridComponent, LegendComponent, TooltipComponent, VisualMapComponent } from "echarts/components";
import { SVGRenderer } from "echarts/renderers";
import type { EChartsCoreOption } from "echarts/core";
import { t } from "../i18n";
import { useTimeZone } from "../shared/time-zone";
import { formatDateTime } from "./format";
import { formatClockWithOffset, formatDateTime as sharedDateTime, isValidTimeZone } from "../shared/date-time";
import { formatNumber } from "../shared/format";

echarts.use([LineChart, BarChart, HeatmapChart, ScatterChart, GridComponent, TooltipComponent, LegendComponent, VisualMapComponent, SVGRenderer]);

/** One named series of points; `x` is an ISO time (timeseries) or a category. */
export type ChartSeries = { name: string; points: Array<{ x: string; y: number | null; highlight?: number }>; style?: "bar" | "line" | "dashed" };
type ChartBuckets = { labels: string[]; totals: number[]; critical: number[]; selected: number; bySeverity?: boolean;
  activityTooltip?: (total: number, highlighted: number) => string };
type ChartMarker = { at: string; label: string; severity: "critical" | "high" | "medium" | "low" };
const markerSymbols = { critical: "rect", high: "diamond", medium: "triangle", low: "circle" };
export type HeatmapData = { xLabels: string[]; yLabels: string[]; cells: Array<{ x: number; y: number; value: number }> };

export type ChartSpec =
  | { kind: "timeseries"; series: ChartSeries[]; stacked?: boolean; bars?: boolean; bucket?: "hour" | "day"; formatAxis?: (value: number) => string; markers?: ChartMarker[]; range?: [string, string]; valueRange?: [number, number]; showPoints?: boolean; unit?: string; buckets?: ChartBuckets }
  | { kind: "bar"; series: ChartSeries[]; horizontal?: boolean }
  | { kind: "heatmap"; data: HeatmapData };

function token(name: string, fallback: string): string {
  if (typeof document === "undefined") return fallback;
  const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  if (!value.startsWith("light-dark(")) return value || fallback;
  const sample = document.createElement("span");
  sample.style.color = value;
  document.body.append(sample);
  const resolved = getComputedStyle(sample).color;
  sample.remove();
  return resolved || fallback;
}

export function chartIsEmpty(spec: ChartSpec): boolean {
  if (spec.kind === "heatmap") return spec.data.cells.length === 0;
  if (spec.kind === "timeseries" && spec.buckets) return spec.buckets.labels.length === 0;
  if (spec.kind === "timeseries" && spec.markers?.length) return false;
  return spec.series.every((series) => series.points.every((point) => point.y === null));
}

/** Builds the ECharts option from a spec; pure so it can be unit-tested. */
export function buildChartOption(spec: ChartSpec, colors: { text: string; muted: string; grid: string; palette: string[]; accent: string; surface: string; danger?: string; warning?: string; severity?: string[]; bucketDimOpacity?: number; subtle?: string; criticalText?: string }, timeZone?: string, emptyValue?: string): EChartsCoreOption {
  const base = {
    color: colors.palette,
    textStyle: { color: colors.text, fontFamily: "inherit" },
    tooltip: { trigger: spec.kind === "heatmap" ? "item" : "axis", confine: true, renderMode: "richText" },
    grid: { left: 8, right: 16, top: 32, bottom: 8, containLabel: true },
    animation: false,
  };
  // Multi-series legend: one scrollable row at the top with its own band in the
  // grid, so it never overlaps bars or axis labels (ECharts 6 lays out legends differently).
  const multiSeries = spec.kind !== "heatmap" && spec.series.length > 1;
  const legend = multiSeries
    ? { type: "scroll", top: 0, left: 0, right: 0, itemGap: 20, textStyle: { color: colors.muted }, pageTextStyle: { color: colors.muted } }
    : undefined;
  const legendGrid = multiSeries ? { ...base.grid, top: 40 } : base.grid;
  const axisStyle = { axisLine: { lineStyle: { color: colors.grid } }, axisLabel: { color: colors.muted }, splitLine: { lineStyle: { color: colors.grid } } };
  if (spec.kind === "heatmap") {
    const max = Math.max(1, ...spec.data.cells.map((cell) => cell.value));
    return {
      ...base,
      grid: { ...base.grid, bottom: 48 },
      xAxis: { type: "category", data: spec.data.xLabels, ...axisStyle, splitArea: { show: false } },
      yAxis: { type: "category", data: spec.data.yLabels, inverse: true, ...axisStyle },
      visualMap: { min: 0, max, calculable: false, orient: "horizontal", left: "center", bottom: 0, inRange: { color: [colors.surface, colors.accent] }, textStyle: { color: colors.muted } },
      series: [{ type: "heatmap", data: spec.data.cells.map((cell) => [cell.x, cell.y, cell.value]) }],
    };
  }
  if (spec.kind === "bar") {
    const categories = spec.series[0]?.points.map((point) => point.x) ?? [];
    const category = { type: "category", data: categories, ...axisStyle };
    const value = { type: "value", ...axisStyle };
    return {
      ...base,
      legend,
      grid: legendGrid,
      xAxis: spec.horizontal ? value : category,
      yAxis: spec.horizontal ? category : value,
      series: spec.series.map((series) => ({ type: "bar", name: series.name, data: series.points.map((point) => point.y) })),
    };
  }
  if (spec.buckets) {
    const { labels, totals, critical, selected, bySeverity, activityTooltip } = spec.buckets;
    const palette = (bySeverity ? colors.severity : undefined) ?? colors.palette;
    // One segment per category. New activity brightens the entire segment.
    const segments = spec.series.map(({ name, points }, index) => ({
      name, color: palette[index % palette.length], counts: points.map(({ y }) => y ?? 0),
      opacity: points.map(({ highlight }) => activityTooltip && !highlight ? 0.48 : 1),
    }));
    const grid = { left: 28, right: 14, top: 17, bottom: 21, containLabel: false };
    const plotHeight = 118 - grid.top - grid.bottom;
    let maximum = Math.max(1, ...totals);
    const steps = maximum <= 6 ? 2 : 5;
    let interval: number;
    let max: number;
    let values: number[][];
    let stackHeights: number[];
    do {
      const step = Math.max(1, maximum / steps);
      const magnitude = 10 ** Math.floor(Math.log10(step));
      interval = Math.ceil([1, 2, 2.5, 5, 10].map((factor) => factor * magnitude).find((candidate) => candidate >= step)!);
      if (steps === 2) interval = Math.max(2, Math.ceil(step));
      max = interval * steps;
      // Floor small segments before stacking so they remain visible and clickable.
      const floor = 4 * max / plotHeight;
      values = segments.map(({ counts }) => counts.map((count) => count ? Math.max(count, floor) : 0));
      stackHeights = totals.map((_, index) => values.reduce((sum, series) => sum + series[index], 0));
      maximum = Math.max(...stackHeights);
    } while (maximum > max);
    return {
      ...base, color: palette, grid,
      tooltip: activityTooltip ? { ...base.tooltip, formatter: (params: unknown) => {
        const index = (Array.isArray(params) ? params[0] : params)?.dataIndex;
        if (typeof index !== "number") return "";
        const added = spec.series.reduce((sum, { points }) => sum + (points[index]?.highlight ?? 0), 0);
        const details = spec.series.flatMap(({ name, points }) => {
          const point = points[index];
          return point?.y ? [`${name} · ${activityTooltip(point.y, point.highlight ?? 0)}`] : [];
        });
        return [labels[index], activityTooltip(totals[index], added), ...details].join("\n");
      } } : base.tooltip,
      legend: { show: false },
      xAxis: { type: "category", data: labels, ...axisStyle, triggerEvent: true,
        axisLabel: { color: colors.subtle ?? colors.muted, fontSize: 10.5, fontFamily: "Consolas, monospace", hideOverlap: true,
          ...(labels.length === 24 ? { interval: (index: number) => index % 2 === 1 } : {}) } },
      yAxis: { type: "value", ...axisStyle, min: 0, max, interval,
        splitLine: { lineStyle: { color: colors.grid, type: "dashed" } },
        axisLabel: { color: colors.subtle ?? colors.muted, fontSize: 10.5, fontFamily: "Consolas, monospace", showMinLabel: steps === 2, lineHeight: 16 } },
      series: [...segments.map(({ name, color, opacity, counts }, seriesIndex) => ({
        type: "bar", name, stack: "total", barWidth: "62%", barMaxWidth: 32, barMinHeight: 4,
        itemStyle: { color, borderRadius: 1.5 },
        data: counts.map((count, index) => count ? { value: values[seriesIndex][index],
          tooltip: { valueFormatter: () => formatNumber(count) },
          itemStyle: { opacity: opacity[index] * (selected >= 0 && index !== selected ? colors.bucketDimOpacity ?? 1 : 1),
            ...(index === selected ? { borderColor: colors.text, borderWidth: 1 } : {}) },
        } : null),
      })), {
        type: "scatter", z: 5, symbolSize: 1, itemStyle: { color: "transparent" }, tooltip: { show: false },
        label: { show: true, position: "top", color: colors.muted, distance: 2, fontSize: 10.5, fontFamily: "Consolas, monospace",
          rich: { critical: { color: colors.criticalText ?? colors.severity?.[0] ?? colors.danger }, selected: { color: colors.accent, fontWeight: "bold" } },
          formatter: ({ dataIndex }: { dataIndex: number }) => {
            if (!totals[dataIndex]) return "";
            const total = formatNumber(totals[dataIndex]);
            const count = critical[dataIndex];
            return (dataIndex === selected ? `{selected|${total}}` : total) + (count ? ` {critical|■}` : "");
          },
        },
        labelLayout: { hideOverlap: true },
        data: stackHeights,
      }],
    };
  }
  // Calendar days (no time part): one bar per day, labelled by locale; a second
  // series with another magnitude gets its own right-hand axis.
  const bucketColors = spec.bucket ? { color: [colors.palette[0] ?? colors.accent, colors.palette[3] ?? colors.muted] } : {};
  const bucketAxis = spec.bucket ? { splitNumber: 2, minInterval: 1, axisLabel: { ...axisStyle.axisLabel, formatter: spec.formatAxis } } : {};
  const bucketLabel = spec.bucket ? { ...axisStyle.axisLabel, hideOverlap: true } : axisStyle.axisLabel;
  const days = spec.series[0]?.points.map((point) => point.x) ?? [];
  if (days.length && days.every((x) => /^\d{4}-\d{2}-\d{2}$/.test(x))) {
    const dual = spec.series.length === 2 && !spec.stacked && !spec.series.some((series) => series.style);
    const valueAxis = { type: "value", ...axisStyle, ...bucketAxis, ...(spec.unit ? { name: spec.unit, minInterval: 1, nameTextStyle: { color: colors.muted, align: "left" } } : {}) };
    return {
      ...base,
      ...bucketColors,
      legend: legend && spec.unit ? { ...legend, data: spec.series.map(({ name, style }) => ({
        name, icon: style === "bar" ? "roundRect" : "path://M0 5h24v2H0z",
      })) } : legend,
      grid: spec.unit ? { ...legendGrid, top: legendGrid.top + 16 } : legendGrid,
      xAxis: { type: "category", data: days.map((day) => sharedDateTime(day, "UTC", { withTime: false, withYear: false })), ...axisStyle, axisLabel: bucketLabel },
      yAxis: dual ? [valueAxis, { type: "value", ...axisStyle, splitLine: { show: false } }] : valueAxis,
      series: spec.series.map((series, index) => ({
        type: series.style ? series.style === "bar" ? "bar" : "line" : dual && index === 1 ? "line" : "bar",
        lineStyle: series.style === "dashed" ? { type: "dashed" } : undefined, name: series.name, yAxisIndex: dual ? index : 0,
        stack: spec.stacked ? "total" : undefined, showSymbol: false,
        data: series.points.map((point) => point.y),
      })),
    };
  }
  const bucketZone = timeZone && isValidTimeZone(timeZone) ? timeZone : "browser";
  return {
    ...base,
    ...bucketColors,
    legend,
    grid: legendGrid,
    xAxis: { type: "time", ...axisStyle, min: spec.range?.[0], max: spec.range?.[1],
      axisPointer: { label: { formatter: ({ value }: { value: string | number }) => formatDateTime(new Date(value), true, timeZone) } },
      axisLabel: { ...bucketLabel, formatter: (value: number) => spec.bucket === "hour"
        ? formatClockWithOffset(new Date(value), bucketZone).time : formatDateTime(new Date(value), true, timeZone) } },
    yAxis: { type: "value", ...axisStyle, min: spec.valueRange?.[0] ?? (spec.range ? 0 : undefined), max: spec.valueRange?.[1], minInterval: spec.range ? 1 : undefined, ...bucketAxis },
    series: [...spec.series.map((series) => ({
      type: series.style === "bar" || (!series.style && spec.bars) ? "bar" : "line", name: series.name, showSymbol: spec.showPoints ?? false, stack: spec.stacked ? "total" : undefined,
      ...(emptyValue === undefined ? {} : {
        encode: { tooltip: [1] },
        tooltip: { valueFormatter: (value: unknown) => typeof value === "number" && Number.isFinite(value) ? formatNumber(value) : emptyValue },
      }),
      areaStyle: spec.stacked && !spec.bars ? { opacity: 0.2 } : undefined,
      itemStyle: series.style === "bar" ? { color: colors.muted, opacity: 0.55 }
        : series.style ? { color: series.style === "line" ? colors.text : colors.muted } : undefined,
      lineStyle: series.style === "dashed" ? { type: "dashed", color: colors.muted, width: 2 }
        : series.style === "line" ? { color: colors.text, width: 2 } : undefined,
      data: series.points.map((point) => [point.x, point.y]),
    })), ...(spec.markers?.length ? [{
      type: "scatter", z: 5, symbolSize: 10, symbolOffset: [0, -7], tooltip: { trigger: "item", formatter: "{b}" },
      data: spec.markers.map((marker) => ({ name: marker.label, value: [marker.at, 0], symbol: markerSymbols[marker.severity],
        itemStyle: { color: marker.severity === "critical" || marker.severity === "high" ? colors.danger : marker.severity === "medium" ? colors.warning : colors.muted } })),
    }] : [])],
  };
}

function currentColors() {
  return {
    text: token("--sli-text", "#10213d"),
    muted: token("--sli-text-muted", "#5d6d84"),
    subtle: token("--sli-text-subtle", "#64748b"),
    criticalText: token("--sli-severity-critical-text", "#ff6b8b"),
    grid: token("--sli-chart-grid", "#e3e9f2"),
    accent: token("--sli-accent", "#0868e8"),
    surface: token("--sli-surface-2", "#f7f9fc"),
    danger: token("--sli-danger", "#b42318"),
    warning: token("--sli-warning", "#9a5b00"),
    severity: ["critical", "high", "medium", "low"].map((severity) => token(`--sli-severity-${severity}`, "#555c68")),
    palette: [1, 2, 3, 4, 5, 6, 7, 8].map((index) => token(`--sli-chart-${index}`, "#0868e8")),
  };
}

/** The only chart entry point for reports (ADR 0013). */
export function Chart({ title, spec, height = 280, emptyValue, onBucketClick }: {
  title: string; spec: ChartSpec; height?: number | string; emptyValue?: string; onBucketClick?: (index: number) => void;
}) {
  const { timeZone } = useTimeZone();
  const host = useRef<HTMLDivElement | null>(null);
  const select = useRef(onBucketClick);
  select.current = onBucketClick;
  const empty = useMemo(() => chartIsEmpty(spec), [spec]);

  useEffect(() => {
    if (empty || !host.current) return;
    const element = host.current;
    const instance = echarts.init(element, undefined, { renderer: "svg" });
    const render = () => {
      const colors = currentColors();
      const bucketChart = spec.kind === "timeseries" && spec.buckets;
      if (bucketChart) colors.palette = [1, 2, 3, 4, 5, 6].map(index => getComputedStyle(element).getPropertyValue("--sli-kind-" + index).trim() || colors.muted);
      const bucketDimOpacity = bucketChart
        ? parseFloat(getComputedStyle(element).getPropertyValue("--sli-trend-dim-opacity")) : NaN;
      instance.setOption(buildChartOption(spec, { ...colors, bucketDimOpacity: Number.isFinite(bucketDimOpacity) ? bucketDimOpacity : undefined },
        timeZone, emptyValue), true);
    };
    render();
    if (spec.kind === "timeseries" && spec.buckets) instance.getZr().on("click", ({ offsetX, offsetY }) => {
      const point = [offsetX, offsetY];
      if (!instance.containPixel({ gridIndex: 0 }, point)) return;
      const [index] = instance.convertFromPixel({ gridIndex: 0 }, point) as number[];
      if (Number.isInteger(index) && index >= 0 && index < spec.buckets!.labels.length) select.current?.(index);
    });
    const fit = () => instance.resize();
    const resize = new ResizeObserver(fit);
    resize.observe(host.current);
    window.addEventListener("resize", fit);
    const scheme = window.matchMedia?.("(prefers-color-scheme: dark)");
    scheme?.addEventListener?.("change", render);
    const themeObserver = new MutationObserver(render);
    themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => { window.removeEventListener("resize", fit); resize.disconnect(); themeObserver.disconnect(); scheme?.removeEventListener?.("change", render); instance.dispose(); };
  }, [spec, empty, timeZone, emptyValue]);

  return <figure className="sli-ds-chart" data-buckets={spec.kind === "timeseries" && Boolean(spec.buckets) || undefined}>
    <figcaption className={onBucketClick ? "sli-ds-sr-only" : undefined}>{title}</figcaption>
    {empty
      ? <div className="sli-ds-chart__empty" role="status">{emptyValue ?? t("chart.empty")}</div>
      : <div ref={host} className="sli-ds-chart__canvas" style={{ height }} role="img" aria-label={t("chart.label", { title })}/>}
  </figure>;
}

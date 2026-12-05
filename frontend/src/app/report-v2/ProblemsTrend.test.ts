import { expect, it } from "vitest";
import { buildChartOption } from "../../design-system/Chart";

it.each([7, 42, 98, 120])("spaces the axis evenly above a largest bucket of %i", (maximum) => {
  for (const bySeverity of [true, false]) {
    const option = buildChartOption({
      kind: "timeseries", stacked: true, bars: true,
      buckets: { labels: ["04 Nov"], totals: [maximum], critical: [0], selected: -1, bySeverity },
      series: [{ name: "Problems", points: [{ x: "2026-11-04", y: maximum }] }],
    }, { text: "#000", muted: "#555", grid: "#ccc", palette: ["#c01650"], accent: "#00f", surface: "#fff" });
    const { min, max, interval, axisLabel } = option.yAxis as {
      min: number; max: number; interval: number; axisLabel: { showMinLabel?: boolean; lineHeight: number };
    };
    const { top, bottom } = option.grid as { top: number; bottom: number };
    const steps = (max - min) / interval;
    expect(max).toBeGreaterThanOrEqual(maximum);
    if (maximum === 42) expect(max).toBe(50);
    expect(Number.isInteger(steps)).toBe(true);
    const labels = steps + (axisLabel.showMinLabel === false ? 0 : 1);
    expect(labels).toBeGreaterThanOrEqual(4);
    expect(labels).toBeLessThanOrEqual(5);
    expect((140 - top - bottom) / steps).toBeGreaterThanOrEqual(axisLabel.lineHeight);
  }
});

it("keeps empty segments invisible and draws non-empty segments at least four pixels tall", () => {
  const option = buildChartOption({
    kind: "timeseries", stacked: true, bars: true,
    buckets: { labels: ["02 Dec", "03 Dec"], totals: [41, 0], critical: [1, 0], selected: 0 },
    series: [
      { name: "Critical", points: [{ x: "2026-12-02", y: 1 }, { x: "2026-12-03", y: 0 }] },
      { name: "High", points: [{ x: "2026-12-02", y: 40 }, { x: "2026-12-03", y: 0 }] },
    ],
  }, { text: "#000", muted: "#555", grid: "#ccc", palette: ["#c01650", "#f08a24"], accent: "#00f", surface: "#fff" });
  const series = option.series as { data: { value: number; tooltip?: { valueFormatter: () => string } }[] }[];
  expect(series[0]).toMatchObject({ barMinHeight: 4, stack: "total", data: [{ value: expect.any(Number) }, null] });
  expect(series[0].data[0].value).toBeGreaterThan(1);
  expect(series[0].data[0].tooltip?.valueFormatter()).toBe("1");
  expect(series[1].data[0].value).toBe(40);
  expect(option.xAxis).toMatchObject({ data: ["02 Dec", "03 Dec"] });
});

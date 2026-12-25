// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, expect, it, vi } from "vitest";
import { localeRuntime, setLocale } from "../../i18n";
import { en } from "../../i18n/en";
import { ru } from "../../i18n/ru";
import { formatNumber } from "../../shared/format";
import { buildChartOption, type ChartSpec } from "../../design-system/Chart";
import { ProblemsTrend } from "./ProblemsTrend";

const accessMock = vi.hoisted(() => ({ platform_owner: true, capabilities: ["access.manage"] }));
const setupMock = vi.hoisted(() => ({ data: undefined as unknown, isError: false }));
vi.mock("../App", () => ({ useEffectiveAccess: () => accessMock }));
vi.mock("../admin/agent-state", async (orig) => ({
  ...await orig<typeof import("../admin/agent-state")>(),
  useAgentSetup: () => setupMock,
}));

const chart = vi.hoisted(() => vi.fn());
vi.mock("../../design-system/Chart", async (importOriginal) => ({
  ...await importOriginal<typeof import("../../design-system/Chart")>(),
  Chart: ({ title, spec }: { title: string; spec: ChartSpec }) => { chart(spec); return <div role="img" aria-label={title}/>; },
}));

afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); });

it.each([
  ["hour", "Активные проблемы по часам"],
  ["day", "Активные проблемы по дням"],
] as const)("titles the chart using %s buckets", (bucket, title) => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
  const counts = { critical: 0, high: 1, medium: 0, low: 0 };
  const from = "2026-11-21T00:00:00Z";
  render(<ProblemsTrend data={{ bucket, from, to: "2026-11-22T00:00:00Z",
    kinds: [], open_by_severity: counts, items: [{ at: from, kinds: {}, new_by_severity: counts, new_by_kind: {}, ...counts }],
  }} zone="UTC" hidden={false} onBucket={() => {}} selected={-1}
    severity="" onSeverity={() => {}} failed={false} retry={() => {}}/>);
  expect(screen.getByRole("heading", { name: title })).toBeTruthy();
  expect(screen.getByRole("img", { name: title })).toBeTruthy();
});

it("uses a pale tone for ongoing problems and shows total and new counts in both modes", () => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
  const counts = { critical: 0, high: 3, medium: 0, low: 0 };
  const from = "2026-11-21T00:00:00Z";
  render(<ProblemsTrend data={{ bucket: "hour", from, to: "2026-11-21T02:00:00Z",
    kinds: [{ key: "kind1", label: "Перебор паролей" }], open_by_severity: counts,
    items: [{ at: from, kinds: { kind1: 3 }, new_by_severity: { ...counts, high: 1 }, new_by_kind: { kind1: 1 }, ...counts },
      { at: "2026-11-21T01:00:00Z", kinds: { kind1: 3 }, new_by_severity: { ...counts, high: 0 }, new_by_kind: {}, ...counts }],
  }} zone="UTC" hidden={false} onBucket={() => {}} selected={-1}
    severity="" onSeverity={() => {}} failed={false} retry={() => {}}/>);

  const colors = { text: "#000", muted: "#555", grid: "#ccc", palette: ["#123", "#456"], accent: "#00f", surface: "#fff" };
  for (const name of ["Высокая", "Перебор паролей"]) {
    if (name === "Перебор паролей") fireEvent.click(screen.getByRole("button", { name: "По виду" }));
    const option = buildChartOption(chart.mock.lastCall![0], colors);
    const series = option.series as { name: string; itemStyle: { color: string }; data: ({ itemStyle: { opacity: number } } | null)[] }[];
    const segment = series.find(item => item.name === name)!;
    expect(segment.data[0]!.itemStyle.opacity).toBeGreaterThan(segment.data[1]!.itemStyle.opacity);
    const { formatter } = option.tooltip as { formatter: (params: { dataIndex: number }[]) => string };
    const tooltip = formatter([{ dataIndex: 0 }]);
    expect(tooltip).toContain("Активных 3, из них новых 1");
    expect(tooltip).toContain(`${name} · Активных 3, из них новых 1`);
    expect(formatter([{ dataIndex: 1 }])).toContain(`${name} · Активных 3, из них новых 0`);
  }
});

it("shows only controller and lag columns without empty rate or issues placeholders", () => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
  const counts = { critical: 0, high: 1, medium: 0, low: 0 };
  const from = "2026-11-21T00:00:00Z";
  render(<QueryClientProvider client={new QueryClient()}><ProblemsTrend data={{ bucket: "hour", from, to: "2026-11-21T02:00:00Z",
    kinds: [], open_by_severity: counts,
    items: [{ at: from, kinds: {}, new_by_severity: counts, new_by_kind: {}, ...counts }],
  }} zone="UTC" hidden={false} onBucket={() => {}} selected={-1}
    severity="" onSeverity={() => {}} failed={false} retry={() => {}}/></QueryClientProvider>);
  fireEvent.click(screen.getByRole("button", { name: "Контроллеры" }));
  const headers = screen.getAllByRole("columnheader").map((el) => el.textContent);
  expect(headers).toHaveLength(2);
});

it("removes unused problems.trend.rate and problems.trend.issues dictionary keys", () => {
  expect("problems.trend.rate" in ru).toBe(false);
  expect("problems.trend.issues" in ru).toBe(false);
  expect("problems.trend.rate" in en).toBe(false);
  expect("problems.trend.issues" in en).toBe(false);
});

it("computes controller packet age from setup checked_at_utc under opposite browser clocks", () => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
  const counts = { critical: 0, high: 1, medium: 0, low: 0 };
  const from = "2026-11-21T00:00:00Z";
  setupMock.data = {
    agent_collection: {
      state: "current",
      checked_at_utc: "2026-12-23T08:19:00Z",
      active_agents: 1,
      current_agents: 1,
      completeness: { state: "not_assessed" },
      items: [{
        id: "dc-1", host_id: "host-dc-1", name: "DC-01", domains: [], state: "current",
        connection: "online", last_seen: "2026-12-23T08:19:00Z", last_packet_at: "2026-12-23T08:18:40Z",
        policy_revision: 1, applied_policy_revision: 1, collection_interval_seconds: 60,
        modules: [{ module_id: "sli.windows.ad-dc", state: "ok", channels: [] }],
      }],
    },
  };
  vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-12-23T08:09:00Z"));
  const { rerender } = render(<QueryClientProvider client={new QueryClient()}>
    <ProblemsTrend data={{ bucket: "hour", from, to: "2026-11-21T01:00:00Z",
      kinds: [], open_by_severity: counts, items: [{ at: from, kinds: {}, new_by_severity: counts, new_by_kind: {}, ...counts }],
    }} zone="UTC" hidden={false} onBucket={() => {}} selected={-1}
      severity="" onSeverity={() => {}} failed={false} retry={() => {}}/>
  </QueryClientProvider>);
  fireEvent.click(screen.getByRole("button", { name: "Контроллеры" }));
  expect(screen.getByText("DC-01").closest("tr")!.textContent).toContain("20");

  setupMock.data = {
    agent_collection: {
      ...(setupMock.data as { agent_collection: Record<string, unknown> }).agent_collection,
      checked_at_utc: undefined,
    },
  };
  vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-12-23T08:19:00Z"));
  rerender(<QueryClientProvider client={new QueryClient()}>
    <ProblemsTrend data={{ bucket: "hour", from, to: "2026-11-21T01:00:00Z",
      kinds: [], open_by_severity: counts, items: [{ at: from, kinds: {}, new_by_severity: counts, new_by_kind: {}, ...counts }],
    }} zone="UTC" hidden={false} onBucket={() => {}} selected={-1}
      severity="" onSeverity={() => {}} failed={false} retry={() => {}}/>
  </QueryClientProvider>);
  expect(screen.getByText("DC-01").closest("tr")!.textContent).toContain("—");
});

it.each(["ru", "en"] as const)("pluralizes event counts for top objects in %s", (locale) => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  const counts = { critical: 0, high: 1, medium: 0, low: 0 };
  const from = "2026-11-21T00:00:00Z";
  const top_objects = [
    { name: "obj-1", events: 1, count: 1, severity: "high" as const },
    { name: "obj-2", events: 2, count: 1, severity: "high" as const },
    { name: "obj-5", events: 5, count: 1, severity: "high" as const },
    { name: "obj-many", events: 221381, count: 1, severity: "high" as const },
  ];
  render(<ProblemsTrend data={{ bucket: "hour", from, to: "2026-11-21T01:00:00Z",
    kinds: [], open_by_severity: counts, top_objects,
    items: [{ at: from, kinds: {}, new_by_severity: counts, new_by_kind: {}, ...counts }],
  }} zone="UTC" hidden={false} onBucket={() => {}} selected={-1}
    severity="" onSeverity={() => {}} failed={false} retry={() => {}}/>);

  const sub = (name: string) => screen.getByRole("button", { name: new RegExp(name) }).querySelector(".sli-ds-top-row__sub")!.textContent!;
  if (locale === "ru") {
    expect(sub("obj-1")).toContain(`${formatNumber(1)} событие`);
    expect(sub("obj-2")).toContain(`${formatNumber(2)} события`);
    expect(sub("obj-5")).toContain(`${formatNumber(5)} событий`);
    expect(sub("obj-many")).toContain(`${formatNumber(221381)} событие`);
  } else {
    expect(sub("obj-1")).toContain(`${formatNumber(1)} event`);
    expect(sub("obj-1")).not.toContain("events");
    expect(sub("obj-2")).toContain(`${formatNumber(2)} events`);
    expect(sub("obj-5")).toContain(`${formatNumber(5)} events`);
    expect(sub("obj-many")).toContain(`${formatNumber(221381)} events`);
  }
});

it("fills severity bars relative to the highest open count", () => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
  const from = "2026-11-21T00:00:00Z";
  const open_by_severity = { critical: 2, high: 9, medium: 0, low: 1 };
  const { container } = render(<ProblemsTrend data={{ bucket: "hour", from, to: "2026-11-21T01:00:00Z",
    kinds: [], open_by_severity,
    items: [{ at: from, kinds: {}, new_by_severity: open_by_severity, new_by_kind: {}, ...open_by_severity }],
  }} zone="UTC" hidden={false} onBucket={() => {}} selected={-1}
    severity="" onSeverity={() => {}} failed={false} retry={() => {}}/>);

  const barWidth = (sev: string) => {
    const fill = container.querySelector<HTMLElement>(`.sli-ds-sev-row[data-sev="${sev}"] .sli-ds-sev-row__bar-track > span`);
    return fill ? parseFloat(fill.style.width) : NaN;
  };
  expect(barWidth("high")).toBe(100);
  expect(barWidth("medium")).toBe(0);
  expect(barWidth("critical")).toBeGreaterThan(barWidth("low"));
});

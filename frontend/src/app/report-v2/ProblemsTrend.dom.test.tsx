// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { localeRuntime, setLocale } from "../../i18n";
import { ProblemsTrend } from "./ProblemsTrend";

vi.mock("../../design-system/Chart", () => ({
  Chart: ({ title }: { title: string }) => <div role="img" aria-label={title}/>,
}));

afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); });

it.each([
  ["hour", "Новые проблемы по часам"],
  ["day", "Новые проблемы по дням"],
] as const)("titles the chart using %s buckets", (bucket, title) => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
  const counts = { critical: 0, high: 1, medium: 0, low: 0 };
  const from = "2026-11-21T00:00:00Z";
  render(<ProblemsTrend data={{ bucket, from, to: "2026-11-22T00:00:00Z",
    kinds: [], open_by_severity: counts, items: [{ at: from, kinds: {}, ...counts }],
  }} zone="UTC" hidden={false} toggle={() => {}} onBucket={() => {}} selected={-1}
    severity="" onSeverity={() => {}} failed={false} retry={() => {}}/>);
  expect(screen.getByRole("heading", { name: title })).toBeTruthy();
  expect(screen.getByRole("img", { name: title })).toBeTruthy();
});

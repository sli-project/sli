// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { localeRuntime, setLocale, t } from "../../i18n";
import { ProjectReadinessPage } from "./readiness";

vi.mock("../App", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../App")>()),
  useEffectiveAccess: () => ({ reports: [{ report_key: "operations.readiness", allowed: true }] }),
  useTimeZone: () => ({ timeZone: "UTC" }),
}));

afterEach(() => { cleanup(); window.history.replaceState({}, "", "/"); });

it.each(["ru", "en"] as const)("keeps the archive action and omits duplicate agent and worker summaries in %s", (locale) => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  try {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
    client.setQueryData(["v4", "operations", "readiness"], {
      postgres: { available: true }, storage: {}, workers: { items: [{ state: "active" }] },
      archive: { status: "invalid_root" },
      agent_collection: { state: "error", active_agents: 1, current_agents: 0, items: [{ name: "fixture-host", domains: ["example.test"] }] },
    });
    const { container } = render(<QueryClientProvider client={client}><ProjectReadinessPage/></QueryClientProvider>);
    expect(screen.getByRole("heading", { name: t("operations.readiness.title"), level: 1 })).toBeTruthy();
    expect(screen.getAllByRole("row")).toHaveLength(2);
    expect(container.textContent).not.toContain("fixture-host");
    expect(screen.getByText(t("operations.readiness.archive.correctRoot"))).toBeTruthy();
    expect(screen.getByRole("row", { name: new RegExp(t("operations.readiness.archive.name")) }).textContent)
      .toContain(t("operations.readiness.archive.invalidRoot"));
    if (locale === "en") expect(container.textContent).not.toMatch(/[А-Яа-яЁё]/);
  } finally { cleanup(); setLocale("ru"); vi.restoreAllMocks(); }
});

it.each([
  ["not_initialized", "operations.readiness.archive.notInitialized"],
  ["sample_verified", "operations.readiness.archive.sampleVerified"],
  ["unverified", "operations.readiness.archive.metadataOnly"],
] as const)("distinguishes archive evidence for %s", (status, message) => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  client.setQueryData(["v4", "operations", "readiness"], {
    postgres: { available: true }, storage: {}, archive: { status, volume_bound: false },
  });
  render(<QueryClientProvider client={client}><ProjectReadinessPage/></QueryClientProvider>);
  expect(screen.getByText(t(message))).toBeTruthy();
  expect(screen.queryByText(t("operations.readiness.archive.unavailable"))).toBeNull();
  expect(screen.queryByText(t("operations.readiness.archive.correctRoot"))).toBeNull();
});

it.each([
  ["not_initialized", "operations.readiness.archive.boundEmpty"],
  ["sample_verified", "operations.readiness.archive.boundSample"],
  ["unverified", "operations.readiness.archive.boundMetadata"],
  ["volume_unavailable", "operations.readiness.archive.volumeFailed"],
] as const)("distinguishes a configured archive volume for %s", (status, message) => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  client.setQueryData(["v4", "operations", "readiness"], {
    postgres: { available: true }, storage: {}, archive: {
      status, volume_bound: status !== "volume_unavailable", read_only: status === "sample_verified",
    },
  });
  render(<QueryClientProvider client={client}><ProjectReadinessPage/></QueryClientProvider>);
  expect(screen.getByText(t(message))).toBeTruthy();
  expect(screen.queryByText(t("operations.readiness.archive.notInitialized"))).toBeNull();
  expect(screen.queryByText(t("operations.readiness.archive.sampleVerified"))).toBeNull();
  expect(screen.queryByText(t("operations.readiness.archive.metadataOnly"))).toBeNull();
  expect(Boolean(screen.queryByText(t("operations.readiness.archive.readOnly")))).toBe(status === "sample_verified");
});

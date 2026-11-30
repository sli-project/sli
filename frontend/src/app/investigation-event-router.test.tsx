// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRootRoute, createRoute, createRouter, RouterProvider } from "@tanstack/react-router";
import { expect, it, vi } from "vitest";
import { EventCardPage } from "./event-card";
import { t } from "../i18n";
import { InvestigationCasePage } from "./case-page";

it("returns from a contextual case URL to the exact originating report", async () => {
  const caseId = 71;
  const report = "/app/security-events-report?tab=events&domain_id=7&time_from=2026-09-11T10%3A20%3A30.123456Z&time_to=2026-09-11T11%3A20%3A30.987654Z&timezone=Asia%2FBangkok&target=S-1-5-21-100000001-200000002-300000003-1001";
  const casePath = `/app/investigations/${caseId}?${new URLSearchParams({ event_db_id: "517548", return_to: report })}`;

  const client = new QueryClient({ defaultOptions: { queries: { retry: false, retryOnMount: false, staleTime: Infinity } } });
  client.setQueryData(["bootstrap"], { effective_role: "viewer" });
  client.setQueryData(["investigation-case", String(caseId), 517548, undefined, undefined], { id: caseId, title: "Case", status: "open", owner: null, created_at: "2026-09-11T10:30:00Z", created_by: "analyst", events: [], notes: [], audit: [] });
  const root = createRootRoute();
  const cases = createRoute({ getParentRoute: () => root, path: "/investigations/$investigationId", component: InvestigationCasePage });
  const investigations = createRoute({ getParentRoute: () => root, path: "/investigations", component: () => null });
  const router = createRouter({ isServer: true, routeTree: root.addChildren([cases, investigations]), basepath: "/app", history: createMemoryHistory({ initialEntries: [casePath] }) });
  await router.load();
  const caseHtml = renderToStaticMarkup(<QueryClientProvider client={client}><RouterProvider router={router} /></QueryClientProvider>);
  const reportHref = caseHtml.match(/href="([^"]+)"[^>]*>Вернуться к исходному отчёту/)?.[1];
  expect(reportHref?.replaceAll("&amp;", "&")).toBe(report);
});

it("event detail Link keeps the exact numeric evidence ID unquoted", async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  client.setQueryData(["bootstrap"], { effective_role: "viewer" });
  client.setQueryData(["event", "542920"], { item: {
    event_db_id: 542920, event_id: 4624, time_created_utc: "2026-09-10T12:00:00Z",
    subject: "—", target: null, server: null, source: null, provider_name: null,
    event_record_id: null, event_data: {}, message_text: null,
    semantics: { title: "Успешный вход", final_risk: "low", risk: "Низкий", assessment_confidence: "unknown", summary: "Наблюдение входа.", facts: [], checks: [], known: true, classification_origin: "catalog_base", card_completeness: "not_applicable" },
  } });
  client.setQueryData(["event-relations", "542920"], { items: [{ related_event_db_id: 542921, related_event_id: 4624, related_time_utc: "2026-09-10T12:00:01Z", confidence: 1, relation_origin: "stored", reason: "Сохранённая связь." }] });
  const path = "/app/events/542920?entity_id=5632&scope=important&time_from=2026-09-10T12%3A00%3A00.123001Z&time_to=2026-09-10T12%3A00%3A00.123999Z&timezone=Asia%2FNovosibirsk";
  const root = createRootRoute();
  const event = createRoute({ getParentRoute: () => root, path: "/events/$eventId", component: EventCardPage });
  const router = createRouter({ routeTree: root.addChildren([event]), basepath: "/app",
    history: createMemoryHistory({ initialEntries: [path] }) });
  const original = window.location.href;
  const scrollTo = vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
  window.history.replaceState(null, "", path);
  try {
    await router.load();
    render(<QueryClientProvider client={client}><RouterProvider router={router} /></QueryClientProvider>);
    const context = await screen.findByRole<HTMLAnchorElement>("link", { name: t("events.card.actionOpenContext") });
    const journalUrl = new URL(context.href);
    expect(journalUrl.pathname).toBe("/app/report/events.journal");
    expect(Object.fromEntries(journalUrl.searchParams)).toEqual({
      period: "custom", from: "2026-09-10T11:50:00.000Z", to: "2026-09-10T12:10:00.000Z",
      tz: "Asia/Novosibirsk", view: "all", collapse: "off", hide_open_problem_evidence: "off", event_context: "1",
    });

    fireEvent.click(screen.getByRole("tab", { name: t("events.card.tabRelated") }));
    const related = await screen.findByRole<HTMLAnchorElement>("link", { name: `${t("reports.v2.events.journal.event_id")} 4624` });
    const relatedUrl = new URL(related.href);
    expect(relatedUrl.pathname).toBe("/app/events/542921");
    expect(Object.fromEntries(relatedUrl.searchParams)).toEqual({
      event_db_id: "542921", entity_id: "5632", scope: "important",
      time_from: "2026-09-10T12:00:00.123001Z", time_to: "2026-09-10T12:00:00.123999Z", timezone: "Asia/Novosibirsk",
    });
  } finally {
    cleanup();
    client.clear();
    scrollTo.mockRestore();
    window.history.replaceState(null, "", original);
  }
});

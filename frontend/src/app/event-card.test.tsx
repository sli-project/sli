// @vitest-environment jsdom
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRootRoute, createRoute, createRouter, RouterProvider } from "@tanstack/react-router";
import { cleanup, fireEvent, render as renderDom, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";

import { localeRuntime, setLocale, t } from "../i18n";
import { api, type EventDetail } from "../api/client";
import { EventCardPage, RawSections } from "./event-card";
import { earlierEventParams } from "./report-v2/journal";

const EVENT_PATH = "/app/events/517548?time_from=2026-09-10T00%3A00%3A00Z&time_to=2026-09-11T00%3A00%3A00Z&timezone=UTC";

async function render(options: { role?: string; relations?: unknown; entities?: unknown; semantics?: Record<string, unknown>; sourceState?: EventDetail["source_payload_state"]; returnTo?: string; item?: Partial<EventDetail>; earlierUnavailable?: boolean; earlierItems?: Record<string, unknown>[] } = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  client.setQueryData(["bootstrap"], { effective_role: options.role ?? "viewer" });
  const fromJournal = options.returnTo?.startsWith("/app/report/events.journal?");
  client.setQueryData(fromJournal ? ["event", "517548", "journal"] : ["event", "517548"], { item: {
    event_db_id: 517548, event_id: 4722, time_created_utc: "2026-09-10T12:00:00Z", subject: "admin", target: "S-1-5-21-affected",
    server: "dc01.example.test", source: null, provider_name: null, event_record_id: null, event_data: { TargetUserName: "analyst" }, message_text: null,
    semantics: options.semantics ?? { title: "Изменение учётной записи", final_risk: "low", risk: "Низкий", assessment_confidence: "unknown", summary: "Наблюдение.", facts: [["Что изменилось", "Пароль"]], checks: [], known: true, classification_origin: "catalog_base", card_completeness: "not_applicable" },
    source_payload_state: options.sourceState,
    ...(fromJournal ? { level: 0, event_record_id: 21354, journal_finding_id: 42 } : {}),
    ...options.item,
  } });
  if (options.relations !== null) client.setQueryData(["event-relations", "517548"], options.relations ?? { items: [] });
  if (options.earlierUnavailable || options.earlierItems) {
    const source = new URL(options.returnTo ?? "/app/report/events.journal", "http://localhost");
    const prior = earlierEventParams("517548", options.item?.time_created_utc ?? "2026-09-10T12:00:00Z", source.searchParams, "UTC");
    client.setQueryData(["journal", "before", prior?.toString()], {
      state: options.earlierUnavailable ? "error" : "available", items: options.earlierItems ?? [],
    });
  }
  client.setQueryData(["event-entities", "517548"], options.entities ?? { items: [] });
  client.setQueryData(["semantic-event-actions", "event_db_id=517548&time_from=2026-09-10T00%3A00%3A00Z&time_to=2026-09-11T00%3A00%3A00Z&timezone=UTC"], {
    state: "available", items: [{ canonical_action_id: "synthetic-action", status: "observed" }], limits: { synthetic_limit: 50 },
  });
  client.setQueryData(["semantic-event-scenarios", "event_db_id=517548&time_from=2026-09-10T00%3A00%3A00Z&time_to=2026-09-11T00%3A00%3A00Z&timezone=UTC"], { state: "empty", items: [] });
  const root = createRootRoute();
  const route = createRoute({ getParentRoute: () => root, path: "/events/$eventId", component: EventCardPage });
  const investigations = createRoute({ getParentRoute: () => root, path: "/investigations", component: () => null });
  const eventPath = options.returnTo ? `${EVENT_PATH}&${new URLSearchParams({ return_to: options.returnTo })}` : EVENT_PATH;
  const router = createRouter({ isServer: true, routeTree: root.addChildren([route, investigations]), basepath: "/app", history: createMemoryHistory({ initialEntries: [eventPath] }) });
  const search = eventPath.slice(eventPath.indexOf("?"));
  const globalScope = globalThis as unknown as { window?: { location: { href: string; search: string; pathname: string } } };
  const hadWindow = Object.hasOwn(globalScope, "window");
  const previousWindow = globalScope.window;
  globalScope.window = { location: { href: `http://localhost${eventPath}`, search, pathname: "/app/events/517548" } };
  try {
    await router.load();
    return renderToStaticMarkup(<QueryClientProvider client={client}><RouterProvider router={router}/></QueryClientProvider>);
  } finally {
    if (hadWindow) globalScope.window = previousWindow;
    else Reflect.deleteProperty(globalScope, "window");
  }
}

it("renders the exact event facts from the api response", async () => {
  const html = await render();
  expect(html).toContain("Изменение учётной записи");
  expect(html).toContain("Что изменилось");
  expect(html).toContain("Пароль");
  expect(html).toContain("dc01.example.test");
  expect(html).toContain("12:00:00");
});

it("shows the recorded source workstation in earlier events when the source address is missing", async () => {
  const html = await render({ earlierItems: [{ id: 42, title_text: "Вход", journal_workstation: "ws.example.test",
    journal_computer: "recorder.example.test", journal_account: "S-1-0-0", journal_result: "—" }] });
  const doc = new DOMParser().parseFromString(html, "text/html");
  const table = [...doc.querySelectorAll("table")].find((node) => node.textContent?.includes("Вход"));
  expect(table).toBeTruthy();
  const headers = [...table!.querySelectorAll("th")].map((cell) => cell.textContent);
  expect(headers).toContain(t("reports.v2.events.journal.address"));
  expect(headers).not.toContain(t("reports.v2.events.journal.account"));
  expect(headers).not.toContain(t("reports.v2.events.journal.result"));
  expect(table!.textContent).toContain("ws.example.test");
  expect(table!.textContent).not.toContain("recorder.example.test");
});

it("opens contextual journal rows and keeps record details out of the overview", async () => {
  const document = new DOMParser().parseFromString(await render({
    returnTo: "/app/report/events.journal?view=all&domain=1",
  }), "text/html");
  expect(document.querySelector('a[href="/app/report/security.problems?id=42"]')).toBeTruthy();
  const link = [...document.querySelectorAll("a")].find((item) => item.textContent === t("events.card.actionOpenContext"))!;
  const url = new URL(link.href, "http://localhost");
  expect(url.pathname).toBe("/app/report/events.journal");
  expect(Object.fromEntries(url.searchParams)).toMatchObject({
    period: "custom", domain: "1", from: "2026-09-10T11:50:00.000Z", to: "2026-09-10T12:10:00.000Z",
  });
  expect(document.querySelector("dl")?.textContent).not.toContain("21354");
  expect(document.body.textContent).not.toContain("DB 517548");
});

it("renders the member and group under their own labels", async () => {
  const cardFacts = { account: "Example User", group: String.raw`EXAMPLE\Operators` };
  const document = new DOMParser().parseFromString(await render({ item: {
    event_id: 4728, channel: "Security", provider_name: "Microsoft-Windows-Security-Auditing", card_facts: cardFacts,
  } }), "text/html");
  const facts = [...document.querySelectorAll("dt")];
  expect(facts.find((label) => label.textContent === t("reports.v2.events.journal.account"))?.nextElementSibling?.textContent)
    .toBe("Example User");
  expect(facts.find((label) => label.textContent === t("reports.domain_changes.group"))?.nextElementSibling?.textContent)
    .toBe(String.raw`EXAMPLE\Operators`);
});

it.each([[4728, false], [4625, true]] as const)("handles unavailable previous events on event %s", async (eventId, showFailure) => {
  const html = await render({
    earlierUnavailable: true,
    item: { event_id: eventId, channel: "Security", provider_name: "Microsoft-Windows-Security-Auditing" },
  });
  expect(html.includes(t("reports.v2.events.journal.before_failed"))).toBe(showFailure);
});

it.each(["EXAMPLE\\Аnalyst", "EXAMPLE\\u1234"])("shows the decoded sign-in target %s with origin and logon type", async (account) => {
  const html = await render({ item: {
    event_id: 4625, channel: "Security", provider_name: "Microsoft-Windows-Security-Auditing",
    subject: "S-1-0-0", target: "S-1-5-21-100000001-200000002-300000003-501",
    card_facts: { account, workstation: "WS-EXAMPLE", address: "192.0.2.10", logon_type: 10 },
  } });
  expect(html).toContain(account);
  expect(html).toContain("WS-EXAMPLE");
  expect(html).toContain("192.0.2.10");
  expect(html).toContain(t("events.card.logon.10"));
  expect(html).toContain(t("events.card.check4625"));
  expect(html).not.toMatch(/S-1-0-0|TargetUser|SubStatus|DB 517548/);
});

it.each(["ru", "en"] as const)("provides a visible return action with the exact workstation context in %s", async locale => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  const fleet = `/app/report/workstations.overview?${new URLSearchParams({ domain: "7", search: "WS-WORKSPACE-", collection: "enabled", limit: "200", cursor: "saved-page", period: "custom", from: "2026-09-10T00:00:00.123456Z", to: "2026-09-11T00:00:00.987654Z", source_instance_id: "41700000-0000-4000-8000-000000000001" })}`;
  const station = `${fleet}&${new URLSearchParams({ station: "41700000-0000-4000-8000-000000000002", station_tab: "events", event: "517548", station_return: fleet })}`;
  try {
    const document = new DOMParser().parseFromString(await render({ returnTo: station }), "text/html");
    const action = [...document.querySelectorAll<HTMLAnchorElement>(".sli-ds-header__actions a")]
      .find(link => link.textContent === t("investigations.case.return_to_source_report"));
    expect(action?.getAttribute("href")).toBe(station);
    expect(action?.closest(".sli-ds-crumbs")).toBeNull();
  } finally {
    setLocale("ru"); vi.restoreAllMocks();
  }
});

it.each(["ru", "en"] as const)("shows server-calculated watch priority in %s", async (locale) => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  try {
    const html = await render({ semantics: {
      title: "Synthetic activity", final_risk: "low", risk: "low", assessment_confidence: "low",
      facts: [], checks: [], known: true, summary: "Synthetic observation",
      watch_priority: { base_severity: "info", effective_severity: "low", reason: "watch" },
    } });
    expect(html).toContain(locale === "ru" ? "Приоритет наблюдаемой учётной записи" : "Watched account priority");
    expect(html).not.toContain(locale === "ru" ? "Уверенность не изменена" : "Confidence is unchanged");
    expect(await render()).not.toContain(locale === "ru" ? "Приоритет наблюдаемой учётной записи" : "Watched account priority");
  } finally {
    setLocale("ru"); vi.restoreAllMocks();
  }
});

it.each(["expired", "archive_unavailable"] as const)("shows one dated source-record message for %s and keeps facts and links", async (sourceState) => {
  const html = await render({ sourceState, relations: { items: [{
    relation_type: "computed_correlation", related_event_id: 4624, related_event_db_id: 2, confidence: 0.8,
  }] } });
  const message = t(sourceState === "expired" ? "events.card.recordExpired" : "events.card.recordUnavailable", {
    id: 4722, time: "10.09.2026, 12:00:00",
  });
  expect(html.split(message)).toHaveLength(2);
  expect(html).toContain("Пароль");
  expect(html).not.toContain("DB 2");
  expect(html).not.toContain("sli-ds-state--banner");
  expect(html).not.toContain("DB 517548; источник");
});

it.each(["ru", "en"] as const)("omits absent source fields and shows retained facts in %s", (locale) => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  try {
    const html = renderToStaticMarkup(<RawSections timeZone="UTC" item={{
      event_db_id: 41, event_id: 4624, source_payload_state: "expired",
      read_representation: "authentication_session", source_event_state: "expired_represented_by_session",
      retained_facts: { logon_type: 3 }, event_data: {}, message_text: "",
    } as EventDetail}/>);
    expect(html).toContain(locale === "ru" ? "Сохранённые факты" : "Retained facts");
    expect(html).toContain("logon_type");
    expect(html).not.toContain(">—<");
    expect(html).not.toContain("sli-ds-state");
    expect(html).not.toContain(locale === "ru" ? "Показана сохранённая сессия входа" : "A retained sign-in session is shown");
  } finally {
    setLocale("ru"); vi.restoreAllMocks();
  }
});

it("requests optional semantic context only after an explicit action and resets it for another event", async () => {
  vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
  const actions = vi.spyOn(api, "semanticActions").mockResolvedValue({ state: "available", items: [{ canonical_action_id: "synthetic-action", status: "observed" }] } as Awaited<ReturnType<typeof api.semanticActions>>);
  const scenarios = vi.spyOn(api, "semanticScenarios").mockResolvedValue({ state: "empty", items: [] } as unknown as Awaited<ReturnType<typeof api.semanticScenarios>>);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  for (const id of ["517548", "517549"]) {
    client.setQueryData(["event", id], { item: { event_db_id: Number(id), event_id: 7045, server: "WS-WORKSPACE-001", time_created_utc: "2026-09-10T12:00:00Z" } });
    client.setQueryData(["event-relations", id], { items: [] });
    client.setQueryData(["event-entities", id], { items: [] });
  }
  const root = createRootRoute();
  const event = createRoute({ getParentRoute: () => root, path: "/events/$eventId", component: EventCardPage });
  const investigations = createRoute({ getParentRoute: () => root, path: "/investigations", component: () => null });
  const router = createRouter({ routeTree: root.addChildren([event, investigations]), basepath: "/app", history: createMemoryHistory({ initialEntries: [EVENT_PATH] }) });
  const original = window.location.href;
  window.history.replaceState(null, "", EVENT_PATH);
  try {
    await router.load();
    renderDom(<QueryClientProvider client={client}><RouterProvider router={router}/></QueryClientProvider>);
    fireEvent.click(await screen.findByRole("tab", { name: t("events.card.tabRelated") }));
    const load = await screen.findByRole("button", { name: t("events.card.semanticLoad") });
    expect(actions).not.toHaveBeenCalled(); expect(scenarios).not.toHaveBeenCalled();
    fireEvent.click(load);
    await screen.findByText(t("events.card.statusObserved"));
    expect(actions).toHaveBeenCalledTimes(1); expect(scenarios).toHaveBeenCalledTimes(1);
    expect(actions.mock.calls[0][0]?.get("event_db_id")).toBe("517548");
    expect(actions.mock.calls[0][0]?.get("time_from")).toBe("2026-09-10T00:00:00Z");
    await router.navigate({ to: "/events/$eventId", params: { eventId: "517549" } });
    fireEvent.click(await screen.findByRole("tab", { name: t("events.card.tabRelated") }));
    const nextLoad = await screen.findByRole("button", { name: t("events.card.semanticLoad") });
    expect(actions).toHaveBeenCalledTimes(1); expect(scenarios).toHaveBeenCalledTimes(1);
    actions.mockResolvedValueOnce({ state: "empty", items: [] } as unknown as Awaited<ReturnType<typeof api.semanticActions>>);
    fireEvent.click(nextLoad);
    expect((await screen.findByText("Связанных действий и сценариев нет.")).getAttribute("role")).toBe("status");
    expect(actions).toHaveBeenCalledTimes(2); expect(scenarios).toHaveBeenCalledTimes(2);
  } finally {
    cleanup(); client.clear(); vi.restoreAllMocks(); window.history.replaceState(null, "", original);
  }
});

it("keeps provider and channel entities out of the overview", async () => {
  const html = await render({ entities: { evidence_status: "timeout", items: [
    { type: "event_provider", display_name: "Microsoft-Windows-Security-Auditing" },
  ] } });
  expect(html).not.toContain("event_provider");
  expect(html).not.toContain("id=\"evidence\"");
});

it.each(["guest", "admin"])("keeps case actions out of the event card for a %s", async (role) => {
  const list = vi.spyOn(api, "investigationCases");
  try {
    const html = await render({ role });
    expect(html).not.toMatch(/Создать дело|Добавить в существующее дело|case-title|existing-case/);
    expect(list).not.toHaveBeenCalled();
  } finally {
    list.mockRestore();
  }
});

it("renders a localized title and preserves object facts", async () => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  try {
    setLocale("en");
    const html = await render({ semantics: {
      title: "Серверный заголовок", summary: "Серверное пояснение",
      title_code: "Security:Microsoft-Windows-Security-Auditing:4722.title",
      summary_code: "Security:Microsoft-Windows-Security-Auditing:4722.summary",
      facts: [["Fixture object", "Описание объекта из источника"]], checks: [], known: true,
    }, relations: { truncated: true, confidence_contract: { rule_policy_score: "Серверное объяснение силы" }, items: [{
      relation_type: "computed_correlation", relation_origin: "computed", confidence_kind: "rule_policy_score",
      related_event_db_id: 2, confidence: 0.95, reason: "Серверная причина",
      reason_code: "same_logon_id_same_server", reason_params: { time_delta_seconds: 3 },
    }] } });
    expect(html).toContain("Account enabled");
    expect(html).not.toContain("Enabling an account may restore access");
    expect(html).not.toContain("Matching LogonId and server");
    expect(html).not.toContain("neither a probability nor proof of causation");
    expect(html).not.toContain("The relations result is truncated.");
    expect(html).toContain("Описание объекта из источника");
    expect(html).not.toContain("Серверный заголовок");
    expect(html).not.toContain("Серверная причина");
  } finally {
    setLocale("ru"); vi.restoreAllMocks(); vi.unstubAllGlobals();
  }
});

it("renders audit event facts in English without a generic checks section", async () => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("en");
  try {
    const html = await render({ semantics: {
      title: "Изменена политика аудита", title_code: "Security:Microsoft-Windows-Security-Auditing:4719.title",
      summary: "Изменение политики аудита снижает доверие к полноте логов.", summary_code: "Security:Microsoft-Windows-Security-Auditing:4719.summary",
      facts: [["Событие", "Изменена политика аудита"], ["Сервер", "fixture"]], fact_label_codes: ["facts.event", "facts.server"],
      checks: ["Проверить, кто и зачем изменил аудит, и сверить результат с согласованной политикой."], check_codes: ["Security:Microsoft-Windows-Security-Auditing:4719.checks.0"], known: true,
    } });
    expect(html).toContain("Audit policy changed");
    expect(html).toContain("dc01.example.test");
    expect(html).not.toContain("Check who changed the audit policy and why");
    expect(html).not.toContain("Изменена политика аудита");
    expect(html).not.toContain("Проверить, кто");
  } finally { setLocale("ru"); vi.restoreAllMocks(); }
});

it("shows one raw heading and the stored PowerShell fragment as escaped text", () => {
  const script = "<example>" + "x".repeat(1015);
  const html = renderToStaticMarkup(<RawSections timeZone="UTC" item={{
    event_db_id: 41040, event_id: 4104, event_data: { ScriptBlockText: script + "outside", Path: "example.ps1" },
  } as EventDetail}/>);
  expect(html.match(/<h2\b/g)).toHaveLength(1);
  expect(html).toContain("&lt;example&gt;" + "x".repeat(1015));
  expect(html).toContain("example.ps1");
  expect(html).not.toContain("outside");
});

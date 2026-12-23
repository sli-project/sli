// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { api, ApiResponseError, type ActionItem } from "../../api/client";
import { getLocale, localeRuntime, setLocale, t } from "../../i18n";
import { ActionJournalPage, journalCsvCell } from "./action-journal";

afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

const row: ActionItem = {
  id: 1, actor_kind: "user", actor_name: "<b>synthetic</b>", ip: "192.0.2.10", occurred_at: "2026-12-19T00:00:00Z",
  action: "audit_plan", section: "agents", object_kind: "agent", object_key: "one", object_name: "dc.example.test",
  link: "javascript:invalid", result: "done", changes: [
    { field: "allow_event_ids", added: { count: 150, names: ["4104", "4662"] }, removed: { count: 1, names: ["5136"] } },
    { field: "password", redacted: true, after: "synthetic-secret" },
  ],
};
function mount() {
  render(<QueryClientProvider client={new QueryClient()}><ActionJournalPage/></QueryClientProvider>);
}

it.each(["en", "ru"] as const)("shows problem and notification actions in %s", async locale => {
  const previous = getLocale();
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => {});
  try {
    setLocale(locale);
    const actions = [
      ["problem_decision", "Problem decision", "Решение по проблеме"],
      ["problem_exclusion_added", "Exclusion added", "Добавлено исключение"],
      ["problem_exclusion_removed", "Exclusion removed", "Удалено исключение"],
      ["notification_template_saved", "Message template changed", "Изменён шаблон сообщения"],
      ["notification_template_reset", "Original template restored", "Возвращён исходный шаблон"],
      ["notification_channel_update", "Channel changed", "Изменён канал"],
      ["notification_test", "Test message sent", "Отправлено пробное сообщение"],
      ["problems_autoclosed", "Problems without new events closed", "Закрыты проблемы без новых событий"],
    ];
    vi.spyOn(api, "actionJournal").mockResolvedValue({ items: actions.map(([action], id) => ({
      ...row, id: id + 1, action, section: action.startsWith("problem") ? "problems" : "notifications",
      object_key: "telegram", changes: [],
      ...(action === "problems_autoclosed" ? {
        actor_kind: "sli" as const, actor_name: "SLI", ip: undefined, link: undefined,
        object_kind: "problem_autoclose", object_key: "sweep", object_name: "SLI", changes: [{ field: "closed", after: "501" }],
      } : {}),
    })), actors: [], more: false });
    mount();
    for (const [, en, ru] of actions) expect(await screen.findByText(locale === "en" ? en : ru)).toBeTruthy();
    const sweep = within(screen.getByText(locale === "en" ? "Closed: 501" : "Закрыто: 501").closest("tr")!);
    expect(sweep.getByText("SLI")).toBeTruthy();
    expect(sweep.getAllByText(locale === "en" ? "Problems" : "Проблемы")).toHaveLength(2);
  } finally {
    setLocale(previous);
  }
});

it("shows both identities and the Telegram problem decision", async () => {
  vi.spyOn(api, "actionJournal").mockResolvedValue({ items: [
    { ...row, actor_kind: "telegram", actor_name: "123 · operator", action: "telegram_problem_defer",
      section: "notifications", object_kind: "finding", object_name: "#42", link: "/app/report/security.problems?id=42", changes: [] },
  ], actors: [], more: false });
  mount();
  expect(await screen.findByText(t("access.audit.actions.telegram_problem_defer"))).toBeTruthy();
  expect(screen.getByText("Telegram: 123 · operator")).toBeTruthy();
});

it("localizes generated notification rule names and preserves administrator names", async () => {
  vi.spyOn(api, "actionJournal").mockResolvedValue({ items: [
    { ...row, object_kind: "notification_migrated_rule", object_name: "SLI failures · telegram" },
    { ...row, id: 2, object_kind: "notification_rule", object_name: "Ops team" },
  ], actors: [], more: false });
  mount();
  expect(await screen.findByText(t("notify.failures") + " · Telegram")).toBeTruthy();
  expect(screen.getByText("Ops team")).toBeTruthy();
});

it("expands only the selected row, summarizes changes and escapes untrusted data", async () => {
  const query = vi.spyOn(api, "actionJournal").mockResolvedValue({ items: [row], actors: [row.actor_name], more: false });
  mount();
  const table = await screen.findByRole("table", { name: t("actions.title") });
  expect(within(table).getByText(row.actor_name)).toBeTruthy();
  expect(table.querySelector("b,a")).toBeNull();
  expect(screen.queryByText(/4104/)).toBeNull();
  const target = screen.getByText(row.object_name).closest("tr")!;
  fireEvent.click(target);
  const changes = within(screen.getByRole("table", { name: t("actions.details") }));
  expect(changes.getByText(/150.*4104, 4662.*5136/)).toBeTruthy();
  expect(changes.getByText(t("access.audit.settings.changed"))).toBeTruthy();
  expect(screen.queryByText(/synthetic-secret/)).toBeNull();
  fireEvent.keyDown(target, { key: "Enter" });
  expect(screen.queryByText(/4104/)).toBeNull();
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "dc.example" } });
  await waitFor(() => expect(query.mock.calls.at(-1)?.[0].get("q")).toBe("dc.example"));
  fireEvent.click(screen.getByRole("radio", { name: t("period.7d") }));
  await waitFor(() => {
    const params = query.mock.calls.at(-1)![0];
    expect(Date.parse(params.get("to")!) - Date.parse(params.get("from")!)).toBe(7 * 86400000);
  });
});

it("shows the login count and IP and clears rows after access is denied", async () => {
  vi.spyOn(api, "actionJournal").mockResolvedValueOnce({ items: [{ ...row, section: "login", action: "login",
    result: "denied", attempts: 3, changes: [] }], actors: [], more: false }).mockRejectedValue(new ApiResponseError(403));
  mount();
  expect(await screen.findByText(/×3/)).toBeTruthy();
  expect(screen.getByText("192.0.2.10")).toBeTruthy();
  fireEvent.click(screen.getByRole("radio", { name: t("period.30d") }));
  expect(await screen.findByText(t("state.denied.title"))).toBeTruthy();
  expect(screen.queryByText("192.0.2.10")).toBeNull();
});

it("quotes every CSV cell, removes line breaks, bounds text and neutralises formulas", () => {
  for (const symbol of ["=", "+", "-", "@", "＝"])
    expect(journalCsvCell("\t  " + symbol + "1")).toMatch(/^"'/);
  expect(journalCsvCell('abc,"\n')).toBe('"abc,"" "');
  expect(journalCsvCell("x".repeat(1200))).toHaveLength(1026);
  expect(journalCsvCell("192.0.2.1")).toBe('"192.0.2.1"');
  expect(journalCsvCell("=1+1")).toBe('"\'=1+1"');
});

it("exports every filtered page using the same period and redaction as the table", async () => {
  const query = vi.spyOn(api, "actionJournal").mockImplementation(async params => ({
    items: [{ ...row, actor_name: params.get("page") === "0" ? "=1+1" : "second-user",
      changes: [{ field: "password", redacted: true, before: "synthetic-secret" }] }],
    actors: [], more: params.get("page") === "0",
  }));
  const download = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  const create = vi.fn((_blob: Blob | MediaSource) => "blob:fixture");
  const revoke = vi.fn();
  vi.stubGlobal("URL", class extends URL { static createObjectURL = create; static revokeObjectURL = revoke; });
  mount();
  await screen.findByRole("table");
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "example.test" } });
  await screen.findByRole("table");
  fireEvent.click(screen.getByRole("button", { name: t("actions.export") }));
  await waitFor(() => expect(download).toHaveBeenCalledTimes(1));
  const pages = query.mock.calls.slice(-2).map(([params]) => params);
  expect(pages.map(p => p.get("page"))).toEqual(["0", "1"]);
  expect(pages[0].get("from")).toBe(pages[1].get("from"));
  expect(pages.every(p => p.get("q") === "example.test")).toBe(true);
  const reader = new FileReader();
  const body = await new Promise<string>((resolve, reject) => {
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = reject;
    reader.readAsText(create.mock.calls[0][0] as Blob);
  });
  expect(body).toContain("'=1+1");
  expect(body).toContain("second-user");
  expect(body).toContain('";"');
  expect(body).not.toContain("synthetic-secret");
  await waitFor(() => expect(revoke).toHaveBeenCalled());
});

// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { localeRuntime, setLocale, t } from "../../i18n";
import { NotificationTemplates } from "./notifications-templates";

const kind = "qw.password-brute-force";
const request = vi.fn(async (url: string, init: RequestInit) => {
  if (!init.body) return Response.json({
    catalog: [{ kind, category: "logons" }], subtypes: ["agent_offline"],
    defaults: { en: "{message}", ru: "{сообщение}" },
    items: [{ kind, language: "en", body: "A replace Z" }],
  });
  const item = JSON.parse(String(init.body));
  if (item.body === "{oops}") return Response.json({ macro: "{oops}" }, { status: 400 });
  if (url.endsWith("/preview")) return Response.json({ preview: item.kind === kind ? {
    text: "<b>Literal</b>\n" + item.body, time: "2026-12-19T03:41:00Z", link: "/app/report/security.problems?id=42",
  } : null });
  return Response.json(item);
});
beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("en");
  vi.stubGlobal("fetch", request);
  render(<QueryClientProvider client={new QueryClient()}><NotificationTemplates initialKind={kind} canEdit/></QueryClientProvider>);
});
afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); vi.unstubAllGlobals(); request.mockClear(); });

it("inserts at the selection, keeps separate language drafts and saves only the selected kind", async () => {
  const input = await screen.findByRole<HTMLTextAreaElement>("textbox");
  expect(input.value).toBe("A replace Z");
  input.setSelectionRange(2, 9);
  fireEvent.click(screen.getByText("{source_ip}"));
  expect(input.value).toBe("A {source_ip} Z");
  await waitFor(() => expect(input.selectionStart).toBe(13));
  fireEvent.click(screen.getByText("RU"));
  expect(input.value).toBe("{сообщение}");
  expect(screen.getByText("{длительность}")).toBeTruthy();
  fireEvent.click(screen.getByText("EN"));
  expect(input.value).toBe("A {source_ip} Z");
  fireEvent.click(screen.getByText(t("notify.save")));
  await waitFor(() => expect(screen.getByText(t("notify.save")).closest("button")!.disabled).toBe(true));
  expect(request.mock.calls.some(([url, init]) => url.endsWith("/templates") && init.method === "POST" &&
    JSON.stringify({ kind, language: "en", body: input.value }) === init.body)).toBe(true);
});

it("renders the real preview as text with inert actions and a live link and drops it on an empty kind", async () => {
  expect((await screen.findByText("<b>Literal</b>")).querySelector("b")).toBeNull();
  expect(screen.getByRole("link", { name: "Open" }).getAttribute("href")).toBe("/app/report/security.problems?id=42");
  for (const name of ["Take ownership", "Postpone 1 h", "This is normal"])
    expect(screen.getByRole<HTMLButtonElement>("button", { name }).disabled).toBe(true);
  fireEvent.click(screen.getByText("RU"));
  expect(await screen.findByRole("button", { name: "Взял в работу" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "Открыть" })).toBeTruthy();
  expect(screen.getByText(/Preview · latest problem/)).toBeTruthy();
  fireEvent.click(screen.getByText(t("notify.kind.agent_offline")));
  expect(await screen.findByText(t("notify.noPreview"))).toBeTruthy();
  expect(screen.queryByRole("link")).toBeNull();
});

it("names the invalid macro returned by the server", async () => {
  fireEvent.change(await screen.findByRole("textbox"), { target: { value: "{oops}" } });
  fireEvent.click(screen.getByText(t("notify.save")));
  expect(await screen.findByText("Unknown macro {oops}")).toBeTruthy();
});

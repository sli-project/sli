// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { chooseOption } from "../../../tests/select-option";
import { api } from "../../api/client";
import type { NotificationWorkspace } from "../../api/notification-types";
import { OverlayProvider } from "../../design-system";
import { localeRuntime, setLocale, t } from "../../i18n";
import { NotificationRules } from "./notifications-rules";
import type { Rule } from "./notifications-rule-model";

const rule: Rule = {
  id: "first", revision: 4, fired_at: "2026-12-19T03:41:00Z", problem_title: "Sign-in",
  options: { name: "On call", enabled: true, minimum_severity: "high", object_kind: "semantic_finding",
    categories: [], kinds: ["qw.password-spray"], domains: ["example.test"], objects: [], subtypes: [],
    recipients: [{ channel: "telegram", recipient_user_id: 2 }], schedule: "working_hours", outside: "digest",
    digest_time: "09:00", reminder_hours: 4, escalation: null },
};
const data: NotificationWorkspace = {
  channels: (["telegram", "smtp"] as const).map(kind => ({ kind, enabled: true, state: "configured", revision: 3,
    tls_mode: "tls", secret_ref: "", updated_at: "", last_accepted_at: null, last_attempt_at: null,
    last_result_code: null, secret_status: null })),
  can_configure: true, items: [], subscriptions: [], previous_login_at: null, has_more: false, next_cursor: null,
  counts: { total: 0, new_count: null, accepted: 0, errors: 0, waiting: 0, other: 0 },
};
const request = vi.fn<(url: string, init: RequestInit) => Promise<Response>>();
function mount(items = [rule], onTemplates?: (kind: string) => void) {
  request.mockImplementation(async url => {
    if (url.endsWith("/preview")) return Response.json({ count: 1, items: [
      { time: rule.fired_at, problem_title: "Sign-in", object: "<fixture>" },
    ] });
    return Response.json({ items, catalog: [
      { category: "endpoints", kind: "qw.workstation-local-admin" },
      { category: "logons", kind: "qw.password-spray" }, { category: "tickets", kind: "qw.kerberoasting" },
    ], subtypes: ["disk_full"] });
  });
  return render(<QueryClientProvider client={new QueryClient()}><OverlayProvider>
    <NotificationRules onTemplates={onTemplates} data={data} selfUserId={2} telegram="On-call chat" onRefresh={async () => {}} smtp={{
      host: "", port: 587, tls_mode: "tls", enabled: true, username: "", sender: "", revision: 1, needs_save: false,
      secret_set: true, self_user_id: 2, recipients: [{ user_id: 3, mailbox: "ops@example.test" }],
    }}/>
  </OverlayProvider></QueryClientProvider>);
}
const posts = () => request.mock.calls.filter(([, init]) => init.method === "POST")
  .map(([url, init]) => ({ url, body: JSON.parse(String(init.body)) }));
beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("en");
  vi.spyOn(api, "domains").mockResolvedValue({ items: [{ id: 1, display_name: "example.test", freshness: {} }] });
  vi.stubGlobal("fetch", request);
});
afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); vi.unstubAllGlobals(); request.mockReset(); });

it("localizes migrated names, keeps custom names and opens the selected template", async () => {
  setLocale("ru");
  const onTemplates = vi.fn();
  mount([{ ...rule, legacy: true, options: { ...rule.options, name: "Security problems · telegram" } },
    { ...rule, id: "second", migrated: true, options: { ...rule.options, name: "Custom" } }], onTemplates);
  fireEvent.click(await screen.findByText("Проблемы безопасности · Telegram"));
  expect(screen.getByText("Custom")).toBeTruthy();
  expect(screen.getByLabelText(t("notify.name"))).toHaveProperty("value", "Проблемы безопасности · Telegram");
  fireEvent.click(screen.getByText(t("notify.templates")));
  expect(onTemplates).toHaveBeenCalledWith("qw.password-spray");
});

it.each(["en", "ru"] as const)("names local administrator alerts in %s", async locale => {
  setLocale(locale);
  mount([{ ...rule, options: { ...rule.options, kinds: ["qw.workstation-local-admin"] } }]);
  const row = (await screen.findByText("On call")).closest("tr")!;
  expect(row.textContent).toContain(locale === "en" ? "New local administrator" : "Новый локальный администратор");
});

it.each(["en", "ru"] as const)("shows saved conditions, destination, last trigger and a named disable confirmation in %s", async locale => {
  setLocale(locale);
  mount();
  const row = (await screen.findByText("On call")).closest("tr")!;
  expect(row.textContent).toContain(t("shell.severity.high"));
  expect(row.textContent).toContain(t("notify.kind.qw.password-spray"));
  expect(row.textContent).toContain("example.test");
  expect(row.textContent).toContain("Telegram: On-call chat");
  expect(row.textContent).toContain("Sign-in");
  expect(row.textContent).not.toContain("qw.");
  fireEvent.click(within(row).getByRole("switch"));
  expect(await screen.findByText(t("notify.confirmDisable", { name: "On call" }))).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: t("notify.cancel") }));
  expect(posts()).toEqual([]);
  fireEvent.click(within(row).getByRole("switch"));
  fireEvent.click(await screen.findByRole("button", { name: t("notify.confirm") }));
  await waitFor(() => expect(posts()).toEqual([{ url: "/api/v1/notification-rules/first",
    body: { ...rule.options, revision: 4, enabled: false } }]));
});

it("previews an unsaved selection, clears the preview on edit and saves only rule fields with revision", async () => {
  mount();
  fireEvent.click(await screen.findByText("On call"));
  const panel = within(screen.getByRole("dialog"));
  expect(panel.getByText("Save")).toHaveProperty("disabled", true);
  const search = panel.getByRole("searchbox");
  fireEvent.change(search, { target: { value: "kerb" } });
  expect(panel.getByText("Kerberos and NTLM")).toBeTruthy();
  expect(panel.queryByText("Sign-ins")).toBeNull();
  fireEvent.click(panel.getByRole("checkbox", { name: "Kerberoasting" }));
  fireEvent.click(panel.getByText("Test on the last 24 h"));
  const result = await panel.findByRole("status");
  expect(result.textContent).toContain("1 message");
  expect(result.textContent).toContain("Sign-in · <fixture>");
  const changed = { ...rule.options, kinds: [...rule.options.kinds, "qw.kerberoasting"] };
  expect(posts()).toEqual([{ url: "/api/v1/notification-rules/preview", body: changed }]);
  fireEvent.change(panel.getByLabelText("Name"), { target: { value: "Escalate" } });
  expect(panel.queryByRole("status")).toBeNull();
  await chooseOption(panel.getByLabelText("Minimum severity", { selector: "button" }), "critical");
  fireEvent.click(panel.getByText("Save"));
  await waitFor(() => expect(posts()[1]).toEqual({ url: "/api/v1/notification-rules/first",
    body: { ...changed, revision: 4, name: "Escalate", minimum_severity: "critical" } }));
});

it("creates a failure rule with a connected recipient and a separate escalation", async () => {
  mount([]);
  expect(await screen.findByText(t("notify.emptyRules"))).toBeTruthy();
  fireEvent.click(screen.getByText("+ Rule"));
  const panel = within(screen.getByRole("dialog"));
  fireEvent.change(panel.getByLabelText("Name"), { target: { value: "Disk" } });
  fireEvent.click(panel.getByText("SLI failures"));
  fireEvent.focus(panel.getByRole("searchbox"));
  fireEvent.click(panel.getByText("Disk full"));
  await chooseOption(panel.getByLabelText(t("notify.destination"), { selector: "button" }), "2");
  fireEvent.click(panel.getByRole("checkbox", { name: "Escalate after" }));
  expect(panel.getByText("Save")).toHaveProperty("disabled", true);
  await chooseOption(panel.getByLabelText("Escalate after", { selector: "button" }), "smtp/3");
  fireEvent.click(panel.getByText("Save"));
  await waitFor(() => expect(posts()[0]).toMatchObject({ url: "/api/v1/notification-rules", body: {
    name: "Disk", object_kind: "system_status", kinds: [], subtypes: ["disk_full"], recipients: rule.options.recipients,
    escalation: { channel: "smtp", recipient_user_id: 3, minutes: 30 },
  } }));
  expect(posts()[0].body).not.toHaveProperty("revision");
});

it("adds a second destination and sends the chosen domains and complete OU in the preview", async () => {
  mount();
  fireEvent.click(await screen.findByText("On call"));
  const panel = within(screen.getByRole("dialog"));
  fireEvent.click(panel.getByText(t("notify.addRecipient")));
  await chooseOption(panel.getAllByLabelText(t("notify.channel"), { selector: "button" })[1], "smtp");
  await chooseOption(panel.getAllByLabelText(t("notify.destination"), { selector: "button" })[1], "3");
  const ou = "OU=Test,DC=example,DC=test";
  fireEvent.change(panel.getByLabelText(t("notify.objects")), { target: { value: ou } });
  await chooseOption(panel.getByLabelText(t("notify.domains"), { selector: "button" }), "");
  fireEvent.click(panel.getByText(t("notify.preview")));
  await waitFor(() => expect(posts()[0]?.body).toMatchObject({
    recipients: [...rule.options.recipients, { channel: "smtp", recipient_user_id: 3 }], domains: [], objects: [ou],
  }));
});

it("keeps the draft on conflict and never shows a failed preview as zero", async () => {
  mount();
  fireEvent.click(await screen.findByText("On call"));
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Changed" } });
  request.mockResolvedValueOnce(new Response(null, { status: 503 }));
  fireEvent.click(screen.getByText(t("notify.preview")));
  expect(await screen.findByText(t("notify.previewFailed"))).toBeTruthy();
  expect(within(screen.getByRole("dialog")).queryByRole("status")).toBeNull();
  request.mockResolvedValueOnce(new Response(null, { status: 409 }));
  fireEvent.click(screen.getByText(t("notify.save")));
  expect(await screen.findByText(t("notify.conflict"))).toBeTruthy();
  expect(screen.getByLabelText("Name")).toHaveProperty("value", "Changed");
});

it("switches the table at 780 px and the drawer independently at 1000 px without losing edits", async () => {
  const resize = new Map<Element, (width: number) => void>();
  vi.stubGlobal("ResizeObserver", class {
    constructor(private callback: (entries: unknown[]) => void) {}
    observe(target: Element) { resize.set(target, width => this.callback([{ contentRect: { width } }])); }
    unobserve() {}
    disconnect() {}
  });
  const failure = { smtp_failure_code: "smtp_auth_failed", smtp_failure_at: "2026-12-19T03:42:00Z" };
  const reason = t("reports.v2.notifications.deliveries.columns.result_code.labels.smtp_auth_failed");
  mount([{ ...rule, ...failure }, ...[{ fired_at: undefined }, { problem_title: undefined },
    { smtp_failure_code: undefined }, { smtp_failure_at: undefined }, { smtp_failure_code: undefined, smtp_failure_at: undefined }]
    .map((fields, i) => ({ ...rule, ...failure, ...fields, id: String(i), options: { ...rule.options, name: "Other " + i } }))]);
  fireEvent.click(await screen.findByText("On call"));
  const dialog = screen.getByRole("dialog");
  const page = dialog.parentElement!.parentElement!;
  const table = page.firstElementChild!;
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Edited" } });
  act(() => { resize.get(page)!(1000); resize.get(table)!(779); });
  expect(table.textContent!.split(reason)).toHaveLength(2);
  expect(screen.getByText("On call", { selector: "strong" }).closest("td")!.textContent!.includes(reason)).toBe(true);
  expect(dialog.hasAttribute("aria-modal")).toBe(false);
  expect(screen.queryByRole("columnheader", { name: t("notify.lastFired") })).toBeNull();
  expect(screen.getAllByText(/remind after 4 h/)[0].closest("td")?.textContent).toContain("Working hours");
  act(() => { resize.get(page)!(999); resize.get(table)!(780); });
  expect(table.textContent!.split(reason)).toHaveLength(2);
  expect(screen.getByText("On call", { selector: "strong" }).closest("td")!.textContent!.includes(reason)).toBe(false);
  expect(screen.getByRole("dialog").getAttribute("aria-modal")).toBe("true");
  expect(screen.getByRole("columnheader", { name: t("notify.lastFired") })).toBeTruthy();
  expect(screen.getAllByText(/remind after 4 h/)[0].closest("td")?.textContent).not.toContain("Working hours");
  expect(screen.getByLabelText("Name")).toHaveProperty("value", "Edited");
});

it.each(["en", "ru"] as const)("keeps the firing and title with its SMTP refusal (%s)", async locale => {
  setLocale(locale);
  mount([{ ...rule, smtp_failure_code: "smtp_auth_failed", smtp_failure_at: "2026-12-19T03:42:00Z" }]);
  const cell = (await screen.findByText(/Sign-in/)).closest("td")!;
  expect(cell.textContent).toContain(t("reports.v2.notifications.deliveries.columns.result_code.labels.smtp_auth_failed"));
  expect(cell.textContent).toContain("10:41");
});

it("handles scrollIntoView returning a Promise when editing a field and when closing with the cross", async () => {
  const original = Object.getOwnPropertyDescriptor(Element.prototype, "scrollIntoView");
  Object.defineProperty(Element.prototype, "scrollIntoView", {
    configurable: true,
    writable: true,
    value: vi.fn(() => Promise.resolve()),
  });
  try {
    mount();
    fireEvent.click(await screen.findByText("On call"));
    const panel = within(screen.getByRole("dialog"));
    fireEvent.click(panel.getByText(t("notify.preview")));
    expect(await panel.findByRole("status")).toBeTruthy();

    fireEvent.change(panel.getByLabelText(t("notify.name")), { target: { value: "Edited name" } });
    expect(panel.queryByRole("status")).toBeNull();
    expect(panel.getByLabelText(t("notify.name"))).toHaveProperty("value", "Edited name");

    fireEvent.click(panel.getByText(t("notify.preview")));
    expect(await panel.findByRole("status")).toBeTruthy();

    fireEvent.click(panel.getByRole("button", { name: t("drawer.close") }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByText("On call")).toBeTruthy();
  } finally {
    if (original) Object.defineProperty(Element.prototype, "scrollIntoView", original);
    else delete (Element.prototype as { scrollIntoView?: unknown }).scrollIntoView;
  }
});

it.each(["en", "ru"] as const)("T67: deletes the last rule with confirmation and handles 409 conflict (%s)", async locale => {
  setLocale(locale);
  let items = [rule];
  let conflict = false;
  request.mockImplementation(async (url, init) => {
    if (url.endsWith("/delete")) {
      expect(init.method).toBe("POST");
      expect(JSON.parse(String(init.body))).toEqual({ revision: 4 });
      if (conflict) return Response.json({ error: "notification_rule_revision_conflict" }, { status: 409 });
      items = [];
      return Response.json({ status: "deleted" });
    }
    return Response.json({ items, catalog: [], subtypes: [] });
  });
  render(<QueryClientProvider client={new QueryClient()}><OverlayProvider>
    <NotificationRules data={data} selfUserId={2} telegram="On-call chat" onRefresh={async () => {}} smtp={{
      host: "", port: 587, tls_mode: "tls", enabled: true, username: "", sender: "", revision: 1, needs_save: false,
      secret_set: true, self_user_id: 2, recipients: [{ user_id: 3, mailbox: "ops@example.test" }],
    }}/>
  </OverlayProvider></QueryClientProvider>);

  fireEvent.click(await screen.findByText("On call"));
  const panel = within(screen.getByRole("dialog"));
  const deleteLabel = locale === "ru" ? "Удалить" : "Delete";
  conflict = true;
  fireEvent.click(panel.getByRole("button", { name: deleteLabel }));
  const confirmTitle = locale === "ru"
    ? "Удалить правило «On call»? Оповещения по нему больше не придут."
    : "Delete rule “On call”? Its notifications will stop.";
  const confirmModal = await screen.findByRole("dialog", { name: confirmTitle });
  expect(confirmModal.textContent).toContain("Telegram: On-call chat");
  expect(confirmModal.textContent).toContain("example.test");
  fireEvent.click(within(confirmModal).getByRole("button", { name: deleteLabel }));
  expect(await panel.findByRole("alert")).toHaveProperty("textContent", t("notify.conflict"));

  conflict = false;
  fireEvent.click(panel.getByRole("button", { name: deleteLabel }));
  const confirmAgain = await screen.findByRole("dialog", { name: confirmTitle });
  fireEvent.click(within(confirmAgain).getByRole("button", { name: deleteLabel }));
  expect(await screen.findByText(t("notify.emptyRules"))).toBeTruthy();
});

it.each(["en", "ru"] as const)("T67: auto-selects sole recipient when SMTP settings load after the form opens (%s)", async locale => {
  setLocale(locale);
  request.mockImplementation(async () => Response.json({ items: [], catalog: [], subtypes: [] }));
  const smtpOnly = { ...data, channels: data.channels.map(c => c.kind === "telegram" ? { ...c, state: "not_configured" as const } : c) };
  const client = new QueryClient();
  const { rerender } = render(<QueryClientProvider client={client}><OverlayProvider>
    <NotificationRules data={smtpOnly} selfUserId={2} telegram="" onRefresh={async () => {}} smtp={undefined}/>
  </OverlayProvider></QueryClientProvider>);

  fireEvent.click(await screen.findByText(t("notify.addRule")));
  const panel = within(screen.getByRole("dialog"));
  expect(panel.getByLabelText(t("notify.destination"), { selector: "button" }).textContent).toContain("—");
  expect(panel.getByRole("button", { name: t("notify.save") })).toHaveProperty("disabled", true);

  const loadedSmtp = {
    host: "", port: 587, tls_mode: "tls" as const, enabled: true, username: "", sender: "", revision: 1, needs_save: false,
    secret_set: true, self_user_id: 2, recipients: [{ user_id: 3, mailbox: "ops@example.test" }],
  };
  rerender(<QueryClientProvider client={client}><OverlayProvider>
    <NotificationRules data={smtpOnly} selfUserId={2} telegram="" onRefresh={async () => {}} smtp={loadedSmtp}/>
  </OverlayProvider></QueryClientProvider>);

  await waitFor(() =>
    expect(panel.getByLabelText(t("notify.destination"), { selector: "button" }).textContent).toContain("ops@example.test"));

  // Manual choice to clear recipient must not be overwritten by a subsequent rerender.
  await chooseOption(panel.getByLabelText(t("notify.destination"), { selector: "button" }), "0");
  expect(panel.getByLabelText(t("notify.destination"), { selector: "button" }).textContent).toContain("—");
  rerender(<QueryClientProvider client={client}><OverlayProvider>
    <NotificationRules data={smtpOnly} selfUserId={2} telegram="" onRefresh={async () => {}} smtp={{ ...loadedSmtp, revision: 2 }}/>
  </OverlayProvider></QueryClientProvider>);
  expect(panel.getByLabelText(t("notify.destination"), { selector: "button" }).textContent).toContain("—");
});

it.each(["en", "ru"] as const)("T67: auto-selects sole recipient and shows inline hints for empty name (%s)", async locale => {
  setLocale(locale);
  mount([]);
  fireEvent.click(await screen.findByText(t("notify.addRule")));
  const panel = within(screen.getByRole("dialog"));
  const save = panel.getByRole("button", { name: t("notify.save") });
  expect(save).toHaveProperty("disabled", true);
  // Sole telegram recipient should be auto-selected on open.
  expect(panel.getByLabelText(t("notify.destination"), { selector: "button" }).textContent).toContain("On-call chat");
  // Inline hint explains why Save/Preview are disabled when name is empty.
  expect(panel.getByText(locale === "ru" ? /Укажите название/i : /Enter a rule name/i)).toBeTruthy();
  // Switching channel to smtp with a single mailbox also auto-selects that mailbox.
  await chooseOption(panel.getByLabelText(t("notify.channel"), { selector: "button" }), "smtp");
  expect(panel.getByLabelText(t("notify.destination"), { selector: "button" }).textContent).toContain("ops@example.test");
  fireEvent.change(panel.getByLabelText(t("notify.name")), { target: { value: "Sole target rule" } });
  expect(panel.queryByText(locale === "ru" ? /Укажите название/i : /Enter a rule name/i)).toBeNull();
  expect(save).toHaveProperty("disabled", false);
});

// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { chooseOption } from "../../../tests/select-option";
import { DataTable } from "../../design-system";
import { localeRuntime, setLocale, t } from "../../i18n";
import { TimeZoneContext } from "../../shared/time-zone";
import { workingTimeKey } from "./working-time";

const state = vi.hoisted(() => ({ bootstrap: vi.fn(), settings: vi.fn(), saveSetting: vi.fn(), plugins: vi.fn() }));
vi.mock("../../api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../api/client")>();
  return { ...actual, api: { ...actual.api, bootstrap: () => state.bootstrap(), plugins: () => state.plugins(),
    platformSettings: () => state.settings(), updatePlatformSetting: (key: string, value: string) => state.saveSetting(key, value) } };
});
import { SettingsPage } from "./settings";

const schedule = {
  timezone: "Asia/Novosibirsk", weekdays: [0, 1, 2, 3, 4], start: "09:00", end: "18:00",
  excluded_dates: ["2026-12-25"],
  exceptions: [{ subject_sid: "S-1-5-21-100000001-200000002-300000003-1001", start_utc: "2026-12-04T06:00:00Z",
    end_utc: "2026-12-04T07:00:00Z", reason: "Fixture" }],
};
const settings = (value: typeof schedule | null) => ({ items: [
  { key: workingTimeKey, value: JSON.stringify(value) }, { key: "server.timezone", value: "Asia/Tokyo" },
] });

beforeEach(() => {
  vi.spyOn(Intl, "supportedValuesOf").mockReturnValue(["Asia/Novosibirsk", "Europe/Berlin"]);
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal("CSS", { ...globalThis.CSS, escape: (value: string) =>
    Array.from(String(value), (character) => "\\" + character.codePointAt(0)!.toString(16) + " ").join("") });
  state.bootstrap.mockResolvedValue({ principal: { role: "admin" }, capabilities: ["access.manage", "operations.view"],
    server_time_zone: "Asia/Novosibirsk" });
  state.settings.mockResolvedValue(settings(schedule));
  state.plugins.mockResolvedValue({ items: [] });
  state.saveSetting.mockImplementation(async (key: string, value: string) => {
    if (key === workingTimeKey) state.settings.mockResolvedValue(settings(JSON.parse(value)));
    return { item: { key, value } };
  });
});
afterEach(() => {
  cleanup();
  setLocale("ru");
  localStorage.clear();
  vi.restoreAllMocks();
  vi.resetAllMocks();
  vi.unstubAllGlobals();
});

function Profile({ withTable }: { withTable: boolean }) {
  const [preference, setTimeZone] = useState("host");
  const timeZone = preference === "host" ? "Asia/Novosibirsk" : preference;
  return <TimeZoneContext.Provider value={{ timeZone, timeZonePreference: preference, setTimeZone }}>
    <SettingsPage/>
    {withTable ? <DataTable columns={[{ key: "stamp", label: "Time", kind: "datetime" }]}
      rows={[{ stamp: "2026-11-14T00:00:00Z" }]} rowKey={row => row.stamp} caption="Times"/> : null}
  </TimeZoneContext.Provider>;
}

function renderSettings(withTable = false) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><Profile withTable={withTable}/></QueryClientProvider>);
}
const zone = () => screen.getByLabelText(t("operations.settings.tz_title"), { selector: "button" }) as HTMLButtonElement;
const time = (field: "start" | "end") => screen.getByRole("textbox", { name: t(`settings.workingTime.${field}`) }) as HTMLInputElement;
const save = () => screen.queryByRole("button", { name: t("operations.settings.save") });
const ready = () => waitFor(() => expect(time("start").disabled).toBe(false));

it.each(["ru", "en"] as const)("saves language only through the shared bar (%s)", async locale => {
  setLocale(locale);
  renderSettings();
  await ready();
  expect(screen.getByRole("heading", { level: 1, name: locale === "ru" ? "Общие" : "General" })).toBeTruthy();
  expect(save()).toBeNull();
  const next = locale === "ru" ? "en" : "ru";
  await userEvent.click(screen.getByRole("radio", { name: t(`shell.profile.language.${next}`) }));
  expect(localStorage.getItem("sli.locale")).toBe(locale);
  expect(screen.getByRole("status").textContent).toBe(t("settings.general.changed", { count: 1 }));
  await userEvent.click(save()!);
  await waitFor(() => expect(save()).toBeNull());
  expect(localStorage.getItem("sli.locale")).toBe(next);
  expect(localeRuntime.reload).toHaveBeenCalled();
  expect(state.saveSetting).not.toHaveBeenCalled();
});

it("uses one zone for display and the saved schedule, preserving current exceptions and excluded dates", async () => {
  renderSettings(true);
  await ready();
  expect(screen.getAllByLabelText(t("operations.settings.tz_title"), { selector: "button" })).toHaveLength(1);
  expect(zone().textContent).toBe(t("settings.general.hostZone", { offset: "UTC+7" }));
  const updated = { ...schedule, excluded_dates: ["2026-12-31"], exceptions: [...schedule.exceptions, {
    ...schedule.exceptions[0], reason: "Added while the page was open",
  }] };
  state.settings.mockResolvedValue(settings(updated));
  await chooseOption(zone(), "Europe/Berlin");
  expect(state.saveSetting).not.toHaveBeenCalled();
  await userEvent.click(save()!);
  await waitFor(() => expect(save()).toBeNull());
  expect(state.saveSetting).toHaveBeenCalledTimes(1);
  const [key, value] = state.saveSetting.mock.calls[0];
  expect(key).toBe(workingTimeKey);
  expect(JSON.parse(value)).toEqual({ ...updated, timezone: "Europe/Berlin" });
  expect(screen.getByRole("table", { name: "Times" }).textContent).toContain("01:00");

  await chooseOption(zone(), "host");
  await userEvent.click(save()!);
  await waitFor(() => expect(save()).toBeNull());
  expect(JSON.parse(state.saveSetting.mock.calls[1][1]).timezone).toBe("Asia/Novosibirsk");
});

it("saves toggled days and changed hours and supports reverting and cancelling", async () => {
  renderSettings();
  await ready();
  fireEvent.change(time("end"), { target: { value: "19:00" } });
  await userEvent.click(screen.getByRole("button", { name: t("settings.general.revert", { value: "18:00" }) }));
  expect(time("end").value).toBe("18:00");
  expect(save()).toBeNull();

  const saturday = screen.getByRole("button", { name: t("platformSettings.day.sat") });
  await userEvent.click(saturday);
  fireEvent.change(time("start"), { target: { value: "10:00" } });
  await userEvent.click(screen.getByRole("button", { name: t("settings.general.cancel") }));
  expect(saturday.getAttribute("aria-pressed")).toBe("false");
  expect(time("start").value).toBe("09:00");
  expect(save()).toBeNull();

  await userEvent.click(saturday);
  fireEvent.change(time("start"), { target: { value: "10:00" } });
  fireEvent.change(time("end"), { target: { value: "19:00" } });
  await userEvent.click(save()!);
  await waitFor(() => expect(save()).toBeNull());
  expect(JSON.parse(state.saveSetting.mock.calls[0][1])).toEqual({ ...schedule, weekdays: [0, 1, 2, 3, 4, 5],
    start: "10:00", end: "19:00" });
});

it("keeps edits available after validation and save errors", async () => {
  renderSettings();
  await ready();
  fireEvent.change(time("end"), { target: { value: "09:00" } });
  await userEvent.click(save()!);
  expect(screen.getByRole("alert").textContent).toBe(t("settings.workingTime.differentTimes"));
  expect(state.saveSetting).not.toHaveBeenCalled();

  state.saveSetting.mockRejectedValueOnce(new Error("Fixture failure"));
  fireEvent.change(time("end"), { target: { value: "19:00" } });
  await userEvent.click(save()!);
  expect((await screen.findByRole("alert")).textContent).toBe(t("settings.workingTime.saveFailed"));
  expect(time("end").value).toBe("19:00");
  await userEvent.click(save()!);
  await waitFor(() => expect(save()).toBeNull());
  expect(screen.queryByRole("alert")).toBeNull();
});

it("keeps language and timezone editable for operator while disabling working time controls", async () => {
  state.bootstrap.mockResolvedValue({ principal: { role: "operator" }, capabilities: ["access.manage", "operations.view"],
    server_time_zone: "Asia/Novosibirsk" });
  renderSettings();
  await waitFor(() => expect(time("start").value).toBe("09:00"));
  expect(time("start").disabled).toBe(true);
  expect(screen.getByRole("button", { name: t("platformSettings.day.sat") })).toHaveProperty("disabled", true);
  expect(zone().disabled).toBe(false);
  expect(screen.getByRole("radio", { name: t("shell.profile.language.en") })).toHaveProperty("disabled", false);
  expect(save()).toBeNull();

  await chooseOption(zone(), "Europe/Berlin");
  await userEvent.click(screen.getByRole("radio", { name: t(`shell.profile.language.en`) }));
  await userEvent.click(save()!);
  await waitFor(() => expect(save()).toBeNull());
  expect(zone().textContent).toContain("Berlin");
  expect(localStorage.getItem("sli.locale")).toBe("en");
  expect(state.saveSetting).not.toHaveBeenCalled();
});

it("allows viewer and settings-error users to edit language and timezone and hides working time without canRead", async () => {
  state.bootstrap.mockResolvedValue({ principal: { role: "viewer" }, capabilities: [], server_time_zone: "UTC" });
  state.settings.mockRejectedValue(new Error("403"));
  renderSettings();
  await waitFor(() => expect(zone().disabled).toBe(false));
  expect(screen.queryByRole("region", { name: t("settings.workingTime.title") })).toBeNull();
  await chooseOption(zone(), "Europe/Berlin");
  await userEvent.click(save()!);
  await waitFor(() => expect(save()).toBeNull());
  expect(zone().textContent).toContain("Берлин");
  expect(state.saveSetting).not.toHaveBeenCalled();
});

it("keeps personal settings editable when platform-settings fails for operator", async () => {
  state.bootstrap.mockResolvedValue({ principal: { role: "operator" }, capabilities: ["access.manage"], server_time_zone: "UTC" });
  state.settings.mockRejectedValue(new Error("403"));
  renderSettings();
  await screen.findByRole("alert");
  expect(zone().disabled).toBe(false);
  expect(time("start").disabled).toBe(true);
  await chooseOption(zone(), "Europe/Berlin");
  await userEvent.click(save()!);
  await waitFor(() => expect(save()).toBeNull());
  expect(zone().textContent).toContain("Берлин");
});

it("does not desync displayed timezone from active client preference when working time timezone differs", async () => {
  state.bootstrap.mockResolvedValue({ principal: { role: "admin" }, capabilities: ["access.manage"], server_time_zone: "UTC" });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  function UtcProfile() {
    const [preference, setTimeZone] = useState("host");
    const timeZone = preference === "host" ? "UTC" : preference;
    return <TimeZoneContext.Provider value={{ timeZone, timeZonePreference: preference, setTimeZone }}>
      <SettingsPage/>
    </TimeZoneContext.Provider>;
  }
  render(<QueryClientProvider client={client}><UtcProfile/></QueryClientProvider>);
  await ready();
  expect(zone().textContent).toBe(t("settings.general.hostZone", { offset: "UTC+0" }));
  await chooseOption(zone(), "Asia/Novosibirsk");
  await userEvent.click(save()!);
  await waitFor(() => expect(save()).toBeNull());
  expect(zone().textContent).toContain("Новосибирск");
});

it("does not crash when security.working_time contains corrupted JSON", async () => {
  state.settings.mockResolvedValue({ items: [{ key: workingTimeKey, value: "{corrupted-json" }] });
  renderSettings();
  await ready();
  expect(time("start").value).toBe("");
  await userEvent.click(screen.getByRole("radio", { name: t("shell.profile.language.en") }));
  await userEvent.click(save()!);
  await waitFor(() => expect(save()).toBeNull());
  expect(localStorage.getItem("sli.locale")).toBe("en");
});

it("does not create an unconfigured schedule when saving just the zone", async () => {
  state.settings.mockResolvedValue(settings(null));
  renderSettings();
  await ready();
  await chooseOption(zone(), "Europe/Berlin");
  await userEvent.click(save()!);
  await waitFor(() => expect(save()).toBeNull());
  expect(state.saveSetting).not.toHaveBeenCalled();
});

it("renders the effective default from platform settings as editable values", async () => {
  state.settings.mockResolvedValue({ items: [
    { key: workingTimeKey, source: "default", value: JSON.stringify({
      ...schedule, timezone: "Europe/Berlin", excluded_dates: [], exceptions: [],
    }) },
  ] });
  renderSettings();
  await ready();
  for (const day of ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] as const) {
    expect(screen.getByRole("button", { name: t(`platformSettings.day.${day}`) }).getAttribute("aria-pressed"))
      .toBe(String(day !== "sat" && day !== "sun"));
  }
  expect(time("start").value).toBe("09:00");
  expect(time("end").value).toBe("18:00");
  expect(save()).toBeNull();
  fireEvent.change(time("end"), { target: { value: "19:00" } });
  await userEvent.click(save()!);
  await waitFor(() => expect(save()).toBeNull());
  expect(JSON.parse(state.saveSetting.mock.calls[0][1])).toMatchObject({ weekdays: [0, 1, 2, 3, 4],
    start: "09:00", end: "19:00", timezone: "Europe/Berlin" });
});

it.each([true, false])("only links enabled modules that consume the schedule (enabled consumer: %s)", async enabled => {
  state.plugins.mockResolvedValue({ items: [
    { plugin_id: "sli.workstations", enabled: true }, { plugin_id: "sli.file-audit", enabled }, { plugin_id: "sli.ad", enabled: true },
  ] });
  renderSettings();
  await ready();
  if (enabled) expect((await screen.findByRole("link", { name: t("plugins.fileAudit") })).getAttribute("href"))
    .toBe("/app/admin/plugins/sli.file-audit");
  else expect(screen.queryByText(t("settings.general.usedBy"))).toBeNull();
  expect(screen.queryByRole("link", { name: t("plugins.workstations") })).toBeNull();
  expect(screen.queryAllByRole("link")).toHaveLength(Number(enabled));
});

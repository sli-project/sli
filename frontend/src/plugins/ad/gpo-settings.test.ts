// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest";
import { localeRuntime, setLocale } from "../../i18n";
import { displaySetting } from "./gpo-settings";

afterEach(() => { vi.restoreAllMocks(); });

it.each(["en", "ru"] as const)("formats GPO facts in %s without turning a certificate expiry into infinity", locale => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  const value = (setting_name: string, value_display: string) => displaySetting({
    id: "setting", side: "computer", category: "Account Policy", setting_name, value_display,
  }).value_display;
  expect(value("Option", "true")).toBe(locale === "en" ? "Yes" : "Да");
  expect(value("Option", "false")).toBe(locale === "en" ? "No" : "Нет");
  expect(value("MaximumPasswordAge", "0")?.toLowerCase()).toBe(locale === "en" ? "never" : "никогда");
  expect(value("MaximumPasswordAge", "42")).toMatch(/42.*(day|д)/);
  expect(value("ExpirationDate", "2126-09-15T02:08:01Z")).toMatch(/(September|сентября).*2126/);
});

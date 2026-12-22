// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest";
import { localeRuntime, setLocale } from "../../i18n";
import { displaySetting, displaySettings, projectedSettings } from "./gpo-settings";

afterEach(() => { vi.restoreAllMocks(); });

it.each(["en", "ru"] as const)("formats GPO facts in %s without turning a certificate expiry into infinity", locale => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  const value = (setting_name: string, value_display: string) => displaySetting({
    id: "setting", side: "computer", category: "Account Policy", setting_name, value_display,
  }).value_display;
  expect(value("mAximumPasswordAge", "42")).toBe(value("MaximumPasswordAge", "42"));
  const reversible = displaySetting({ id: "flag", side: "computer", category: "Account Policy",
    setting_name: "cleartextpassword", value_display: "false" });
  expect(reversible.setting_name).toBe(locale === "en" ? "Store passwords using reversible encryption"
    : "Хранить пароли с обратимым шифрованием");
  expect(reversible.value_display).toBe(value("PasswordComplexity", "0"));
  expect(value("Option", "true")).toBe(locale === "en" ? "Yes" : "Да");
  expect(value("Option", "false")).toBe(locale === "en" ? "No" : "Нет");
  expect(value("MaximumPasswordAge", "0")?.toLowerCase()).toBe(locale === "en" ? "never" : "никогда");
  expect(value("MaximumPasswordAge", "42")).toMatch(/42.*(day|д)/);
  expect(value("ExpirationDate", "2126-09-15T02:08:01Z")).toMatch(/(September|сентября).*2126/);
});

it.each(["en", "ru"] as const)("preserves template names and translates only state values in %s", locale => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  const row = { id: "demo", side: "computer" as const, category: "Display", setting_name: "BitLocker", path: "Policy",
    source_xml_path: "Extension/Policy", value_display: "Enabled\nFlag: A: Disabled\nMode: Not Configured\nNote: Enabled later" };
  for (const project of [displaySettings, projectedSettings]) {
    const result = project([row, { ...row, id: "masked", value_display: "значение скрыто" }]);
    expect(result).toHaveLength(1);
    expect(result[0]).toMatchObject({ category: "Display", setting_name: "BitLocker", path: undefined, source_xml_path: undefined,
      value_display: locale === "ru" ? "Включено\nFlag: A: Отключено\nMode: Не задано\nNote: Enabled later"
        : "Enabled\nFlag: A: Disabled\nMode: Not configured\nNote: Enabled later" });
  }
});

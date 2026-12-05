// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { localeRuntime, pluralKey, setLocale } from "./index";

beforeEach(() => { vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined); });
afterEach(() => { setLocale("ru"); vi.restoreAllMocks(); });

it.each([
  [1, "1 оценка"], [2, "2 оценки"], [4, "4 оценки"], [5, "5 оценок"], [11, "11 оценок"], [21, "21 оценка"], [22, "22 оценки"],
])("counts Russian nouns correctly for %i", (count, expected) => {
  setLocale("ru");
  expect(pluralKey("security.scenarios.review.count", count)).toBe(expected);
});

it.each([[1, "ещё 1 проверка"], [3, "ещё 3 проверки"], [5, "ещё 5 проверок"]])("counts hygiene checks for %i", (count, expected) => {
  setLocale("ru");
  expect(pluralKey("reports.ad.computers.more_checks", count)).toBe(expected);
});

it.each([[1, "1 more check"], [2, "2 more checks"], [5, "5 more checks"]])("counts English nouns for %i", (count, expected) => {
  setLocale("en");
  expect(pluralKey("reports.ad.computers.more_checks", count)).toBe(expected);
});

// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { localeRuntime, setLocale } from "../../i18n";
import {
  buildScopeOptions,
  countHourChanges,
  entryToDraft,
  isOvernightShift,
  missingScopeLabel,
  parseOuHierarchy,
  sortHourRows,
  validateHourRows,
  type DraftHourRow,
  type WorkstationLogonEntry,
} from "./workstation-hours-model";

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("workstation-hours-model", () => {
  it("parses OU hierarchy with escaped commas and includes parents up to DC=", () => {
    const nodes = parseOuHierarchy("OU=R\\,D,OU=Warehouse,DC=example,DC=test");
    expect(nodes).toEqual([
      { ou_path: "OU=R\\,D,OU=Warehouse,DC=example,DC=test", leaf: "R,D", segments: ["Warehouse", "R,D"] },
      { ou_path: "OU=Warehouse,DC=example,DC=test", leaf: "Warehouse", segments: ["Warehouse"] },
    ]);
  });

  it("builds computer and OU options and disambiguates duplicate leaf names as Parent / Child", () => {
    setLocale("ru");
    const built = buildScopeOptions([
      { station_id: "s-1", display_name: "WS-014", host_name: "ws-014.example.test", domain_id: 1, ou_dn: "OU=Dispatch,OU=Warehouse,DC=example,DC=test" },
      { station_id: "s-2", display_name: "WS-002", host_name: "ws-002.example.test", domain_id: 1, ou_dn: "OU=Dispatch,OU=Sales,DC=example,DC=test" },
      { station_id: "s-3", display_name: "", host_name: "", domain_id: 1, ou_dn: null },
    ]);
    expect(built.computers.map((c) => c.displayLabel)).toEqual(["WS-002", "WS-014"]);
    expect(built.ous.map((o) => o.optionLabel)).toEqual(["Sales", "Sales / Dispatch", "Warehouse", "Warehouse / Dispatch"]);
    expect(built.ous.find((o) => o.optionLabel === "Warehouse / Dispatch")?.scope).toEqual({
      kind: "ou",
      domain_id: 1,
      ou_path: "OU=Dispatch,OU=Warehouse,DC=example,DC=test",
    });
  });

  it("formats missing saved station as dash (no raw id) and missing OU from DN", () => {
    setLocale("ru");
    expect(missingScopeLabel({ kind: "station", station_id: "raw-uuid-1234" })).toBe("—");
    expect(missingScopeLabel({ kind: "ou", domain_id: 1, ou_path: "OU=Archive,OU=Corp,DC=example,DC=test" })).toBe("Подразделение «Archive»");
  });

  it("detects overnight shifts as valid, flags equal times and duplicates with exact Russian messages", () => {
    setLocale("ru");
    expect(isOvernightShift("20:00", "08:00")).toBe(true);
    expect(isOvernightShift("08:00", "20:00")).toBe(false);
    expect(isOvernightShift("09:00", "09:00")).toBe(false);

    const built = buildScopeOptions([
      { station_id: "s-1", display_name: "WS-014", host_name: null, domain_id: 1, ou_dn: null },
    ]);
    const saved: DraftHourRow = {
      uid: "r1", savedId: "r1", scope: { kind: "station", station_id: "s-1" },
      label: "WS-014", fromSaved: true, timezone: "UTC", weekdays: [0, 1, 2, 3, 4],
      start: "20:00", end: "08:00", include_cached_interactive: true,
    };
    const dup: DraftHourRow = {
      uid: "r2", savedId: null, scope: { kind: "station", station_id: "s-1" },
      label: "WS-014", fromSaved: false, timezone: "UTC", weekdays: [],
      start: "09:00", end: "09:00", include_cached_interactive: false,
    };
    const badTime: DraftHourRow = {
      uid: "r3", savedId: null, scope: null,
      label: "", fromSaved: false, timezone: "UTC", weekdays: [0],
      start: "25:00", end: "18:00", include_cached_interactive: false,
    };

    const { errors, firstInvalid } = validateHourRows([saved, dup, badTime], built.byKey);
    expect(errors.get("r1")).toBeUndefined();
    expect(errors.get("r2")).toEqual({
      who: "Для WS-014 время уже задано",
      weekdays: "Выберите хотя бы один день",
      end: "Начало и конец совпадают",
    });
    expect(errors.get("r3")).toEqual({
      who: "Выберите компьютер или подразделение",
      start: "Введите время, например 09:00",
    });
    expect(firstInvalid).toEqual({ uid: "r2", field: "who" });
  });

  it("sorts new empty rows first, then computers, then OUs, and counts changes accurately", () => {
    const built = buildScopeOptions([
      { station_id: "s-1", display_name: "WS-014", host_name: null, domain_id: 1, ou_dn: "OU=IT,DC=example,DC=test" },
    ]);
    const e1: WorkstationLogonEntry = { scope: { kind: "ou", domain_id: 1, ou_path: "OU=IT,DC=example,DC=test" }, timezone: "UTC", weekdays: [0], start: "09:00", end: "18:00", include_cached_interactive: false };
    const e2: WorkstationLogonEntry = { scope: { kind: "station", station_id: "s-1" }, timezone: "Asia/Bangkok", weekdays: [0, 1], start: "08:00", end: "20:00", include_cached_interactive: true };
    const d1 = entryToDraft(e1, "u1", built.byKey);
    const d2 = entryToDraft(e2, "u2", built.byKey);
    const blank: DraftHourRow = { uid: "u3", savedId: null, scope: null, label: "", fromSaved: false, timezone: "UTC", weekdays: [0], start: "09:00", end: "18:00", include_cached_interactive: false };

    expect(sortHourRows([d1, d2, blank]).map((r) => r.uid)).toEqual(["u3", "u2", "u1"]);
    const savedById = new Map([["u1", e1], ["u2", e2]]);
    expect(countHourChanges([e1, e2], [d1, d2], savedById)).toBe(0);
    expect(countHourChanges([e1, e2], [{ ...d1, end: "19:00" }, d2], savedById)).toBe(1);
    expect(countHourChanges([e1, e2], [d1, d2, blank], savedById)).toBe(1);
    expect(countHourChanges([e1, e2], [d1], savedById)).toBe(1);
  });
});

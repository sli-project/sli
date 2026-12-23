// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { en } from "./en";
import { ru } from "./ru";
import { localeRuntime, setLocale } from "./index";
import { reportMetadataText } from "./report-metadata";

beforeEach(() => { vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined); });
afterEach(() => { setLocale("ru"); vi.restoreAllMocks(); });

describe("plugin snapshot analytics metadata", () => {
  it("keeps identical translation keys for the session overlap tab", () => {
    const prefixes = ["reports.v2.vpn.connections.views.session_overlap."];
    for (const prefix of prefixes) {
      const keys = Object.keys(ru).filter((key) => key.startsWith(prefix));
      expect(keys.length).toBeGreaterThan(10);
      expect(Object.keys(en).filter((key) => key.startsWith(prefix)).sort()).toEqual(keys.sort());
    }
  });

  it("explains an empty Accounting projection explicitly in English", () => {
    setLocale("en");
    expect(reportMetadataText("vpn.connections", "limitations.overlap_no_accounting", "fallback"))
      .toBe("No Accounting data: the session projection is empty or unavailable. NPS decisions do not replace VPN sessions.");
    expect(reportMetadataText("vpn.connections", "views.session_overlap.columns.interval_quality.labels.observed", "fallback"))
      .toBe("Incomplete, observed");
  });
});

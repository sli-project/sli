// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildNavigation, isActivePath, navigationRedirect, reportWorkspace, type NavAccess } from "./navigation";
import fixture from "../../../config/navigation_v3.json";
import type { NavigationRegistryDto } from "../api/report-v2-types";
import { localeRuntime, setLocale } from "../i18n";

const registry = fixture as NavigationRegistryDto;
const entries = registry.sections.flatMap((section) => section.groups.flatMap((group) => group.entries));
const access = (reports: string[], capabilities: string[] = []): NavAccess => ({ reports: new Set(reports), capabilities: new Set(capabilities) });
const allAccess = access(entries.flatMap((entry) => entry.reports ?? []), entries.flatMap((entry) => entry.capabilities ?? []));
const items = (sections: ReturnType<typeof buildNavigation>) => sections.flatMap((section) => section.groups.flatMap((group) => group.items));

afterEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
  vi.restoreAllMocks();
});

describe("buildNavigation for beta", () => {
  it("keeps preview modules off both menus unless the server opts in", () => {
    const defaultPaths = items(buildNavigation(allAccess, registry)).map((item) => item.path);
    const previewPaths = items(buildNavigation(allAccess, { ...registry, modules_preview: true })).map((item) => item.path);
    for (const path of ["/report/file-audit.overview", "/report/workstations.overview",
      "/admin/plugins/sli.file-audit", "/admin/plugins/sli.workstations"]) {
      expect(defaultPaths).toContain(path);
      expect(previewPaths).toContain(path);
    }
    expect(previewPaths.filter(path => path.startsWith("/report/file-audit."))).toEqual(["/report/file-audit.overview"]);
    for (const path of ["/report/vpn.connections", "/admin/plugins/sli.remote-access"]) {
      expect(defaultPaths).not.toContain(path);
      expect(previewPaths).toContain(path);
    }
  });

  it.each([
    ["ru", ["Проблемы", "Изменения в домене", "Журнал событий", "Состояние AD", "Пользователи", "Компьютеры", "Групповые политики", "Файловые серверы", "Рабочие станции"], ["Состояние системы", "Агенты", "Пользователи и роли", "Оповещения", "Хранение", "Общие", "Все модули"], ["Active Directory", "Sigma", "Файловые серверы", "Рабочие станции", "Все модули"]],
    ["en", ["Problems", "Domain changes", "Event journal", "AD state", "Users", "Computers", "Group policies", "File servers", "Workstations"], ["System status", "Agents", "Users & roles", "Notifications", "Storage", "General", "All modules"], ["Active Directory", "Sigma", "File servers", "Workstations", "All modules"]],
  ] as const)("shows only the ordered beta destinations in %s even with all grants", (locale, workLabels, adminLabels, pluginLabels) => {
    vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
    setLocale(locale);
    const nav = buildNavigation(allAccess, registry);
    const placements = items(nav).map((item) => fixture.beta_entries.indexOf(item.id));
    expect(placements).not.toContain(-1);
    expect(placements).toEqual([...placements].sort((a, b) => a - b));
    const work = items(nav.filter((section) => section.id !== "admin"));
    const admin = items(nav.filter((section) => section.id === "admin"));
    expect(work.map((item) => item.label)).toEqual([...workLabels]);
    expect(work[0].path).toBe("/");
    expect(admin.map((item) => item.label)).toEqual(expect.arrayContaining([...adminLabels]));
    expect(admin).toContainEqual(expect.objectContaining({ path: "/admin/plugins/sli.ad", label: "Active Directory" }));
    expect(admin).toContainEqual(expect.objectContaining({ id: "admin-plugin-sigma", path: "/admin/plugins/sli.sigma", label: "Sigma" }));
    expect(admin).toContainEqual(expect.objectContaining({ id: "admin-plugin-file-audit", path: "/admin/plugins/sli.file-audit", label: pluginLabels[2] }));
    expect(admin).toContainEqual(expect.objectContaining({ id: "admin-plugin-workstations", path: "/admin/plugins/sli.workstations", label: pluginLabels[3] }));
    expect(admin.slice(-5).map((item) => item.label)).toEqual([...pluginLabels]);
    expect(nav.every((section) => section.groups.length && section.groups.every((group) => group.items.length))).toBe(true);
  });

  it("opens the only granted File Servers view from its single menu item", () => {
    const links = items(buildNavigation(access(["file-audit.permissions"]), registry));
    expect(links.filter(link => link.id === "file-audit").map(link => link.path)).toEqual(["/report/file-audit.permissions"]);
    expect(isActivePath("/report/file-audit.permissions", "/report/file-audit.permission-changes")).toBe(true);
  });

  it("keeps beta order when the registry is reordered and excludes unlisted additions", () => {
    const reordered = { ...registry, sections: [...registry.sections].reverse().map((section) => ({ ...section,
      groups: [...section.groups].reverse().map((group) => ({ ...group, entries: [...group.entries].reverse() })),
    })) };
    reordered.sections[0].groups[0].entries.push({ id: "extra", label: "shell.nav.problems", path: "/extra", icon: "grid", always: true });
    expect(items(buildNavigation(allAccess, reordered))).toEqual(items(buildNavigation(allAccess, registry)));
  });

  it("waits for the registry and keeps the start link without grants", () => {
    expect(buildNavigation(allAccess)).toEqual([]);
    expect(items(buildNavigation(access([]), registry)).map((item) => item.path)).toEqual(["/"]);
  });

  it("keeps existing report and capability visibility checks", () => {
    expect(items(buildNavigation(access(["security.queue"]), registry)).map((item) => item.id)).toContain("problems");
    expect(items(buildNavigation(access([], ["events.view"]), registry)).map((item) => item.id)).toContain("events");
    expect(items(buildNavigation(access(["notifications.deliveries"]), registry)).map((item) => item.path)).toEqual(["/", "/notifications"]);
    expect(items(buildNavigation(access([], ["access.manage"]), registry))).toContainEqual(expect.objectContaining({ id: "agents", path: "/agents" }));
  });

  it("hides disabled AD while keeping independently enabled GPO and no empty sections", () => {
    const nav = buildNavigation(access(["ad.users.v2", "ad.gpo.v2", "vpn.audit"]), { ...registry, enabled_plugins: ["sli.gpo"] });
    expect(items(nav).map((item) => item.path)).toEqual(["/", "/report/ad.gpo.v2"]);
    expect(nav.map((section) => section.id)).toEqual(["investigation", "group-policies"]);
  });

  it("preserves implemented status destinations for scoped users", () => {
    expect(items(buildNavigation(access([], ["access.manage"]), registry))).toContainEqual(expect.objectContaining({ id: "admin-status", path: "/admin/status", label: "Состояние системы" }));
    for (const grant of ["watch.registry", "decoys.registry"]) {
      expect(items(buildNavigation(access([grant]), registry)).map((item) => item.path)).toEqual(["/", "/admin/status"]);
    }
  });
});

describe("reportWorkspace", () => {
  it.each([
    ["ad.computers.v6", ["ad.computers.v6", "ad.computer-logons"]],
    ["vpn.connections", ["vpn.connections"]],
  ] as const)("uses the available report views for %s", (reportKey, keys) => {
    expect(reportWorkspace(reportKey)?.views?.map((view) => view.report_key)).toEqual(keys);
  });
  it("returns no workspace for standalone or unknown reports", () => {
    expect(reportWorkspace("ad.users.v2")).toBeUndefined();
    expect(reportWorkspace("synthetic.unknown")).toBeUndefined();
  });
});

describe("isActivePath", () => {
  it("matches sub-pages and keeps home exact", () => {
    expect(isActivePath("/objects", "/objects/ad_user/42")).toBe(true);
    expect(isActivePath("/", "/objects")).toBe(false);
    expect(isActivePath("/", "/")).toBe(true);
    expect(isActivePath("/events", "/events-archive")).toBe(false);
  });
});

it.each([
  ["/report/security.problems", { id: 42 }],
  ["/report/security.problems", { problem: 7, domain: 1, return_to: "/app/report/security.events.chains" }],
  ["/security-overview", { queue: "in_work", limit: 25, page: 2 }],
  ["/problems", { queue_view: "open", severity: "high", created_from: "2026-12-02T00:00:00Z", created_to: "2026-12-03T00:00:00Z" }],
])("preserves deep link filters when redirecting %s", (path, search) => {
  expect(navigationRedirect(path, search)).toEqual({ to: "/", search, replace: true });
});

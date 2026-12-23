// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { AgentItem, AgentWindowsAudit } from "../../api/client";
import { localeRuntime, setLocale, t } from "../../i18n";
import { AgentWindowsAuditStatus } from "./agent-windows-audit";

const agent: AgentItem = {
  id: "00000000-0000-4000-8000-000000000001", host_id: "00000000-0000-4000-8000-000000000002",
  host_name: "LAB-DC01", status: "active", last_seen: null, policy_revision: 3, applied_policy_revision: 3,
  certificates: [], rights_probe: {}, assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }],
};
const observation: AgentWindowsAudit = {
  policy_revision: 3, reported_at: "2026-11-15T01:19:00Z", management_state: "disabled", command_line_enabled: null,
  families: { domain_controller: { state: "missing", non_security_channels: [], required: [{
    subcategory: "kerberos_authentication_service", guid: "0cce9242-69ae-11d9-bed3-505054503030", success: true, failure: true,
    actual_success: false, actual_failure: false, state: "missing", detections: [1, 2, 5], domain_changes: false, enabled_at: null, policy_name: null,
  }] } },
};
const managedAgent: AgentItem = { ...agent, collection_policy: { state: "active", interval_seconds: 60, batch_size: 32,
  rate_limit_per_minute: 120, spool_max_bytes: 67108864, manage_windows_audit: true } };
beforeEach(() => { vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined); setLocale("ru"); });
afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); });
it.each([
  ["none", false, false, [true, false, false, false]],
  ["success", true, false, [true, true, false, false]],
  ["failure", false, true, [true, false, true, false]],
  ["both", true, true, [true, true, true, true]],
] as const)("groups current audit flags (%s) by whether they cover the required flags", (_mask, actual_success, actual_failure, matches) => {
  const requirements = [
    ["logon", false, false], ["logoff", true, false],
    ["process_creation", false, true], ["kerberos_service_ticket_operations", true, true],
  ] as const;
  const required = requirements.map(([subcategory, success, failure]) => ({
    ...observation.families.domain_controller!.required[0]!,
    guid: subcategory, subcategory, success, failure, actual_success, actual_failure,
  }));
  render(<AgentWindowsAuditStatus agent={{ ...agent, windows_audit: { ...observation, families: {
    domain_controller: { ...observation.families.domain_controller!, required },
  } } }}/>);
  expect(screen.queryAllByRole("img", { name: t("agents.auditMismatch") })).toHaveLength(matches.filter((match) => !match).length);
  fireEvent.click(screen.getByRole("button", { name: t("agents.auditMatches", { count: matches.filter(Boolean).length }) }));
  requirements.forEach(([subcategory], index) => {
    const row = screen.getByRole("button", { name: t(`agents.auditSubcategory.${subcategory}`) }).closest("tr")!;
    expect(within(row).getByRole("img", { name: t(matches[index] ? "agents.auditMatch" : "agents.auditMismatch") }).textContent)
      .toBe(matches[index] ? "✓" : "✕");
  });
});
it.each(["ru", "en"] as const)("names rare-event audit requirements without empty expanders in %s", (locale) => {
  setLocale(locale);
  const names = ["directory_service_access", "other_account_management", "authentication_policy_change", "authorization_policy_change"];
  const required = names.map((subcategory) => ({ ...observation.families.domain_controller!.required[0]!, subcategory,
    guid: subcategory, detections: [], domain_changes: false }));
  render(<AgentWindowsAuditStatus agent={{ ...agent, windows_audit: { ...observation, families: {
    domain_controller: { state: "missing", required, non_security_channels: [] },
  } } }}/>);
  const labels = locale === "ru" ? ["Доступ к службе каталогов", "Другие события управления учётными записями",
    "Изменение политики проверки подлинности", "Изменение политики авторизации"]
    : ["Directory Service Access", "Other Account Management Events", "Authentication Policy Change", "Authorization Policy Change"];
  for (const label of labels) {
    expect(screen.getByRole("cell", { name: label })).toBeTruthy();
    expect(screen.queryByRole("button", { name: label })).toBeNull();
  }
});
it.each(["ru", "en"] as const)("shows DC requirements and dependencies without GUID in table or old GPO instructions in %s", (locale) => {
  setLocale(locale);
  const { container } = render(<AgentWindowsAuditStatus agent={{ ...agent, windows_audit: observation }}/>);
  const table = screen.getByRole("table");
  expect(within(table).getAllByRole("columnheader").map((header) => header.textContent)).toEqual(
    locale === "ru" ? ["Подкатегория", "Сейчас", "Нужно"] : ["Subcategory", "Current", "Required"]);
  expect(table.textContent).toContain("✕");
  const names = ["security.problems.presentation.qw.password-brute-force.title",
    "security.problems.presentation.qw.password-spray.title", "security.problems.presentation.asrep_title"] as const;
  for (const name of names) expect(within(table).queryByText(t(name))).toBeNull();
  fireEvent.click(within(table).getByRole("button", { name: t("agents.auditSubcategory.kerberos_authentication_service") }));
  for (const name of names) expect(within(table).getByText(t(name))).toBeTruthy();
  expect(table.innerHTML).not.toMatch(/0cce9242|69ae-11d9/);
  expect(container.innerHTML).not.toMatch(/Примените GPO|gpupdate/);
});
it.each(["ru", "en"] as const)("shows confirmed time per setting in %s", (locale) => {
  setLocale(locale);
  const row = { ...observation.families.domain_controller!.required[0]!, state: "ok" as const, actual_success: true, actual_failure: true, enabled_at: "2026-11-15T01:18:00Z" };
  render(<AgentWindowsAuditStatus agent={{ ...agent, windows_audit: { ...observation, management_state: "applied", families: {
    domain_controller: { state: "ok", required: [row], non_security_channels: [] },
  } } }} timeZone="UTC"/>);
  const table = screen.getByRole("table");
  expect(within(table).queryByRole("button", { name: t("agents.auditSubcategory.kerberos_authentication_service") })).toBeNull();
  fireEvent.click(within(table).getByRole("button", { name: locale === "ru" ? "Настроено правильно: 1" : "Configured correctly: 1" }));
  expect(table.textContent).toContain("✓");
  expect(table.textContent).toMatch(locale === "ru" ? /Включено в 01:18/ : /Enabled at 01:18/);
});
it.each(["ru", "en"] as const)("shows the DC setting and its values, shows GPO and distinguishes fresh readback in %s", (locale) => {
  setLocale(locale);
  const guid = "0cce9234-69ae-11d9-bed3-505054503030";
  const row = { guid, subcategory: "other_policy_change", success: true, failure: true, actual_success: true, actual_failure: false,
    state: "managed_by_gpo" as const, policy_name: "Fixture Audit Policy" };
  const planned: AgentItem = { ...managedAgent, audit_plan_ready: true,
    windows_audit: { ...observation, dc_audit_support: "v1", families: {
      domain_controller: { state: "managed_by_gpo", required: [row], non_security_channels: [] },
    } } };
  const { rerender, container } = render(<AgentWindowsAuditStatus agent={planned} timeZone="UTC"/>);
  const table = within(screen.getByRole("table"));
  expect(table.getAllByRole("columnheader").map(cell => cell.textContent)).toEqual([
    t("agents.auditWhat"), t("agents.auditNow"), t("agents.auditNeeded"),
  ]);
  expect(table.getByText(/Fixture Audit Policy/)).toBeTruthy();
  const unnamed = (enabled: boolean, fresh: boolean) => <AgentWindowsAuditStatus agent={{ ...planned, audit_plan_ready: fresh,
    windows_audit: { ...observation, dc_audit_support: "v1", families: {
      domain_controller: { state: "managed_by_gpo", non_security_channels: [],
        required: [{ ...row, policy_name: null, actual_failure: enabled }] },
    } } }}/>;
  rerender(unnamed(false, true));
  expect(table.getByText(t("agents.auditPlan.enableThroughGpo"))).toBeTruthy();
  expect(screen.queryByText(t("agents.auditCommands"))).toBeNull();
  rerender(unnamed(false, false));
  expect(table.queryByText(t("agents.auditPlan.enableThroughGpo"))).toBeNull();
  rerender(unnamed(true, true));
  fireEvent.click(table.getByRole("button", { name: t("agents.auditMatches", { count: 1 }) }));
  expect(table.getByText(t("agents.auditPlan.managed_by_gpo"))).toBeTruthy();
  fireEvent.click(table.getByRole("button", { name: t("agents.auditMatches", { count: 1 }) }));
  expect(container.textContent).not.toContain(guid);
  const afterRestart = { ...planned, windows_audit: { ...planned.windows_audit as AgentWindowsAudit, families: {
    domain_controller: { state: "ok" as const, non_security_channels: [],
      required: [{ ...row, state: "ok" as const, actual_failure: true, enabled_at: "2026-11-15T01:18:00Z" }] },
  } } };
  rerender(<AgentWindowsAuditStatus agent={afterRestart} timeZone="UTC"/>);
  fireEvent.click(table.getByRole("button", { name: t("agents.auditMatches", { count: 1 }) }));
  expect(table.getByText(t("agents.auditEnabledAt", { time: "01:18" }), { exact: false })).toBeTruthy();
  rerender(<AgentWindowsAuditStatus agent={{ ...afterRestart, audit_plan_ready: false }} timeZone="UTC"/>);
  expect(screen.getByText(t("agents.auditWhy.staleRows"))).toBeTruthy();
  expect(table.queryByText(t("agents.auditEnabledAt", { time: "01:18" }), { exact: false })).toBeNull();
  expect(table.queryByRole("img", { name: t("agents.auditMatch") })).toBeNull();
  expect(table.queryByRole("button", { name: t("agents.auditMatches", { count: 1 }) })).toBeNull();
  rerender(<AgentWindowsAuditStatus agent={{ ...planned, audit_plan_ready: false }} timeZone="UTC"/>);
  expect(screen.queryByText(/Fixture Audit Policy/)).toBeNull();
  expect(table.queryByRole("img", { name: t("agents.auditMismatch") })).toBeNull();
});
it("names the GPO, excludes its row from commands, and copies the local GUID command", async () => {
  const writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
  const local = observation.families.domain_controller!.required[0]!;
  const row = { ...local, subcategory: "security_group_management", guid: "0cce9237-69ae-11d9-bed3-505054503030",
    state: "managed_by_gpo" as const, policy_name: "LAB Audit" };
  const { container } = render(<AgentWindowsAuditStatus agent={{ ...agent, windows_audit: { ...observation, management_state: "blocked", families: {
    domain_controller: { state: "managed_by_gpo", required: [row, local], non_security_channels: [] },
  } } }}/>);
  expect(screen.getByText("Задаёт групповая политика LAB Audit")).toBeTruthy();
  const table = screen.getByRole("table");
  fireEvent.click(within(table).getByRole("button", { name: t("agents.auditSubcategory.kerberos_authentication_service") }));
  expect(within(table).queryByText(/auditpol/)).toBeNull();
  expect(table.innerHTML).not.toMatch(/0cce9242|69ae-11d9/);
  fireEvent.click(screen.getByText(t("agents.auditCommands")));
  const expectedCommand = "auditpol /set /subcategory:{0cce9242-69ae-11d9-bed3-505054503030} /success:enable /failure:enable";
  expect(container.querySelector("details pre")?.textContent).toBe(expectedCommand);
  fireEvent.click(screen.getByRole("button", { name: t("agents.auditCopyCommands") }));
  expect(writeText).toHaveBeenCalledWith(expectedCommand);
  expect((await screen.findByRole("status")).textContent).toBe(t("agents.copied"));
  expect(container.innerHTML).not.toMatch(/Примените GPO|gpupdate/);
});

it("falls back to localized subcategory name when guid is missing", () => {
  const row = { ...observation.families.domain_controller!.required[0]!, guid: "" };
  const { container } = render(<AgentWindowsAuditStatus agent={{ ...agent, windows_audit: { ...observation, families: {
    domain_controller: { state: "missing", required: [row], non_security_channels: [] },
  } } }}/>);
  expect(container.querySelector("details pre")?.textContent).toBe(
    `auditpol /set /subcategory:"${t("agents.auditSubcategory.kerberos_authentication_service")}" /success:enable /failure:enable`,
  );
});
it("asks for confirmation with the computer name before restore", () => {
  const change = vi.fn();
  render(<AgentWindowsAuditStatus agent={{ ...managedAgent, windows_audit: observation }} change={change}/>);
  fireEvent.click(screen.getByRole("checkbox", { name: t("agents.manageWindowsAudit") }));
  fireEvent.click(screen.getByRole("button", { name: t("agents.saveAudit") }));
  expect(change).not.toHaveBeenCalled();
  expect(screen.getByRole("dialog").textContent).toContain("LAB-DC01");
  fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Вернуть как было" }));
  expect(change).toHaveBeenCalledWith("policy", { agent_id: agent.id, expected_revision: 3,
    collection_policy: { manage_windows_audit: false, audit_process_command_line: false, manage_domain_root_sacl: false } });
});
it("names the audit command when clipboard access is unavailable", async () => {
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: undefined });
  const row = { ...observation.families.domain_controller!.required[0]!, state: "missing" as const };
  render(<AgentWindowsAuditStatus agent={{ ...agent, windows_audit: { ...observation, management_state: "blocked", families: {
    domain_controller: { state: "missing", required: [row], non_security_channels: [] },
  } } }}/>);
  fireEvent.click(screen.getByText(t("agents.auditCommands")));
  fireEvent.click(screen.getByRole("button", { name: t("agents.auditCopyCommands") }));
  expect((await screen.findByRole("alert")).textContent).toBe(t("agents.auditCopyError"));
});
it("does not show stale observations as confirmed results", () => {
  render(<AgentWindowsAuditStatus agent={{ ...agent, windows_audit: { ...observation, policy_revision: 2 } }}/>);
  expect(screen.queryByText(/Включено в|Настроен/)).toBeNull();
});
it("shows unassessed audit as dashes without a separate note", () => {
  const required = ["logon", "domain_root_sacl"].map((subcategory) => ({
    ...observation.families.domain_controller!.required[0]!, guid: subcategory, subcategory,
    actual_success: null, actual_failure: null, state: "unknown" as const,
  }));
  render(<AgentWindowsAuditStatus agent={{ ...agent, windows_audit: { ...observation, families: {
    domain_controller: { state: "unknown", required, non_security_channels: [] },
  } } }}/>);
  const table = screen.getByRole("table");
  expect(within(table).getAllByRole("cell", { name: "—" })).toHaveLength(2);
  expect(screen.queryByText(/Не оценено|Not assessed/)).toBeNull();
});
it.each(["ru", "en"] as const)("requires separate AD consent before enabling domain-root audit in %s", (locale) => {
  setLocale(locale);
  const change = vi.fn();
  const row = { ...observation.families.domain_controller!.required[0]!, subcategory: "domain_root_sacl", guid: "domain_root_sacl", state: "missing" as const, detections: [], domain_changes: true };
  render(<AgentWindowsAuditStatus agent={{ ...managedAgent, windows_audit: { ...observation, families: {
    domain_controller: { state: "missing", required: [row], non_security_channels: [] },
  } } }} change={change}/>);
  expect(screen.getByRole("table").textContent).toContain(locale === "ru" ? "Запись аудита на корне домена" : "Domain root audit entry");
  const controls = within(screen.getByRole("checkbox", { name: t("agents.manageWindowsAudit") }).closest("form")!);
  fireEvent.click(controls.getByRole("button", { name: t("agents.auditSubcategory.domain_root_sacl") }));
  expect(change).not.toHaveBeenCalled();
  const dialog = screen.getByRole("dialog");
  expect(dialog.textContent).toContain("LAB-DC01");
  expect(dialog.textContent).toContain(locale === "ru" ? "изменение в Active Directory" : "change in Active Directory");
  fireEvent.click(within(dialog).getByRole("button", { name: locale === "ru" ? "Включить" : "Enable" }));
  expect(change).toHaveBeenCalledWith("policy", { agent_id: agent.id, expected_revision: 3,
    collection_policy: { manage_windows_audit: true, manage_domain_root_sacl: true } });
});
it.each(["ok", "missing", "restored"] as const)("shows the domain-root result %s", (state) => {
  const row = { ...observation.families.domain_controller!.required[0]!, subcategory: "domain_root_sacl", guid: "domain_root_sacl", state,
    actual_success: state === "ok", failure: false, actual_failure: false, detections: [], domain_changes: true,
    enabled_at: state === "ok" ? "2026-11-15T01:18:00Z" : null };
  render(<AgentWindowsAuditStatus agent={{ ...agent, windows_audit: { ...observation, families: {
    domain_controller: { state: state === "ok" ? "ok" : "missing", required: [row], non_security_channels: [] },
  } } }} timeZone="UTC"/>);
  const table = screen.getByRole("table");
  if (state === "ok") fireEvent.click(within(table).getByRole("button", { name: "Настроено правильно: 1" }));
  expect(table.textContent).toContain({ ok: "Настроен", missing: "Не настроен", restored: "Отменён" }[state]);
  if (state === "ok") expect(table.textContent).toContain("Включено в 01:18");
  expect(within(table).queryByText(/auditpol/)).toBeNull();
});
it("enables Windows audit through one setting without granting AD or command line changes", () => {
  const change = vi.fn();
  const row = { ...observation.families.domain_controller!.required[0]!, subcategory: "domain_root_sacl", guid: "domain_root_sacl" };
  render(<AgentWindowsAuditStatus agent={{ ...agent, windows_audit: { ...observation, families: {
    domain_controller: { state: "missing", required: [row], non_security_channels: [] },
  } } }} change={change}/>);
  const save = screen.getByRole("button", { name: t("agents.saveAudit") });
  expect(save).toHaveProperty("disabled", true);
  fireEvent.click(screen.getByRole("checkbox", { name: t("agents.manageWindowsAudit") }));
  expect(change).not.toHaveBeenCalled();
  fireEvent.click(save);
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(change).toHaveBeenCalledWith("policy", { agent_id: agent.id, expected_revision: 3,
    collection_policy: { manage_windows_audit: true, audit_process_command_line: false, manage_domain_root_sacl: false } });
});
it("keeps AD restore confirmation when the latest report has not arrived", () => {
  const change = vi.fn();
  render(<AgentWindowsAuditStatus agent={{ ...agent, collection_policy: { state: "active", interval_seconds: 60, batch_size: 32,
    rate_limit_per_minute: 120, spool_max_bytes: 67108864, manage_windows_audit: true, manage_domain_root_sacl: true } }} change={change}/>);
  fireEvent.click(screen.getByRole("checkbox", { name: t("agents.manageWindowsAudit") }));
  fireEvent.click(screen.getByRole("button", { name: t("agents.saveAudit") }));
  const dialog = screen.getByRole("dialog");
  expect(dialog.textContent).toContain("изменение в Active Directory");
  expect(change).not.toHaveBeenCalled();
  fireEvent.click(within(dialog).getByRole("button", { name: "Вернуть как было" }));
  expect(change).toHaveBeenCalledWith("policy", { agent_id: agent.id, expected_revision: 3,
    collection_policy: { manage_windows_audit: false, manage_domain_root_sacl: false, audit_process_command_line: false } });
});

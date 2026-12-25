// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import { FileAuditReport } from "./FileAuditReport";
import { localeRuntime, setLocale, t } from "../../i18n";
import { OverlayProvider } from "../../design-system";
import { TimeZoneContext } from "../../shared/time-zone";
import reportDefinitions from "../../../../server-dotnet/src/Sli.Server/Reporting/V2/report-definitions.json";

const mocks = vi.hoisted(() => ({ definition: vi.fn(), data: vi.fn(), detail: vi.fn(), eventAvailable: vi.fn(), agents: vi.fn(), agentAction: vi.fn(), settings: vi.fn(), access: {
  platform_owner: false, preview: false,
  subject: { type: "user", id: 1, coarse_role: "viewer" }, evaluated_at_utc: "synthetic-evaluation", capabilities: ["file-audit.view", "file-audit.export"],
  reports: ["overview", "actions", "mass-operations", "permission-changes", "access-denials", "out-of-hours", "permissions", "audit-state"].map((key) => ({
    report_key: `file-audit.${key}`, allowed: true, allowed_actions: ["view", "export"], scopes: [] as Array<Record<string, unknown>>,
  })),
} }));
vi.mock("../../api/client", async (importOriginal) => ({ ...await importOriginal<typeof import("../../api/client")>(),
  api: { reportV2Definition: mocks.definition, reportV2Data: mocks.data, reportV2Detail: mocks.detail, agents: mocks.agents,
    agentAction: mocks.agentAction, eventAvailable: mocks.eventAvailable, platformSettings: mocks.settings } }));
vi.mock("../../app/App", () => ({ useEffectiveAccess: () => mocks.access, useTimeZone: () => ({ timeZone: "UTC" }) }));
vi.mock("../../app/report-v2/ReportDenied", () => ({ ReportDenied: () => <div role="alert">Denied</div> }));

const declaration = (key = "file-audit.actions"): ReportDefinitionDto =>
  reportDefinitions.find(report => report.key === key)! as unknown as ReportDefinitionDto;
const result = (key: string, params: URLSearchParams): ReportResultDto => ({
  report_key: key, contract_id: "sli.report-result.v2", state: "ok",
  items: Array.from({ length: params.get("cursor") ? 2 : 50 }, (_, index) => ({ id: String(index), path: `Synthetic object ${params.get("cursor") ? index + 50 : index}` })),
  has_more: !params.get("cursor"), next_cursor: params.get("cursor") ? null : "synthetic-cursor",
  filtered_count: 52, metrics: [], series: {}, coverage: { state: "complete" }, filter_options: {}, limitations: [], window: { timezone: "UTC" },
});
let client: QueryClient;
function mount(initial = declaration()) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(<QueryClientProvider client={client}>
    <TimeZoneContext.Provider value={{ timeZone: "UTC", setTimeZone: () => undefined }}>
      <OverlayProvider><FileAuditReport definition={initial}/></OverlayProvider>
    </TimeZoneContext.Provider>
  </QueryClientProvider>);
}
beforeEach(() => {
  localStorage.clear();
  window.history.replaceState({}, "", "/app/report/file-audit.actions");
  mocks.definition.mockReset().mockImplementation(async (key: string) => declaration(key));
  mocks.data.mockReset().mockImplementation(async (key: string, params: URLSearchParams) => result(key, params));
  mocks.detail.mockReset();
  mocks.eventAvailable.mockReset();
  mocks.settings.mockReset();
  mocks.access.capabilities = ["file-audit.view", "file-audit.export"];
  mocks.access.platform_owner = false;
  mocks.access.preview = false;
  mocks.access.subject.coarse_role = "viewer";
  mocks.access.reports.forEach(report => { report.scopes = []; });
  mocks.agents.mockReset().mockResolvedValue({ items: [] });
  mocks.agentAction.mockReset().mockResolvedValue({ command_id: "new-check", policy_revision: 4, state: "pending" });
});
afterEach(() => { cleanup(); client?.clear(); vi.useRealTimers(); });

it("keeps the donor tab order and the same period on direct Actions links and tab switches", async () => {
  mount();
  await screen.findByRole("table", { name: t("file-audit.screen.actions") });
  const actions = screen.getByRole("tab", { name: t("file-audit.screen.actions") });
  expect(actions.getAttribute("aria-selected")).toBe("true");
  expect(screen.getAllByRole("tab").map(tab => tab.textContent)).toEqual([
    t("file-audit.screen.overview"), t("file-audit.screen.actions"), t("file-audit.tabs.mass-operations"),
    t("file-audit.tabs.permission-changes"), t("file-audit.tabs.access-denials"), t("file-audit.tabs.out-of-hours"),
    t("file-audit.screen.permissions"), t("file-audit.tabs.audit-state"),
  ]);
  const from = mocks.data.mock.calls.at(-1)?.[1].get("from");
  await userEvent.click(screen.getByRole("tab", { name: t("file-audit.screen.overview") }));
  await screen.findByRole("table", { name: t("file-audit.screen.overview") });
  expect(mocks.data.mock.calls.at(-1)?.[1].get("from")).toBe(from);
  await userEvent.click(screen.getByRole("tab", { name: t("file-audit.screen.permissions") }));
  await screen.findByRole("table", { name: t("file-audit.screen.permissions") });
  expect(mocks.data.mock.calls.at(-1)?.[1].get("from")).toBe(from);
  expect(mocks.data.mock.calls.at(-1)?.[1].get("view")).toBeNull();
  expect((screen.getByRole("checkbox", { name: t("file-audit.workspace.findings_only") }) as HTMLInputElement).checked).toBe(true);
  expect(screen.queryByText(t("period.24h"), { selector: "summary span" })).toBeNull();
});

it("defaults to audited resources and requests all nine authorized server resources on demand", async () => {
  const shares = ["LAB-Exchange", "NETLOGON", "SYSVOL", "SLIFileAuditPilot20261124$", "Design", "HR", "Reports", "QA", "Transfer"];
  const rows = shares.map((share_name, index) => ({
    id: share_name, share_name, source_name: index < 5 ? "LAB-DC01" : "fs-02.example.test",
    source_instance_id: index < 5 ? "fixture-source-1" : "fixture-source-2",
    agent_id: index < 5 ? "fixture-agent-1" : "fixture-agent-2",
    collection_scope_id: "fixture-root-" + index, path: index === 0 ? "C:\\SLI-Lab-Files\\Обмен" : "C:\\Shares\\" + share_name,
    permission_changes: index === 0 ? 0 : null, permission_change_groups: 0,
    observed_at: index === 0 ? "2026-11-28T21:13:00Z" : undefined,
    snapshot_id: index === 0 ? "41600000-0000-4000-8000-000000000004" : undefined,
    top_fact: index === 0 ? { kind: "mass", rule: "file-audit.mass-write", severity: "medium", paths: 110, id: "saved-result" } : undefined,
  }));
  mocks.data.mockImplementation(async (key, params) => {
    const items = params.get("show_all_resources") === "true" ? rows : rows.slice(0, 1);
    return { ...result(key, params), items, filtered_count: items.length, has_more: false, next_cursor: null,
      coverage: { state: "complete", audit_resources: { shares: rows.length, audited: 1 } } };
  });
  mount(declaration("file-audit.overview"));
  const table = within(await screen.findByRole("table", { name: t("file-audit.screen.overview") }));
  expect(table.getAllByRole("columnheader").map(cell => cell.textContent)).toEqual([
    t("file-audit.workspace.server"), t("file-audit.workspace.resource_path"), t("file-audit.overview.fact"),
    t("file-audit.overview.snapshot"),
  ]);
  expect(table.getAllByRole("row").slice(1)).toHaveLength(1);
  expect(table.getByText(new RegExp(t("file-audit.overview.mass_write", { count: 110 })))).toBeTruthy();
  const snapshotCell = within(table.getByRole("row", { name: /LAB-Exchange/ })).getAllByRole("cell").at(-1)!;
  const snapshotLink = new URL(within(snapshotCell).getByRole("link").getAttribute("href")!, window.location.origin);
  expect(snapshotLink.searchParams.get("object_path")).toBe(rows[0].path);
  expect(snapshotLink.searchParams.get("snapshot_id")).toBe(rows[0].snapshot_id);
  await userEvent.click(screen.getByRole("button", { name: t("file-audit.overview.show_all", { count: 9 }) }));
  await screen.findByText("NETLOGON");
  expect(screen.getAllByRole("row").slice(1)).toHaveLength(9);
  expect(screen.getByRole("link", { name: t("reports.renderer.export_csv") }).getAttribute("href")).toContain("show_all_resources=true");
  expect(mocks.data.mock.calls.at(-1)?.[1].get("cursor")).toBeNull();
});

it("gives the next action for empty Actions and Permissions tabs", async () => {
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params),
    state: "partial", items: [], has_more: false, next_cursor: null, filtered_count: 0 }));
  mount();
  expect(await screen.findByText(t("file-audit.screen.empty_actions"))).toBeTruthy();
  await userEvent.click(screen.getByRole("tab", { name: t("file-audit.screen.permissions") }));
  expect(await screen.findByText(t("file-audit.screen.empty_permissions"))).toBeTruthy();
  expect(screen.queryByText(t("file-audit.screen.empty_actions"))).toBeNull();
  expect(screen.queryByRole("columnheader")).toBeNull();
  await userEvent.click(screen.getByRole("tab", { name: t("file-audit.tabs.permission-changes") }));
  expect(await screen.findByText(t("file-audit.screen.empty_permission_changes"))).toBeTruthy();
  expect(screen.queryByRole("columnheader")).toBeNull();
});

it("shows empty permission changes from a resource link without activity filters", async () => {
  const path = "C:\\Shares\\Finance";
  const query = new URLSearchParams({ share: JSON.stringify(["fixture-agent", "fixture-source", "fixture-root"]),
    path, operation: "permissions", record_unit: "saved_event_group", period: "30d" });
  window.history.replaceState({}, "", "/app/report/file-audit.permission-changes?" + query);
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params),
    state: "partial", items: [], has_more: false, next_cursor: null, filtered_count: 0 }));
  mount(declaration("file-audit.permission-changes"));
  await screen.findByText(t("file-audit.screen.empty_permission_changes"));
  expect(screen.queryByRole("table")).toBeNull();
  expect(screen.queryByRole("textbox")).toBeNull();
  expect((mocks.data.mock.calls[0][1] as URLSearchParams).get("path")).toBe(path);
});

it("scopes Audit to servers and counts the disabled resources visible in the table", async () => {
  mocks.data.mockImplementation(async (key, params: URLSearchParams) => ({ ...result(key, params), items: [
    { id: "server", source_name: "fs.example.test", share_name: "Server share", source_kind: "server" },
    { id: "disabled-1", source_name: "fs.example.test", share_name: "Disabled share A", audit_state: "disabled", audit_reason: "policy_not_assigned" },
    { id: "disabled-2", source_name: "fs.example.test", share_name: "Disabled share B", audit_state: "disabled", audit_reason: "policy_not_assigned" },
    ...(params.has("source_kind") ? [] : [{ id: "workstation", source_name: "pc.example.test", share_name: "Workstation share", source_kind: "workstation" }]),
  ], has_more: false, next_cursor: null, filtered_count: 3 }));
  mount(declaration("file-audit.audit-state"));
  expect(await screen.findByRole("row", { name: /Server share/ })).toBeTruthy();
  expect(screen.queryByRole("row", { name: /Workstation share/ })).toBeNull();
  expect(screen.queryByRole("columnheader", { name: t("file-audit.audit.last_batch") })).toBeNull();
  expect(screen.queryByRole("columnheader", { name: t("file-audit.audit.checked") })).toBeNull();
  expect(screen.getByText(t("file-audit.audit.disabled_count", { count: "2" }))).toBeTruthy();
  expect(screen.getAllByRole("row", { name: /Disabled share/ })).toHaveLength(2);
  expect(screen.getByRole("columnheader", { name: t("systemStatus.computer") })).toBeTruthy();
});

const auditShare = {
  id: "fixture-resource", share_name: "Documents", source_name: "fs.example.test",
  agent_id: "synthetic-agent", source_instance_id: "synthetic-source", collection_scope_id: "synthetic-scope",
};

it("distinguishes server support, a verified policy and a scoped event receipt", async () => {
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [
    { ...auditShare, audit_state: "enabled", audit_checked_at: "2026-11-26T08:00:00Z" },
    { ...auditShare, id: "other", share_name: "Archive", audit_state: "enabled",
      audit_checked_at: "2026-11-26T08:00:00Z", audit_received_at: "2026-11-26T07:00:00Z" },
  ], coverage: { state: "unknown", supported_collection_mode: "server_permissions_only" } }));
  mount(declaration("file-audit.audit-state"));
  expect(await screen.findByText(t("file-audit.audit.permissionsOnly"))).toBeTruthy();
  expect(screen.getByRole("row", { name: /Documents/ }).textContent).toContain(t("file-audit.audit.noReceipt"));
  expect(screen.getByRole("row", { name: /Archive/ }).textContent).not.toContain(t("file-audit.audit.noReceipt"));
  await userEvent.click(screen.getByText(t("file-audit.audit.limits")));
  expect(screen.getByText(t("file-audit.audit.smbScope")).textContent).toContain("5168");
  expect(screen.queryByText(t("file-audit.audit.managementHint"))).toBeNull();
  expect(screen.queryByRole("button", { name: t("file-audit.resources.enable") })).toBeNull();
});

it("keeps a permitted read-only check when Windows management is unavailable", async () => {
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [
    { ...auditShare, audit_state: "disabled", check_revision: 4, audit_management_disabled: true },
  ] }));
  mount(declaration("file-audit.audit-state"));
  expect(await screen.findByText(t("file-audit.audit.managementHint"))).toBeTruthy();
  expect(screen.queryByText(t("file-audit.audit.permissionsOnly"))).toBeNull();
  expect(screen.getByRole("button", { name: t("file-audit.screen.check") })).toBeTruthy();
  expect(screen.queryByRole("checkbox")).toBeNull();
  expect(screen.queryByRole("button", { name: t("file-audit.resources.enable") })).toBeNull();
  expect(screen.queryByRole("button", { name: t("file-audit.resources.disable") })).toBeNull();
});

it("exposes only a complete restore retry and never offers a new apply", async () => {
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: ["Docs", "Archive"].map(name => ({
    ...auditShare, id: name, share_name: name, collection_scope_id: name, audit_state: "error",
    audit_can_restore: true, audit_restore_count: 2, audit_revision: 3,
  })) }));
  mount(declaration("file-audit.audit-state"));
  const retry = await screen.findByRole("button", { name: t("file-audit.resources.disable") });
  expect(screen.queryByRole("button", { name: t("file-audit.resources.enable") })).toBeNull();
  expect(screen.queryByRole("button", { name: t("file-audit.screen.check") })).toBeNull();
  await userEvent.click(within(screen.getByRole("row", { name: /Docs/ })).getByRole("checkbox"));
  expect(retry).toHaveProperty("disabled", true);
  expect(screen.getByText(t("file-audit.audit.restoreGroup"))).toBeTruthy();
  await userEvent.click(within(screen.getByRole("row", { name: /Archive/ })).getByRole("checkbox"));
  expect(retry).toHaveProperty("disabled", false);
});

it("does not suggest or submit administrative commands during role preview", async () => {
  mocks.access.preview = true;
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [
    { ...auditShare, audit_state: "disabled", check_revision: 4, audit_revision: 4 },
  ] }));
  mount(declaration("file-audit.audit-state"));
  expect(await screen.findByRole("row", { name: /Documents/ })).toBeTruthy();
  expect(screen.queryByRole("button", { name: t("file-audit.screen.check") })).toBeNull();
  expect(screen.queryByRole("button", { name: t("file-audit.resources.enable") })).toBeNull();
  expect(mocks.agentAction).not.toHaveBeenCalled();
});

it("shows the server's agent upgrade requirement on Audit", async () => {
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [{
    id: "fixture-resource", share_name: "Fixture share", audit_receipt: {
      observed_at: "2026-11-26T08:00:00Z", state: "failed", reason_code: "native_unavailable",
      check_agent_requirement: { agent_version: "26.0.136", minimum_version: "26.0.154" },
    },
  }] }));
  mount(declaration("file-audit.audit-state"));
  const row = await screen.findByRole("row", { name: /Fixture share/ });
  expect(row.textContent).toContain(t("file-audit.screen.update_agent", { version: "26.0.136", minimum: "26.0.154" }));
  expect(row.textContent).not.toContain(t("file-audit.screen.audit_unreadable"));
});

it.each([
  ["coverage_incomplete", "file-audit.screen.inventory_incomplete"],
  ["sacl_missing", "file-audit.screen.sacl_missing"],
  ["policy_missing", "file-audit.screen.audit_policy_missing"],
] as const)("names the audit check that prevented collection (%s)", async (reason, message) => {
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [{
    id: "fixture-resource", share_name: "Fixture share", audit_receipt: {
      action: "apply", observed_at: "2026-11-26T08:00:00Z", state: "partial", reason_code: reason,
    },
  }] }));
  mount(declaration("file-audit.audit-state"));
  const row = await screen.findByRole("row", { name: /Fixture share/ });
  expect(row.textContent).toContain(t(message));
});

it("shows all catalog shares and applies audit to the two confirmed selections", async () => {
  const shares = ["Finance", "Projects", "Archive", "Public", "NETLOGON", "SYSVOL"];
  const agent_id = "11111111-1111-4111-8111-111111111111";
  const source_instance_id = "synthetic-source";
  let verified = false;
  let receivedBatch = false;
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params),
    filtered_count: shares.length, has_more: false, next_cursor: null,
    items: shares.map((share_name, index) => ({
      id: share_name, share_name, source_name: "fs.example.test", path: `C:\\Shares\\${share_name}`,
      agent_id, source_instance_id, collection_scope_id: `scope:${index}`, audit_revision: 3,
      audit_state: index === 0 || verified && index <= 2 ? "enabled" : "disabled",
      audit_checked_at: index === 0 || verified && index <= 2 ? "2026-11-28T21:13:00Z" : null,
      audit_policy_revision: verified ? 4 : 3,
      audit_received_at: receivedBatch && index === 1 ? "2026-11-28T07:24:00Z" : null,
    })),
  }));
  mocks.agentAction.mockResolvedValue({ command_id: "apply-shares", policy_revision: 4, state: "pending" });
  mount(declaration("file-audit.audit-state"));
  const table = within(await screen.findByRole("table", { name: t("file-audit.tabs.audit-state") }));
  expect(table.getAllByRole("row").slice(1)).toHaveLength(6);
  expect(table.getByRole("row", { name: /Finance/ }).textContent).toContain(t("file-audit.resources.enabled"));
  expect(table.getByRole("row", { name: /Projects/ }).textContent).toContain(t("file-audit.resources.disabled"));
  expect(table.getByRole("columnheader", { name: t("file-audit.audit.checked") })).toBeTruthy();
  expect(table.queryByRole("columnheader", { name: t("file-audit.audit.last_batch") })).toBeNull();
  expect(screen.queryByText(t("period.24h"), { selector: "summary span" })).toBeNull();
  for (const share of ["Projects", "Archive"]) await userEvent.click(within(table.getByRole("row", { name: new RegExp(share) })).getByRole("checkbox"));
  expect(table.getByRole("checkbox", { name: t("file-audit.resources.selectPage") })).toHaveProperty("indeterminate", true);
  await userEvent.click(screen.getByRole("button", { name: t("file-audit.resources.enable") }));
  const dialog = within(await screen.findByRole("dialog", { name: t("file-audit.resources.enable") }));
  expect(dialog.getByText("fs.example.test · Projects")).toBeTruthy();
  expect(dialog.getByText("fs.example.test · Archive")).toBeTruthy();
  await userEvent.click(dialog.getByRole("button", { name: t("file-audit.resources.confirmEnable") }));
  await waitFor(() => expect(mocks.agentAction).toHaveBeenCalledExactlyOnceWith("file-audit", {
    agent_id, source_instance_id, expected_revision: 3, action: "apply", collection_scope_ids: ["scope:1", "scope:2"],
  }));
  expect(await table.findAllByText(t("file-audit.resources.applying"))).toHaveLength(2);
  verified = true;
  await act(() => client.invalidateQueries({ queryKey: ["report-v2", "file-audit"] }));
  const projects = within(table.getByRole("row", { name: /Projects/ }));
  expect(await projects.findByText(t("file-audit.resources.enabled"))).toBeTruthy();
  receivedBatch = true;
  await act(() => client.invalidateQueries({ queryKey: ["report-v2", "file-audit"] }));
  expect(await projects.findByRole("cell", { name: /07:24/ })).toBeTruthy();
  const columns = table.getAllByRole("columnheader").map(cell => cell.textContent);
  const cells = projects.getAllByRole("cell");
  expect(cells[columns.indexOf(t("file-audit.audit.last_batch"))].textContent).toContain("07:24");
  expect(cells[columns.indexOf(t("file-audit.audit.checked"))].textContent).toContain("21:13");
});

it("requests a check for the selected manageable resource and shows the fresh result", async () => {
  const target = { agent_id: "11111111-1111-4111-8111-111111111111", source_instance_id: "synthetic-source",
    collection_scope_id: "scope:files" };
  const observedAt = "2026-11-26T08:03:00Z";
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [{
    id: "fixture-resource", share_name: "Fixture share", ...target, check_revision: 3,
    audit_receipt: { command_id: "old-check", state: "failed", reason_code: "native_unavailable", observed_at: "2026-11-26T08:00:00Z" },
    check_receipt: mocks.agentAction.mock.calls.length ? { state: "verified", observed_at: observedAt } : undefined,
  }, { id: "other-resource", share_name: "Other share", ...target, collection_scope_id: "scope:other" }] }));
  mount(declaration("file-audit.audit-state"));
  const row = within(await screen.findByRole("row", { name: /Fixture share/ }));
  expect(row.getByText(new RegExp(t("file-audit.screen.audit_unreadable")))).toBeTruthy();
  expect(within(screen.getByRole("row", { name: /Other share/ })).queryByRole("button")).toBeNull();
  await userEvent.click(row.getByRole("button", { name: t("file-audit.screen.check") }));
  await waitFor(() => expect(mocks.agentAction).toHaveBeenCalledExactlyOnceWith("file-audit", { ...target, expected_revision: 3 }));
  expect(await row.findByText(t("file-audit.audit.check_confirmed"))).toBeTruthy();
  expect(row.getByText(/08:03/)).toBeTruthy();
  expect(row.queryByText(new RegExp(t("file-audit.screen.audit_unreadable")))).toBeNull();
});

it.each([
  ["delete", "actions", "operation", "delete"],
  ["changes", "actions", "activity", "changes"],
  ["permission-changes", "permission-changes", "operation", null],
  ["access-denials", "access-denials", "operation", null],
  ["out-of-hours", "out-of-hours", "operation", null],
] as const)("preserves the scope of a bookmarked %s filter", async (filter, target, parameter, value) => {
  window.history.replaceState({}, "", "/app/report/file-audit.actions?action_filter=" + filter);
  mount();
  await waitFor(() => expect(mocks.data.mock.calls.at(-1)?.[0]).toBe('file-audit.' + target));
  await waitFor(() => expect(mocks.data.mock.calls.at(-1)?.[1].get(parameter)).toBe(value));
});

it("applies a custom period from the header and preserves an unchanged exact boundary", async () => {
  const from = "2026-10-23T11:59:37.125Z";
  const to = "2026-10-24T11:59:37.125Z";
  window.history.replaceState({}, "", `/app/report/file-audit.actions?${new URLSearchParams({ period: "custom", from, to })}`);
  mount();
  await screen.findByRole("table");
  await userEvent.click(screen.getByLabelText(new RegExp(t("period.custom")), { selector: "summary" }));
  expect((screen.getByLabelText(t("period.from")) as HTMLInputElement).value).toBe(from.slice(0, -1).replace("T", " "));
  fireEvent.change(screen.getByLabelText(t("period.to")), { target: { value: "2026-10-24 12:30" } });
  expect(mocks.data.mock.calls.at(-1)?.[1].get("to")).toBe(to);
  await userEvent.click(screen.getByRole("button", { name: t("filters.apply") }));
  await waitFor(() => expect(mocks.data.mock.calls.at(-1)?.[1].get("to")).toBe("2026-10-24T12:30:00.000Z"));
  expect(mocks.data.mock.calls.at(-1)?.[1].get("from")).toBe(from);
});

it("expands a grouped interval across the table and links only to available targets", async () => {
  const path = "C:\\Fixture\\<name>";
  mocks.eventAvailable.mockResolvedValue(true);
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [{
    id: "group", path, operation: "permissions", source_name: "FS.example.test", event_code: 4670, journal: "Security",
    subject_name: "EXAMPLE\\operator", subject_sid: "S-1-5-21-100000001-200000002-300000003-1199",
    aggregate: { first_seen_utc: "2026-11-24T08:12:01Z", last_seen_utc: "2026-11-24T08:12:30Z", count: 7, boundary: "overlap" },
    problem_id: 12, evidence: [{ event_id: 4670, record_id: 41607, role: "primary", reference: "event_cold_facts:44" }],
  }] }));
  mount();
  const table = within(await screen.findByRole("table", { name: t("file-audit.screen.actions") }));
  expect(table.queryByRole("columnheader", { name: t("file-audit.activity.client") })).toBeNull();
  expect(table.getByText(t("file-audit.activity.in_group", { count: "7" }))).toBeTruthy();
  expect(table.getByText("EXAMPLE\\operator")).toBeTruthy();
  expect(table.getByText(path)).toBeTruthy();
  const group = table.getByText(path).closest("tr")!;
  expect(group.hasAttribute("data-clickable")).toBe(true);
  await userEvent.click(group);
  expect(table.getByRole("link", { name: t("file-audit.screen.problem_number", { id: "12" }) }).getAttribute("href"))
    .toBe("/app/report/security.problems?id=12");
  expect(table.queryByText("S-1-5-21-100000001-200000002-300000003-1199")).toBeNull();
  await userEvent.click(table.getByRole("button", { name: t("agents.technicalDetails") }));
  const sid = table.getByText("S-1-5-21-100000001-200000002-300000003-1199");
  expect(sid.closest("td")?.colSpan).toBeGreaterThan(1);
  expect(table.queryByText("4670 · 41607")).toBeNull();
  expect((await table.findByRole("link", { name: t("file-audit.activity.saved_record") })).getAttribute("href")).toBe("/app/events/44");
  expect(table.queryByRole("link", { name: t("file-audit.activity.object_permissions") })).toBeNull();
  expect(table.queryByRole("link", { name: t("file-audit.activity.compare") })).toBeNull();
  expect(screen.queryByRole("dialog")).toBeNull();
  await userEvent.click(table.getByRole("button", { name: t("file-audit.activity.collapse") }));
  expect(table.queryByText(/S-1-5-21-100000001-200000002-300000003-1199/)).toBeNull();
});

it("opens a stored mass-operation window with its own condition, counts and published problem", async () => {
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: key === "file-audit.mass-operations" ? [{
    id: "episode", operation: "write", source_name: "FS.example.test", share_name: "Finance", subject_name: "EXAMPLE\\operator",
    details: { window_start: "2026-11-24T08:12:01Z", window_end: "2026-11-24T08:17:01Z", distinct_files: 110,
      threshold: 100, window_seconds: 300 }, observation_count: 125, problem_id: 12,
    evidence: [{ path: "C:\\Finance\\report.csv" }],
  }] : [] }));
  mount();
  await userEvent.click(screen.getByRole("tab", { name: t("file-audit.tabs.mass-operations") }));
  const table = within(await screen.findByRole("table", { name: t("file-audit.tabs.mass-operations") }));
  expect(table.getByText("110")).toBeTruthy();
  expect(table.getByText("125")).toBeTruthy();
  expect(table.getByRole("link", { name: t("file-audit.screen.problem_number", { id: "12" }) }).getAttribute("href"))
    .toBe("/app/report/security.problems?id=12");
  await userEvent.click(table.getByRole("button", { name: t("file-audit.activity.expand") }));
  expect(table.getByText(t("file-audit.activity.condition_value", { count: "100", seconds: "300" }))).toBeTruthy();
  await userEvent.click(table.getByRole("button", { name: t("file-audit.activity.show_all_paths", { count: 1 }) }));
  expect(screen.getByRole("dialog").textContent).toContain("C:\\Finance\\report.csv");
});

it("labels linked problems and uses a dash for a mass operation without a problem", async () => {
  const row = { operation: "write", source_name: "dc.example.test", share_name: "Finance",
    observed_at: "2026-11-24T08:12:01Z", details: { distinct_files: 110 } };
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), has_more: false, next_cursor: null,
    filtered_count: 2, items: [{ ...row, id: "linked", problem_id: 12911 }, { ...row, id: "unlinked" }] }));
  window.history.replaceState({}, "", "/app/report/file-audit.mass-operations");
  mount(declaration("file-audit.mass-operations"));
  const table = within(await screen.findByRole("table", { name: t("file-audit.tabs.mass-operations") }));
  const link = table.getByRole("link", { name: t("file-audit.screen.problem_number", { id: "12911" }) });
  expect(link.getAttribute("href")).toBe("/app/report/security.problems?id=12911");
  const secondRow = table.getAllByRole("row").at(-1)!;
  expect(within(secondRow).getAllByRole("cell").at(-1)?.textContent).toBe("—");
});

it("collapses the 14:16 burst and puts the mass-operation paths in a drawer", async () => {
  const folder = "C:\\SLI-Lab-Files\\Обмен\\burst-20261128-101623";
  const start = "2026-11-28T14:16:23Z", end = "2026-11-28T14:16:44Z";
  const files = Array.from({ length: 110 }, (_, index) => {
    const path = folder + "\\doc-" + String(index + 1).padStart(3, "0") + ".txt";
    return { path: index === 109 ? path + ".locked" : path, old_path: index === 109 ? path : undefined,
      operation: index === 109 ? "rename" : "write", first_seen_utc: start, last_seen_utc: end };
  });
  const burst = {
    id: "burst:101623", record_unit: "file_burst", operation: "write", subject_name: "example.test\\Administrator",
    source_name: "server.example.test", share_name: "LAB-Exchange",
    path: folder, count: 110, observed_at: end, first_seen_utc: start, last_seen_utc: end,
    details: { window_start: start, window_end: end, distinct_files: 110 },
    burst: { folder, operation_counts: { write: 109, rename: 1 }, files },
  };
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [burst],
    filtered_count: 1, has_more: false, next_cursor: null }));
  mount();
  const actions = within(await screen.findByRole("table", { name: t("file-audit.screen.actions") }));
  expect(actions.getAllByRole("row")).toHaveLength(2);
  expect(actions.getByText(t("file-audit.activity.file_count_many", { count: 110 }))).toBeTruthy();
  expect(actions.getByText(folder)).toBeTruthy();
  expect(actions.getByText(/14:16:23.*14:16:44/)).toBeTruthy();
  expect(screen.queryByRole("group", { name: t("file-audit.screen.actions") })).toBeNull();
  await userEvent.click(actions.getByRole("button", { name: t("file-audit.activity.expand") }));
  const filesTable = () => within(screen.getByRole("table", { name: t("file-audit.activity.paths") }));
  expect(filesTable().getAllByRole("row")).toHaveLength(26);
  for (let page = 0; page < 4; page++) {
    const next = screen.getAllByRole("button", { name: t("table.next") }).find(button => !(button as HTMLButtonElement).disabled)!;
    await userEvent.click(next);
  }
  expect(filesTable().getByText(/doc-110\.txt → .*doc-110\.txt\.locked/)).toBeTruthy();

  await userEvent.click(screen.getByRole("tab", { name: t("file-audit.tabs.mass-operations") }));
  const mass = within(await screen.findByRole("table", { name: t("file-audit.tabs.mass-operations") }));
  await userEvent.click(mass.getByRole("button", { name: t("file-audit.activity.expand") }));
  expect(mass.getByText(folder)).toBeTruthy();
  expect(mass.getByText(/109.*1/)).toBeTruthy();
  expect(mass.queryByText(files[0].path)).toBeNull();
  await userEvent.click(mass.getByRole("button", { name: t("file-audit.activity.show_all_paths", { count: 110 }) }));
  expect(screen.getByRole("dialog")).toBeTruthy();
  expect(filesTable().getAllByRole("row")).toHaveLength(26);
});

it("shows the missing schedule without a measured count or download", async () => {
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), state: "partial",
    items: [], filtered_count: 0, coverage: { reason: "schedule_not_configured" } }));
  mount(declaration("file-audit.out-of-hours"));
  expect(await screen.findByText(t("file-audit.activity.no_schedule"))).toBeTruthy();
  expect(screen.queryByText(t("file-audit.activity.no_records"))).toBeNull();
  expect(screen.queryByRole("link", { name: t("reports.renderer.export_csv") })).toBeNull();
});

it("links authorized administrators to the working hours section", async () => {
  mocks.access.platform_owner = true;
  mocks.settings.mockResolvedValue({ items: [{ key: "security.working_time", value: "" }] });
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), state: "partial",
    items: [], filtered_count: 0, coverage: { reason: "schedule_not_configured" } }));
  mount(declaration("file-audit.out-of-hours"));
  expect((await screen.findByRole("link", { name: t("pluginPage.setHours") })).getAttribute("href")).toBe("/app/settings#working-time");
  expect(screen.queryByLabelText(t("file-audit.screen.path_search"))).toBeNull();
});

it("sends typed searches to the server and resets the cursor when using 200 rows", async () => {
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [{
    id: "client", path: "Synthetic object", client_ip: "192.0.2.1", subject_sid: "S-1-5-18",
  }] }));
  mount();
  const table = within(await screen.findByRole("table"));
  expect(table.queryByText("192.0.2.1")).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: t("table.next") }));
  await waitFor(() => expect(mocks.data.mock.calls.at(-1)?.[1].get("cursor")).toBe("synthetic-cursor"));
  await userEvent.click(screen.getByRole("radio", { name: "200" }));
  await waitFor(() => expect(mocks.data.mock.calls.at(-1)?.[1].get("limit")).toBe("200"));
  expect(mocks.data.mock.calls.at(-1)?.[1].get("cursor")).toBeNull();
  fireEvent.change(await screen.findByRole("searchbox", { name: t("file-audit.screen.path_search") }), { target: { value: "filename.txt" } });
  await waitFor(() => expect(mocks.data.mock.calls.at(-1)?.[1].get("path_search")).toBe("filename.txt"));
  fireEvent.change(await screen.findByRole("searchbox", { name: t("file-audit.screen.account_search") }), { target: { value: "EXAMPLE\\operator" } });
  await waitFor(() => expect(mocks.data.mock.calls.at(-1)?.[1].get("account_search")).toBe("EXAMPLE\\operator"));
});

it("opens the exact server and resource from the permission-change count", async () => {
  window.history.replaceState({}, "", "/app/report/file-audit.overview");
  const entry = { id: "root", path: "C:\\Fixture", source_name: "FS.example.test", share_name: "Documents",
    agent_id: "fixture-agent", source_instance_id: "fixture-source", collection_scope_id: "fixture-root",
    permission_changes: 7, permission_change_groups: 1, audit_received_at: "2026-11-24T08:12:01Z" };
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [entry] }));
  mount(declaration("file-audit.overview"));
  const row = (await screen.findByText("Documents")).closest("tr")!;
  const target = new URL(within(row).getByRole("link", { name: "7" }).getAttribute("href")!, window.location.origin);
  expect(target.pathname).toBe("/app/report/file-audit.permission-changes");
  expect(target.searchParams.get("share")).toBe(JSON.stringify(["fixture-agent", "fixture-source", "fixture-root"]));
  expect(target.searchParams.get("record_unit")).toBe("saved_event_group");
  expect(target.searchParams.get("from")).toBe(mocks.data.mock.calls.at(-1)?.[1].get("from"));
  expect(target.searchParams.get("to")).toBe(mocks.data.mock.calls.at(-1)?.[1].get("to"));
  expect(within(row).getByText("FS.example.test")).toBeTruthy();
});

it("hides stale rows and export on denial and names a failed result with retry", async () => {
  mocks.data.mockRejectedValueOnce(new ApiResponseError(403));
  mount();
  expect(await screen.findByText("Denied")).toBeTruthy();
  expect(screen.queryByRole("table")).toBeNull();
  expect(screen.queryByRole("link", { name: /CSV/ })).toBeNull();
  mocks.data.mockRejectedValueOnce(new ApiResponseError(500));
  await userEvent.click(screen.getByRole("tab", { name: t("file-audit.screen.overview") }));
  expect(await screen.findByText(t("file-audit.screen.load_error", { subject: t("file-audit.screen.overview") }))).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: t("state.retry") }));
  expect(await screen.findByRole("table")).toBeTruthy();
});

it("shows a next action for an empty successful result and keeps export independently authorized", async () => {
  mocks.access.capabilities = ["file-audit.view"];
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [], has_more: false, filtered_count: 0 }));
  mount();
  expect(await screen.findByText(t("file-audit.screen.empty_actions"))).toBeTruthy();
  expect(screen.queryByRole("table")).toBeNull();
  expect(screen.queryByRole("link", { name: /CSV/ })).toBeNull();
});

it.each(["off", "upgrade", "observed", "stale", "hidden", "preview"] as const)(
  "keeps SMB 5168 independent of share commands and reports the selected server state (%s)", async state => {
    const source = "20000000-0000-4000-8000-000000000002";
    const agent = "10000000-0000-4000-8000-000000000001";
    window.history.replaceState(null, "", "/app/report/file-audit.audit-state?source_instance_id=" + source);
    mocks.access.preview = state === "preview";
    mocks.data.mockImplementation(async (key, params) => ({
      ...result(key,params), items: ["Docs", "Archive"].map(share_name => ({ id: share_name, share_name, source_name: "fs.example.test" })),
      has_more: false, next_cursor: null, filtered_count: 2,
      filter_options: { source_instance_id: [{ label: "fs.example.test", value: source }] },
      coverage: { state: "unknown", server_spn: state === "hidden" ? undefined : {
        agent_id: agent, source_instance_id: source, expected_revision: 2, spn_revision: 1,
        enabled: state === "observed" || state === "stale", state: state === "preview" ? "off" : state,
        journal_state: "denied", policy_state: "disabled", days: [{ day: "2026-11-01", count: 7 }],
      } },
    }));
    mount(declaration("file-audit.audit-state"));
    expect(await screen.findByRole("row", { name: /Docs/ })).toBeTruthy();
    const title = t("file-audit.spn.title", { server: "fs.example.test" });
    if (state === "hidden" || state === "preview") {
      expect(screen.queryByText(text => text.includes(title))).toBeNull();
      return;
    }
    const summary = screen.getByText(text => text.includes(title));
    expect(summary.closest("tr")).toBeNull();
    await userEvent.click(summary);
    expect(screen.getByText("2026-11-01 UTC · 7")).toBeTruthy();
    const checkbox = screen.queryByRole("checkbox", { name: t("file-audit.spn.select") });
    if (state === "upgrade") {
      expect(checkbox).toBeNull();
      return;
    }
    expect(Boolean(screen.queryByText(t("file-audit.spn.denied")))).toBe(state === "observed");
    expect(mocks.agentAction).not.toHaveBeenCalled();
    await userEvent.click(checkbox!);
    expect(mocks.agentAction).not.toHaveBeenCalled();
    const enabled = state === "off";
    mocks.agentAction.mockResolvedValue({ enabled, spn_revision: 2 });
    await userEvent.click(screen.getByRole("button", { name: t(enabled ? "file-audit.spn.enable" : "file-audit.spn.disable") }));
    expect(mocks.agentAction).toHaveBeenCalledExactlyOnceWith("file-audit", {
      agent_id: agent, source_instance_id: source, action: "file_server_spn", spn_revision: 1, expected_revision: 2, enabled,
    });
  });

it.each([
  ["ru", "Слишком много файлов, аудит включён не на всех"],
  ["en", "Too many files, audit is not on for all of them"],
] as const)("says that a folder has too many files for audit (%s)", async (locale, text) => {
  const reload = vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  try {
    mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [
      { ...auditShare, id: "error", share_name: "Large share", audit_state: "error", audit_reason: "inventory_limit" },
      { id: "check", share_name: "Checked share", check_receipt: {
        observed_at: "2026-12-25T08:00:00Z", state: "failed", reason_code: "inventory_limit" } },
    ] }));
    mount(declaration("file-audit.audit-state"));
    expect((await screen.findByRole("row", { name: /Large share/ })).textContent).toContain(text);
    expect(screen.getByRole("row", { name: /Checked share/ }).textContent).not.toContain(text);
  } finally { setLocale("ru"); reload.mockRestore(); }
});

it.each([
  ["applying", "file-audit.resources.applying"],
  ["restoring", "file-audit.resources.restoring"],
] as const)("hides unfinished walk failure text while audit is %s", async (auditState, statusKey) => {
  const receipt = { action: "apply", state: "partial", reason_code: "coverage_incomplete", observed_at: "2026-12-25T08:00:00Z" };
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [{
    ...auditShare, id: auditState, share_name: "Pending share", audit_state: auditState,
    audit_reason: "coverage_incomplete", audit_receipt: receipt,
  }] }));
  mount(declaration("file-audit.audit-state"));
  const row = (await screen.findByRole("row", { name: /Pending share/ })).textContent;
  expect(row).toContain(t(statusKey));
  expect(row).not.toContain(t("file-audit.screen.inventory_incomplete"));
});

it("keeps unfinished walk failure text when audit state is error", async () => {
  const receipt = { action: "apply", state: "partial", reason_code: "coverage_incomplete", observed_at: "2026-12-25T08:00:00Z" };
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [{
    ...auditShare, id: "error", share_name: "Error share", audit_state: "error",
    audit_reason: "coverage_incomplete", audit_receipt: receipt,
  }] }));
  mount(declaration("file-audit.audit-state"));
  expect((await screen.findByRole("row", { name: /Error share/ })).textContent).toContain(t("file-audit.screen.inventory_incomplete"));
});

it("keeps agent unavailable text while audit is applying", async () => {
  mocks.data.mockImplementation(async (key, params) => ({ ...result(key, params), items: [{
    ...auditShare, id: "offline", share_name: "Offline share", audit_state: "applying",
    audit_reason: "agent_unavailable",
  }] }));
  mount(declaration("file-audit.audit-state"));
  expect((await screen.findByRole("row", { name: /Offline share/ })).textContent).toContain(t("file-audit.audit.agent_unavailable"));
});

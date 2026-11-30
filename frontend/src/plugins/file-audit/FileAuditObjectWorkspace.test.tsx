// @vitest-environment jsdom
import { chooseOption } from "../../../tests/select-option";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { FileAuditObjectWorkspace } from "./FileAuditObjectWorkspace";
import { FileAuditComparison } from "./FileAuditComparison";
import type { FileAuditDetailResult, FileAuditObservation } from "./acl";
import { t } from "../../i18n";

const state = vi.hoisted(() => ({ detail: vi.fn(), data: vi.fn(), access: { reports: [{ report_key: "file-audit.permissions", allowed: true },
  { report_key: "file-audit.actions", allowed: true }, { report_key: "file-audit.permission-changes", allowed: true },
  { report_key: "file-audit.audit-state", allowed: true }] } }));
vi.mock("../../api/client", async original => ({ ...await original<typeof import("../../api/client")>(), api: { reportV2Detail: state.detail, reportV2Data: state.data } }));
vi.mock("../../app/App", () => ({ useEffectiveAccess: () => state.access }));
vi.mock("../../app/report-v2/ReportDenied", () => ({ ReportDenied: () => <p role="alert">Denied</p> }));
const snapshot = "00000000-0000-4000-8000-000000000001";
const share = JSON.stringify(["fixture-agent", "fixture-source", "fixture-root"]);
const path = "D:\\Synthetic\\Reports";
const observation = (): FileAuditObservation => ({
  snapshot: { id: snapshot, observed_at: "2026-11-24T10:00:00Z", policy_revision: "4", scan_id: "fixture-scan", page_number: 0, has_more: false, completeness: "complete", unread_objects: 0 },
  share: { name: "Reports", path: "D:\\Synthetic", complete: true, dacl: { state: "complete", raw: "D:", flags_raw: "", aces: [] } },
  object: { path, object_type: "directory", owner_sid: "S-1-5-18", file_id: "fixture-file", sacl_protected: false,
    dacl: { state: "complete", raw: "retained-source-dacl", flags_raw: "", aces: Array.from({ length: 126 }, (_, ordinal) => ({
      ordinal, type: ordinal === 125 ? "unknown" : "allow", ace_type: ordinal === 125 ? "XA" : "A",
      sid: `S-1-5-21-100000001-200000002-300000003-${1000 + ordinal}`, mask: ordinal === 125 ? null : 0x120089, mask_raw: ordinal === 125 ? "conditional-mask" : "0x120089",
      flags: ordinal >= 100 ? ["ID", "CI"] : [], flags_raw: ordinal >= 100 ? "IDCI" : "",
      inherited: ordinal >= 100, inherit_only: false, raw: `retained-ace-${ordinal}`,
    })) }, sacl: { state: "missing", raw: null, aces: [] } },
});
const response = (): FileAuditDetailResult => ({
  contract_id: "sli.report-result.v2", report_key: "file-audit.permissions", state: "ok", items: [], has_more: false, next_cursor: null,
  filtered_count: 0, metrics: [], series: {}, coverage: {}, filter_options: {}, limitations: [], window: {},
  detail: { ...observation(), comparison: { state: "not_requested", reason: null, identity_basis: null } },
  collections: { objects: [{ id: "child", path, object_type: "directory" }], snapshots: [{ id: snapshot, observed_at: "2026-11-24T10:00:00Z" }] },
});
let client: QueryClient;
const props = () => ({ snapshotId: snapshot, objectPath: path,
  params: new URLSearchParams({ share, path, tab: "permissions", object_path: path, return_to: "/app/report/file-audit.overview", tz: "UTC" }).toString(),
  backHref: "/app/report/file-audit.overview", session: "fixture-access", pageSize: 50 });
function mount() {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(<QueryClientProvider client={client}><FileAuditObjectWorkspace {...props()}/></QueryClientProvider>);
}
beforeEach(() => {
  window.history.replaceState({}, "", `/app/report/file-audit.permissions?${new URLSearchParams({ share, snapshot_id: snapshot, object_path: path })}`);
  state.access.reports[0].allowed = true;
  state.detail.mockReset().mockImplementation(async () => response());
  state.data.mockReset().mockResolvedValue(response());
});
afterEach(() => { cleanup(); client?.clear(); });

it("keeps the selected scan in the URL and shows resource descendants in Actions", async () => {
  state.detail.mockImplementation(async () => {
    const result = response();
    result.detail!.snapshot.id = "00000000-0000-4000-8000-000000000002";
    return result;
  });
  mount();
  await userEvent.click(await screen.findByRole("tab", { name: t("file-audit.screen.actions") }));
  await screen.findByText(t("file-audit.screen.empty_actions"));
  expect((state.data.mock.calls[0][1] as URLSearchParams).get("include_nested")).toBe("true");
  expect(new URLSearchParams(window.location.search).get("snapshot_id")).toBe(snapshot);
  expect(screen.queryByRole("table")).toBeNull();
});

it("shows only the result for equal retained snapshots with no collected SMB descriptor", async () => {
  const previous = "00000000-0000-4000-8000-000000000002";
  const before = observation(), after = observation();
  before.snapshot = { ...before.snapshot, id: previous, scan_id: "prior-scan", observed_at: "2026-11-23T10:00:00Z" };
  before.share.dacl = after.share.dacl = { state: "missing", raw: null, aces: [] };
  state.detail.mockImplementation(async (_key: string, _id: string, params: URLSearchParams) => {
    const result = response();
    result.collections!.snapshots = [before.snapshot, after.snapshot];
    if (params.has("compare_snapshot_id"))
      result.detail!.comparison = { state: "available", reason: null, identity_basis: "file_id", before, after };
    return result;
  });
  window.history.replaceState({}, "", window.location.href + "&object_tab=comparison");
  mount();
  await screen.findByText(t("file-audit.compare.no_differences"));
  expect(screen.queryByRole("table")).toBeNull();
  expect(screen.queryByRole("combobox")).toBeNull();
  expect(screen.queryByRole("button", { name: t("file-audit.compare.before") })).toBeNull();
  expect(screen.queryByRole("checkbox")).toBeNull();
  expect(screen.queryByText(t("file-audit.acl.descriptor"))).toBeNull();
  expect(screen.queryByRole("link", { name: t("file-audit.compare.path_events") })).toBeNull();
});

it("opens populated folders on demand and displays a single decoded audit entry", async () => {
  const folder = `${path}\\Reports`, file = `${folder}\\example-1.txt`;
  state.detail.mockImplementation(async () => {
    const result = response();
    const audit = { ...result.detail!.object!.dacl.aces[0], type: "audit" as const, sid: "S-1-1-0",
      ace_type: "AU", mask: 0xd0047, mask_raw: "CCDCLCDTSDWDWO",
      flags: ["SA", "CI"], flags_raw: "SACI", raw: "(AU;SACI;CCDCLCDTSDWDWO;;;WD)" };
    result.detail!.object!.sacl = { state: "complete", raw: "S:", aces: [audit,
      { ...audit, ordinal: 2, mask_raw: "0x000d0047", flags: ["CI", "SA"], flags_raw: "CISA", raw: "(AU;CISA;0x000d0047;;;S-1-1-0)" }] };
    result.collections!.objects = [
      { path, object_type: "directory" }, { path: `${path}\\example.txt`, object_type: "file" }, { path: folder, object_type: "directory" },
      ...Array.from({ length: 11 }, (_, i) => ({ path: `${folder}\\example-${i + 1}.txt`, object_type: "file" })),
    ];
    return result;
  });
  mount();
  const tree = within(await screen.findByRole("navigation", { name: t("file-audit.workspace.retained_objects") }));
  expect(tree.queryByRole("button", { name: "example-1.txt" })).toBeNull();
  await userEvent.click(tree.getByRole("button", { name: t("file-audit.screen.expand_folder", { path: folder }) }));
  expect(tree.getByRole("button", { name: "example-1.txt" }).getAttribute("title")).toBe(file);
  await userEvent.click(screen.getByRole("tab", { name: t("file-audit.screen.audit") }));
  const audit = within(await screen.findByRole("table", { name: t("file-audit.acl.sacl") }));
  expect(audit.getAllByRole("row")).toHaveLength(2);
  expect(audit.getByText(new RegExp(t("file-audit.acl.right.change_permissions")))).toBeTruthy();
  expect(audit.queryByText("CCDCLCDTSDWDWO")).toBeNull();
  expect(state.data).not.toHaveBeenCalled();
});

it("pages and searches the entire retained ACL and preserves unknown ACE types", async () => {
  const view = mount();
  const acl = within(await screen.findByRole("region", { name: t("file-audit.acl.ntfs") }));
  expect(acl.getAllByRole("row")).toHaveLength(51);
  fireEvent.click(acl.getByRole("radio", { name: "200" }));
  expect(acl.getAllByRole("row")).toHaveLength(127);
  const search = acl.getByLabelText(t("file-audit.acl.search")) as HTMLInputElement;
  const lastSid = "S-1-5-21-100000001-200000002-300000003-1125";
  fireEvent.change(search, { target: { value: lastSid } });
  view.rerender(<QueryClientProvider client={client}><FileAuditObjectWorkspace {...props()}/></QueryClientProvider>);
  expect(search.value).toBe(lastSid);
  await chooseOption(acl.getByLabelText(t("file-audit.acl.filter"), { selector: "button" }), "inherited");
  expect(acl.getAllByRole("row")).toHaveLength(2);
  expect(acl.getByText("Тип XA")).toBeTruthy();
  await userEvent.click(acl.getByText("S-1-5-21-100000001-200000002-300000003-1125"));
  expect(acl.getByText("retained-ace-125")).toBeTruthy();
  const sent = state.detail.mock.calls[0][2] as URLSearchParams;
  expect(sent.getAll("share")).toEqual([share]);
  expect(sent.get("path")).toBe(path);
  expect(sent.has("return_to")).toBe(false);
  expect(sent.has("object_path")).toBe(false);
});

it("removes retained ACL values and object identity when permission access is revoked", async () => {
  const view = mount();
  await screen.findByRole("table", { name: t("file-audit.acl.ntfs") });
  state.access.reports[0].allowed = false;
  view.rerender(<QueryClientProvider client={client}><FileAuditObjectWorkspace {...props()}/></QueryClientProvider>);
  expect(await screen.findByText("Denied")).toBeTruthy();
  expect(screen.queryByRole("table")).toBeNull();
  expect(screen.queryByText(path)).toBeNull();
  expect(screen.queryByText("retained-source-dacl")).toBeNull();
});

it("keeps observed-object navigation when the requested root is missing from this snapshot page", async () => {
  state.detail.mockImplementation(async (_key: string, _id: string, params: URLSearchParams) => {
    const item = response();
    if (params.get("path") === path) item.detail!.object = null;
    else item.detail!.object!.path = `${path}\\Retained`;
    item.collections!.objects = [{ id: "retained", object_type: "directory", path: `${path}\\Retained` }];
    return item;
  });
  mount();
  await screen.findByText(text => text.includes(path) && text.includes("24.11.2026") && text.includes(t("file-audit.workspace.object_missing", { path: "", time: "" }).trim()));
  await userEvent.click(screen.getByRole("button", { name: "Retained" }));
  await screen.findByRole("table", { name: t("file-audit.acl.ntfs") });
  expect((state.detail.mock.calls.at(-1)![2] as URLSearchParams).get("path")).toBe(`${path}\\Retained`);
});

it("shows ACL header flag differences and keeps owner comparison separate from DACL", async () => {
  const before = observation(), after = observation();
  after.object!.dacl.flags_raw = "P";
  after.object!.owner_sid = "S-1-5-32-544";
  render(<FileAuditComparison comparison={{ state: "available", reason: null, identity_basis: "path", before, after }} pageSize={50}/>);
  expect(screen.getByText("P")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: t("file-audit.workspace.owner") }));
  expect(screen.getByText("S-1-5-18")).toBeTruthy();
  expect(screen.getByText("S-1-5-32-544")).toBeTruthy();
  expect(screen.queryByText("retained-source-dacl")).toBeNull();
});

it("opens comparison on the prior scan when entered directly and excludes continuation pages", async () => {
  const previous = "00000000-0000-4000-8000-000000000002";
  const continuation = "00000000-0000-4000-8000-000000000003";
  window.history.replaceState({}, "", window.location.href + "&object_tab=comparison");
  state.detail.mockImplementation(async (_key: string, _id: string, params: URLSearchParams) => {
    const result = response();
    result.collections!.snapshots = [
      { id: continuation, scan_id: "fixture-scan", observed_at: "2026-11-24T10:00:10Z", page_number: 1 },
      { id: snapshot, scan_id: "fixture-scan", observed_at: "2026-11-24T10:00:00Z", page_number: 0 },
      { id: previous, scan_id: "prior-scan", observed_at: "2026-11-24T09:40:15Z", page_number: 0 },
    ];
    if (params.get("compare_snapshot_id") === previous) {
      const before = observation();
      before.snapshot = { ...before.snapshot, id: previous, observed_at: "2026-11-24T09:40:15Z" };
      before.object!.dacl.aces[0].mask = 0x1301bf;
      before.object!.dacl.aces[0].raw = "changed-ace";
      before.object!.dacl.raw = "changed-descriptor";
      result.detail!.comparison = { state: "available", reason: null, identity_basis: "file_id", before, after: observation() };
    }
    return result;
  });
  mount();
  await screen.findByRole("region", { name: t("file-audit.compare.title") });
  expect((state.detail.mock.calls.at(-1)![2] as URLSearchParams).get("compare_snapshot_id")).toBe(previous);
  expect(screen.getByRole("columnheader", { name: t("file-audit.acl.inheritance") })).toBeTruthy();
});

// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { AgentItem } from "../../api/client";
import { t } from "../../i18n";
import { authenticationPolicyChannel, smbAuditChannel } from "./agent-actions";
import { AgentCollectionControls } from "./agent-collection-controls";

const dc = {
  module_id: "sli.windows.ad-dc", enabled: true,
  config: { source_name: "fixture-source", channels: { Security: true, System: false, "Directory Service": true }, allow_event_ids: [4624] },
};
const agent: AgentItem = {
  id: "00000000-0000-4000-8000-000000000001", host_id: "00000000-0000-4000-8000-000000000002",
  status: "active", last_seen: null, policy_revision: 7, applied_policy_revision: 6,
  assigned_modules: [dc, { module_id: "sli.ad-snapshot", enabled: false, config: { capture_seconds: 300 } }],
  certificates: [], rights_probe: {}, password_detection_domain: { status: "unconfigured", domain_id: null, domain_fqdn: null },
};

const saveButton = () => screen.getByRole("button", { name: t("agents.saveAudit") });
const edit = () => fireEvent.click(screen.getByRole("button", { name: t("agents.editCollection") }));
const input = (label: Parameters<typeof t>[0], value: string) =>
  fireEvent.change(screen.getByLabelText(t(label)), { target: { value } });

afterEach(cleanup);

it("saves channel filters, limits, domain and schedule in one revision-checked request", async () => {
  const save = vi.fn().mockResolvedValue(undefined);
  render(<AgentCollectionControls agent={agent} busy={false} save={save} timeZone="UTC"/>);
  expect(screen.getAllByText(t("agents.channels"))).toHaveLength(1);
  expect(screen.getByText("Security, Directory Service")).toBeTruthy();
  expect(screen.queryByLabelText(t("agents.allowIds"))).toBeNull();
  edit();
  expect(saveButton()).toHaveProperty("disabled", true);
  fireEvent.click(screen.getByRole("checkbox", { name: "System" }));
  input("agents.interval", "30");
  input("agents.initialReadHours", "0");
  expect(screen.getByText(t("agents.collectionAdvanced")).closest("details")?.open).toBe(false);
  fireEvent.click(screen.getByText(t("agents.collectionAdvanced")));
  input("agents.allowIds", "4624, 4625");
  input("agents.passwordDomain.fqdn", "example.test");
  input("agents.scheduleTimezone", " UTC ");
  input("agents.scheduleHours", "23, 0, 8, 8");
  expect(screen.getAllByRole("button", { name: t("agents.saveAudit") })).toHaveLength(1);
  expect(save).not.toHaveBeenCalled();
  fireEvent.click(saveButton());
  await waitFor(() => expect(save).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7,
    collection_editor: {
      limits: { interval_seconds: 30 },
      modules: [
        { module_id: "sli.ad-snapshot", enabled: false,
          config: { capture_seconds: 300, schedule: { timezone: "UTC", hours: [0, 8, 23] } } },
        { ...dc, config: { ...dc.config, allow_event_ids: [4624, 4625], initial_read_hours: 0,
          channels: { Security: true, System: true, "Directory Service": true } } },
      ],
      password_detection_domain: { fqdn: "example.test", expected_domain_id: null },
    },
  }));
  await screen.findByRole("status");
  expect(screen.queryByRole("button", { name: t("agents.saveAudit") })).toBeNull();
});

it("keeps collection search local and restores the saved IDs and collapsed view after cancellation", () => {
  const save = vi.fn();
  const view = render(<AgentCollectionControls agent={agent} busy={false} save={save} timeZone="UTC"/>);
  const log = () => screen.getByRole("button", { name: "Security" });
  expect(log().getAttribute("aria-expanded")).toBe("false");
  fireEvent.click(log());
  const name = t("events.semantic.Security:Microsoft-Windows-Security-Auditing:4624.title");
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: name } });
  expect(screen.getByText(name)).toBeTruthy();
  edit();
  expect(screen.queryByRole("searchbox")).toBeNull();
  input("agents.allowIds", "4625");
  fireEvent.click(screen.getByRole("button", { name: t("agents.cancel") }));
  expect(log().getAttribute("aria-expanded")).toBe("false");
  fireEvent.click(log());
  expect(screen.getByRole("searchbox")).toHaveProperty("value", "");
  expect(screen.getByText(name)).toBeTruthy();
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "4624" } });
  const other = { ...agent, id: "00000000-0000-4000-8000-000000000003", status: "disabled" as const,
    assigned_modules: [{ ...dc, config: { ...dc.config, allow_event_ids: [4625] } }] };
  view.rerender(<AgentCollectionControls agent={other} busy={false} save={save} timeZone="UTC"/>);
  expect(screen.queryByRole("searchbox")).toBeNull();
  expect(screen.getByRole("button", { name: t("agents.editCollection") })).toHaveProperty("disabled", true);
  fireEvent.click(log());
  expect(screen.getByRole("searchbox")).toHaveProperty("value", "");
  expect(screen.queryByText(name)).toBeNull();
  expect(screen.getByText(t("events.semantic.Security:Microsoft-Windows-Security-Auditing:4625.title"))).toBeTruthy();
  expect(save).not.toHaveBeenCalled();
});

it("enables only the additional DC channels the administrator explicitly selects", async () => {
  const save = vi.fn().mockResolvedValue(undefined);
  render(<AgentCollectionControls agent={agent} busy={false} save={save} timeZone="UTC"/>);
  expect(screen.getByText(t("agents.collectionLogs.count", { count: 1 }))).toBeTruthy();
  expect(screen.queryByText("4624")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: new RegExp(t("agents.collectionLogs.shared")) }));
  expect(screen.getByText("4624")).toBeTruthy();
  edit();
  const shell = screen.getByRole("checkbox", { name: "Microsoft-Windows-PowerShell/Operational" });
  const scheduler = screen.getByRole("checkbox", { name: "Microsoft-Windows-TaskScheduler/Operational" });
  const dns = screen.getByRole("checkbox", { name: "DNS Server" });
  for (const control of [shell, scheduler, dns]) expect(control).toHaveProperty("checked", false);
  expect(screen.getByLabelText(t("agents.allowIds"))).toHaveProperty("value", "4624");
  expect(saveButton()).toHaveProperty("disabled", true);
  fireEvent.click(shell);
  fireEvent.click(dns);
  fireEvent.click(saveButton());
  await waitFor(() => expect(save).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7,
    collection_editor: { modules: [{ ...dc, config: { ...dc.config, channels: {
      ...dc.config.channels, "Microsoft-Windows-PowerShell/Operational": true,
      "Microsoft-Windows-TaskScheduler/Operational": false, "DNS Server": true,
    } } }] },
  }));
});

it("edits the shared ID list by event name without saving on search or losing unlabelled selections", async () => {
  const save = vi.fn().mockResolvedValue(undefined);
  const module = { ...dc, config: { ...dc.config, allow_event_ids: [4624, 65535] } };
  render(<AgentCollectionControls agent={{ ...agent, assigned_modules: [module] }} busy={false} save={save} timeZone="UTC"/>);
  edit();
  fireEvent.click(screen.getByRole("button", { name: t("agents.collectionLogs.choose") }));
  const search = screen.getByRole("searchbox");
  const select = (id: string) => fireEvent.click(screen.getByRole("checkbox", { name: id }));
  fireEvent.change(search, { target: { value: t("agents.collectionLogs.security.npsGranted") } });
  expect(fireEvent.keyDown(search, { key: "Enter" })).toBe(false);
  select("6272");
  expect(screen.getByLabelText(t("agents.allowIds"))).toHaveProperty("value", "4624, 65535, 6272");
  fireEvent.change(search, { target: { value: "4624" } });
  select("4624");
  expect(screen.getByRole("status").textContent).toContain(t("agents.collectionLogs.unverifiedImpact"));
  fireEvent.change(search, { target: { value: "65535" } });
  expect(screen.getByText(t("agents.collectionLogs.noTitle"))).toBeTruthy();
  expect(save).not.toHaveBeenCalled();
  fireEvent.click(saveButton());
  await waitFor(() => expect(save).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7,
    collection_editor: { modules: [{ ...dc, config: { ...dc.config, allow_event_ids: [65535, 6272] } }] },
  }));
});

it("keeps the original order when undoing a removal and flags leaving the module defaults", () => {
  const save = vi.fn();
  const configured = { ...dc, config: { ...dc.config, allow_event_ids: [4625, 4624] } };
  const view = render(<AgentCollectionControls agent={{ ...agent, assigned_modules: [configured] }}
    busy={false} save={save} timeZone="UTC"/>);
  edit();
  fireEvent.click(screen.getByRole("button", { name: t("agents.collectionLogs.choose") }));
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "4625" } });
  const flip = () => fireEvent.click(screen.getByRole("checkbox", { name: "4625" }));
  flip();
  flip();
  expect(screen.getByLabelText(t("agents.allowIds"))).toHaveProperty("value", "4625, 4624");
  expect(saveButton()).toHaveProperty("disabled", true);
  view.unmount();

  const inherited = { ...dc, config: { ...dc.config, allow_event_ids: null } };
  render(<AgentCollectionControls agent={{ ...agent, assigned_modules: [inherited] }}
    busy={false} save={save} timeZone="UTC"/>);
  edit();
  expect(screen.queryByRole("button", { name: t("agents.collectionLogs.choose") })).toBeNull();
  input("agents.allowIds", "[]");
  expect(screen.getByText(t("agents.collectionLogs.unverifiedImpact"))).toBeTruthy();
  expect(save).not.toHaveBeenCalled();
});

it("uses [] for the last removal and preserves the loaded list on cancel", () => {
  const save = vi.fn();
  render(<AgentCollectionControls agent={agent} busy={false} save={save} timeZone="UTC"/>);
  edit();
  const picker = () => screen.queryByRole("button", { name: t("agents.collectionLogs.choose") });
  fireEvent.click(picker()!);
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "4624" } });
  fireEvent.click(screen.getByRole("checkbox", { name: "4624" }));
  const allow = screen.getByLabelText(t("agents.allowIds"));
  expect(allow).toHaveProperty("value", "[]");
  fireEvent.click(screen.getByRole("checkbox", { name: "4624" }));
  expect(saveButton()).toHaveProperty("disabled", true);
  input("agents.allowIds", "4624, bad");
  expect(picker()).toBeNull();
  expect(allow).toHaveProperty("value", "4624, bad");
  input("agents.allowIds", "");
  expect(picker()).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: t("agents.cancel") }));
  edit();
  expect(screen.getByLabelText(t("agents.allowIds"))).toHaveProperty("value", "4624");
  expect(screen.queryByRole("searchbox")).toBeNull();
  expect(save).not.toHaveBeenCalled();
});

it("allows removing an unsupported selection but never adds unsupported or independent inputs", () => {
  const save = vi.fn();
  const channels = { ...dc.config.channels, [smbAuditChannel]: true };
  const module = { ...dc, config: { ...dc.config, channels, allow_event_ids: [4624, 4625] } };
  render(<AgentCollectionControls agent={{ ...agent, dc_unavailable_event_ids: [4625, 6272], assigned_modules: [module] }}
    busy={false} save={save} timeZone="UTC"/>);
  edit();
  fireEvent.click(screen.getByRole("button", { name: t("agents.collectionLogs.choose") }));
  const search = screen.getByRole("searchbox");
  fireEvent.change(search, { target: { value: "4625" } });
  fireEvent.click(screen.getByRole("checkbox", { name: "4625" }));
  for (const id of ["4625", "6272", "3000"]) {
    fireEvent.change(search, { target: { value: id } });
    expect(screen.queryByRole("checkbox", { name: id })).toBeNull();
  }
  expect(screen.getByLabelText(t("agents.allowIds"))).toHaveProperty("value", "4624");
  expect(save).not.toHaveBeenCalled();
});

it("names only the independent journals still enabled in the draft and restores them on cancel", () => {
  const save = vi.fn();
  const channels = { ...dc.config.channels, [authenticationPolicyChannel]: true, [smbAuditChannel]: true };
  const module = { ...dc, config: { ...dc.config, channels, allow_event_ids: [] } };
  render(<AgentCollectionControls agent={{ ...agent, assigned_modules: [module] }} busy={false} save={save} timeZone="UTC"/>);
  edit();
  const help = () => document.getElementById(screen.getByLabelText(t("agents.allowIds")).getAttribute("aria-describedby")!)!.textContent;
  const auth = t("agents.collectionLogs.authentication.name");
  const smb = t("agents.collectionLogs.smb.name");
  expect(help()).toContain(auth);
  expect(help()).toContain(smb);
  fireEvent.click(screen.getByRole("checkbox", { name: authenticationPolicyChannel }));
  expect(help()).not.toContain(auth);
  expect(help()).toContain(smb);
  input("agents.allowIds", "4625");
  expect(help()).toContain(smb);
  fireEvent.click(screen.getByRole("checkbox", { name: smbAuditChannel }));
  expect(help()).toBe(t("agents.dcAllowedIdsHelp"));
  fireEvent.click(screen.getByRole("button", { name: t("agents.cancel") }));
  edit();
  expect(help()).toContain(auth);
  expect(help()).toContain(smb);
  expect(screen.getByLabelText(t("agents.allowIds"))).toHaveProperty("value", "[]");
  expect(save).not.toHaveBeenCalled();
});

it("applies the selected event IDs to expanded DC channels in the same request", async () => {
  const save = vi.fn().mockResolvedValue(undefined);
  const blocked = { ...dc, config: { ...dc.config, allow_event_ids: [] } };
  render(<AgentCollectionControls agent={{ ...agent, assigned_modules: [blocked] }} busy={false} save={save} timeZone="UTC"/>);
  expect(screen.getByText(t("agents.dcNoAllowedIds"))).toBeTruthy();
  edit();
  const allow = screen.getByLabelText(t("agents.allowIds"));
  expect(allow).toHaveProperty("value", "[]");
  expect(document.getElementById(allow.getAttribute("aria-describedby")!)).toHaveProperty("textContent", t("agents.dcAllowedIdsHelp"));
  fireEvent.click(screen.getByRole("checkbox", { name: "Microsoft-Windows-PowerShell/Operational" }));
  input("agents.allowIds", "4624, 4104");
  fireEvent.click(saveButton());
  await waitFor(() => expect(save).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7,
    collection_editor: { modules: [{ ...dc, config: { ...dc.config, allow_event_ids: [4624, 4104], channels: {
      ...dc.config.channels, "Microsoft-Windows-PowerShell/Operational": true,
      "Microsoft-Windows-TaskScheduler/Operational": false, "DNS Server": false,
    } } }] },
  }));
});

it("explains a paused DC assignment and keeps DFS Replication unavailable on an older agent", () => {
  render(<AgentCollectionControls agent={{ ...agent, dc_collection_suspended: true }} busy={false} save={vi.fn()} timeZone="UTC"/>);
  expect(screen.getByRole("alert").textContent).toBe(t("agents.dcCollectionSuspended"));
  edit();
  expect(screen.getByRole("checkbox", { name: "DFS Replication" })).toHaveProperty("disabled", true);
  expect(screen.getByRole("checkbox", { name: "Security" })).toHaveProperty("disabled", false);
});

it("blocks unsupported IDs in a legacy shape but permits correcting the list", async () => {
  const save = vi.fn().mockResolvedValue(undefined);
  render(<AgentCollectionControls agent={{ ...agent, dc_unavailable_event_ids: [1058, 2213, 6145] }} busy={false} save={save} timeZone="UTC"/>);
  edit();
  input("agents.allowIds", "4624, 02213, 6145");
  expect(screen.getByRole("alert").textContent).toBe(t("agents.dcUnsupportedIds", { ids: "2213, 6145" }));
  expect(saveButton()).toHaveProperty("disabled", true);
  input("agents.allowIds", "4624, 4702");
  expect(screen.queryByRole("alert")).toBeNull();
  fireEvent.click(saveButton());
  await waitFor(() => expect(save).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7,
    collection_editor: { modules: [{ ...dc, config: { ...dc.config, allow_event_ids: [4624, 4702] } }] },
  }));
});

it("only enables DFS Replication explicitly and preserves the signed event filter", async () => {
  const save = vi.fn().mockResolvedValue(undefined);
  render(<AgentCollectionControls agent={{ ...agent, dc_dfs_supported: true }} busy={false} save={save} timeZone="UTC"/>);
  edit();
  expect(screen.getByText(t("agents.dcCheckMsi"))).toBeTruthy();
  const dfs = screen.getByRole("checkbox", { name: "DFS Replication" });
  expect(dfs).toHaveProperty("checked", false);
  fireEvent.click(dfs);
  fireEvent.click(saveButton());
  await waitFor(() => expect(save).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7,
    collection_editor: { modules: [{ ...dc, config: { ...dc.config, channels: {
      ...dc.config.channels, "Microsoft-Windows-PowerShell/Operational": false,
      "Microsoft-Windows-TaskScheduler/Operational": false, "DNS Server": false, "DFS Replication": true,
    } } }] },
  }));
});

it("preserves other workstation filters and non-edited settings", async () => {
  const save = vi.fn().mockResolvedValue(undefined);
  const module = { module_id: "sli.workstations", enabled: true,
    config: { family_filters: { logons: { allow_event_ids: [4624] }, processes: { deny_process_paths: ["fixture-old"] } } } };
  render(<AgentCollectionControls agent={{ ...agent, assigned_modules: [module] }} busy={false} save={save} timeZone="UTC"/>);
  edit();
  fireEvent.click(screen.getByText(t("agents.collectionAdvanced")));
  const processes = within(screen.getByRole("group", { name: t("agents.family.processes") }));
  fireEvent.change(processes.getByLabelText(t("agents.denyPaths")), { target: { value: "fixture-new\n" } });
  fireEvent.click(saveButton());
  await waitFor(() => expect(save).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7, collection_editor: {
      modules: [{ ...module, config: { family_filters: { logons: { allow_event_ids: [4624] },
        processes: { deny_process_paths: ["fixture-new"] } } } }],
    },
  }));
});

it.each(["", "24", "-1", "1.5", "1,,2"])("rejects invalid snapshot hours %s", (hours) => {
  const save = vi.fn();
  render(<AgentCollectionControls agent={agent} busy={false} save={save} timeZone="UTC"/>);
  edit();
  fireEvent.click(screen.getByText(t("agents.collectionAdvanced")));
  input("agents.scheduleHours", hours);
  fireEvent.click(saveButton());
  expect(save).not.toHaveBeenCalled();
});

it("keeps failed edits for retry and blocks stale drafts when the policy changes", async () => {
  const save = vi.fn().mockRejectedValue(new Error("fixture"));
  const view = render(<AgentCollectionControls agent={agent} busy={false} save={save} timeZone="UTC"/>);
  edit();
  input("agents.interval", "15");
  fireEvent.click(saveButton());
  await waitFor(() => expect(save).toHaveBeenCalledOnce());
  expect(screen.getByLabelText(t("agents.interval"))).toHaveProperty("value", "15");
  view.rerender(<AgentCollectionControls agent={{ ...agent, policy_revision: 8 }} busy={false} save={save} timeZone="UTC"/>);
  expect(saveButton()).toHaveProperty("disabled", true);
  expect(screen.getByRole("alert").textContent).toBe(t("agents.collectionChanged"));
  fireEvent.click(screen.getByRole("button", { name: t("agents.cancel") }));
  expect(save).toHaveBeenCalledOnce();
});

it("opens domain editing from the corrective link and never lets the user replace a binding", () => {
  const save = vi.fn();
  const view = render(<AgentCollectionControls agent={agent} busy={false} save={save} timeZone="UTC" openPasswordDomain/>);
  input("agents.passwordDomain.fqdn", "example.test");
  view.rerender(<AgentCollectionControls agent={{ ...agent,
    password_detection_domain: { status: "configured", domain_id: 81, domain_fqdn: "stored.example.test" },
  }} busy={false} save={save} timeZone="UTC" openPasswordDomain/>);
  expect(screen.queryByLabelText(t("agents.passwordDomain.fqdn"))).toBeNull();
  expect(saveButton()).toHaveProperty("disabled", true);
  fireEvent.click(saveButton());
  expect(save).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: t("agents.cancel") }));
  edit();
  expect(screen.getByText("stored.example.test")).toBeTruthy();
});

it("disables NTLM without widening a three-channel assignment or losing saved keys", async () => {
  const save = vi.fn().mockResolvedValue(undefined);
  const channel = "Microsoft-Windows-NTLM/Operational";
  const assigned = { ...dc, config: { ...dc.config, channels: { ...dc.config.channels, [channel]: true } } };
  render(<AgentCollectionControls agent={{ ...agent, dc_ntlm_v1: true, assigned_modules: [assigned] }}
    busy={false} save={save} timeZone="UTC"/>);
  edit();
  fireEvent.click(screen.getByRole("checkbox", { name: channel }));
  fireEvent.click(saveButton());
  await waitFor(() => expect(save).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7,
    collection_editor: { modules: [{ ...dc, config: { ...dc.config, channels: { ...dc.config.channels, [channel]: false } } }] },
  }));
});

it("adds selected workstation integrity IDs without changing Windows audit or other event filters", async () => {
  const save = vi.fn().mockResolvedValue(undefined);
  const module = { module_id: "sli.workstations", enabled: true,
    config: { allow_event_ids: [4624, 4826], family_filters: { protection: { deny_event_ids: [4719] } } } };
  render(<AgentCollectionControls agent={{ ...agent, assigned_modules: [module], host_integrity_audit_v1: true }}
    busy={false} save={save} timeZone="UTC"/>);
  edit();
  fireEvent.click(screen.getByText(t("agents.collectionAdvanced")));
  const changes = within(screen.getByRole("group", { name: t("agents.hostIntegrity.heading") }));
  fireEvent.click(changes.getByRole("checkbox", { name: /4826/ }));
  fireEvent.click(changes.getByRole("checkbox", { name: /6423, 6424/ }));
  expect(changes.getByRole("checkbox", { name: /5038/ })).toHaveProperty("checked", false);
  fireEvent.click(saveButton());
  await waitFor(() => expect(save).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7, collection_editor: {
      modules: [{ ...module, config: { ...module.config, allow_event_ids: [4624, 6423, 6424] } }],
    },
  }));
});

it("keeps workstation session IDs out of legacy profiles and saves the explicit pair without OS changes", async () => {
  const save = vi.fn().mockResolvedValue(undefined);
  const module = { module_id: "sli.workstations", enabled: true,
    config: { allow_event_ids: [4624, 4826], family_filters: { logons: { deny_event_ids: [4625] } } } };
  render(<AgentCollectionControls agent={{ ...agent, assigned_modules: [module], workstation_sessions_v1: true }}
    busy={false} save={save} timeZone="UTC"/>);
  edit();
  fireEvent.click(screen.getByText(t("agents.collectionAdvanced")));
  const changes = within(screen.getByRole("group", { name: t("agents.auditPlan.session_connections") }));
  for (const code of [/4778/, /4779/]) {
    const item = changes.getByRole("checkbox", { name: code });
    expect(item).toHaveProperty("checked", false);
    fireEvent.click(item);
  }
  fireEvent.click(saveButton());
  await waitFor(() => expect(save).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7, collection_editor: {
      modules: [{ ...module, config: { ...module.config, allow_event_ids: [4624, 4826, 4778, 4779] } }],
    },
  }));
});

// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import definitions from "../../../../server-dotnet/src/Sli.Server/Reporting/V2/report-definitions.json";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import * as app from "../../app/App";
import { localeRuntime, setLocale, t } from "../../i18n";
import { TimeZoneContext } from "../../shared/time-zone";
import { chooseOption } from "../../../tests/select-option";
import { WorkstationHwUsbTab } from "./WorkstationHwUsbTab";
import { WorkstationsPage } from "./route";
import { WORKSTATIONS_KEY } from "./model";
import { computeStationSeverity, neutralizeCsvCell } from "./controls-helpers";
import type { WorkstationControlsDto } from "./controls-types";

const definition = { ...definitions.find((item) => item.key === WORKSTATIONS_KEY), filter_options: {} } as unknown as ReportDefinitionDto;
const from = "2026-12-16T08:00:00.000Z";
const to = "2026-12-17T08:00:00.000Z";

const STATIONS_DATA = [
  {
    station_id: "ws-it-014",
    agent_key: "ws-it-014",
    transport_agent_id: "11111111-1111-4000-8000-000000000014",
    source_instance_id: "22222222-2222-4000-8000-000000000014",
    display_name: "IT-WS-014",
    host_name: "IT-WS-014",
    domain_id: 1,
    domain_name: "corp.example",
    server_id: 101,
    operating_system: "Windows 10 Enterprise",
    operating_system_version: "10.0 (19045)",
    model: "ThinkPad T14",
    metadata_observed_at: "2026-12-17T07:00:00Z",
    agent_status: "active",
    last_seen: "2026-12-17T07:59:00Z",
    last_logon_utc: "2026-12-17T07:45:00Z",
    high_count: 3,
    policy_revision: 14,
    applied_policy_revision: 14,
    collection_state: "enabled",
    journal_available: true,
    hardware_changed: false,
    profile: { state: "supported", event_ids: [4624, 4688, 5001], channels: ["Security"] },
  },
  {
    station_id: "ws-fin-004",
    agent_key: "ws-fin-004",
    transport_agent_id: "11111111-1111-4000-8000-000000000004",
    source_instance_id: "22222222-2222-4000-8000-000000000004",
    display_name: "FIN-WS-004",
    host_name: "FIN-WS-004",
    domain_id: 1,
    domain_name: "corp.example",
    server_id: 102,
    operating_system: "Windows 11 Pro",
    operating_system_version: "26100",
    model: "HP ProDesk",
    metadata_observed_at: "2026-12-17T07:00:00Z",
    agent_status: "active",
    last_seen: "2026-12-17T07:58:00Z",
    last_logon_utc: "2026-12-17T07:30:00Z",
    high_count: 1,
    policy_revision: 14,
    applied_policy_revision: 14,
    collection_state: "enabled",
    journal_available: true,
    hardware_changed: true,
    profile: { state: "supported", event_ids: [4624, 4688, 4663], channels: ["Security"] },
  },
];

function makeControlsFixture(): WorkstationControlsDto {
  return {
    state: "ok",
    posture_summary: {
      period: "24h",
      from_utc: from,
      to_utc: to,
      total_stations: 2,
      online_stations: 2,
      offline_stations: 0,
      bitlocker_ok: 1,
      bitlocker_off: 1,
      bitlocker_unknown: 0,
      defender_ok: 1,
      defender_degraded: 1,
      defender_unknown: 0,
      secure_boot_ok: 2,
      secure_boot_off: 0,
      secure_boot_unknown: 0,
      firewall_ok: 2,
      firewall_conflict: 0,
      firewall_off: 0,
      firewall_unknown: 0,
      app_control_ok: 1,
      app_control_partial: 0,
      app_control_off: 1,
      app_control_unknown: 0,
      ad_privileged_stations: 1,
      gpo_conflict_stations: 1,
      remote_sessions_active: 1,
      audited_folders_count: 1,
      unwanted_software_hits: 2,
      promoted_signals_count: 3,
    },
    fleet_posture: [
      {
        station_id: "ws-it-014",
        agent_id: "11111111-1111-4000-8000-000000000014",
        display_name: "IT-WS-014",
        host_name: "IT-WS-014",
        domain_id: 1,
        domain_name: "corp.example",
        server_id: 101,
        source_instance_id: "22222222-2222-4000-8000-000000000014",
        operating_system: "Windows 11 Enterprise",
        collection_state: "enabled",
        last_seen_utc: "2026-12-17T07:59:00Z",
        online: true,
        ip_address: "192.0.2.14",
        last_user: "example\\operator",
        bl: "ok",
        df: "degraded",
        sb: "ok",
        fw: "ok",
        ac: "off",
        defender_flags: {
          antivirus_enabled: true,
          real_time_protection_enabled: false,
          behavior_monitor_enabled: false,
          ioav_protection_enabled: true,
          nis_enabled: true,
          tamper_protected: false,
        },
        defender_engine_version: "1.1.26110.4",
        defender_observed_at_utc: "2026-12-17T07:55:00Z",
        bitlocker_volumes: [{ mount: "C:", bitlocker: "on", system: true }],
        secure_boot: true,
        tpm_enabled: true,
        tpm_version: "2.0",
        ad_privileged_user: {
          sid: "s-1-5-21-100-500",
          display_name: "Dmitry Morozov",
          sam_account_name: "d.morozov",
          groups: ["Domain Admins"],
        },
        remote_sessions_active: 1,
        audited_folders_count: 0,
        unwanted_software_count: 1,
        agent_version: "26.0.618",
        audit_status: "blocked",
        gpo_conflict: true,
        queue_mb: 1.4,
      },
      {
        station_id: "ws-fin-004",
        agent_id: "11111111-1111-4000-8000-000000000004",
        display_name: "FIN-WS-004",
        host_name: "FIN-WS-004",
        domain_id: 1,
        domain_name: "corp.example",
        server_id: 102,
        source_instance_id: "22222222-2222-4000-8000-000000000004",
        operating_system: "Windows 11 Pro",
        collection_state: "enabled",
        last_seen_utc: "2026-12-17T07:58:00Z",
        online: true,
        bl: "off",
        df: "ok",
        sb: "ok",
        fw: "ok",
        ac: "ok",
        defender_flags: {
          antivirus_enabled: true,
          real_time_protection_enabled: true,
          behavior_monitor_enabled: true,
          ioav_protection_enabled: true,
          nis_enabled: true,
          tamper_protected: true,
        },
        defender_engine_version: "1.1.26110.4",
        defender_observed_at_utc: "2026-12-17T07:55:00Z",
        bitlocker_volumes: [{ mount: "C:", bitlocker: "off", system: true }],
        secure_boot: true,
        tpm_enabled: true,
        tpm_version: "2.0",
        ad_privileged_user: null,
        remote_sessions_active: 0,
        audited_folders_count: 1,
        unwanted_software_count: 1,
        agent_version: "26.0.618",
        audit_status: "applied",
        gpo_conflict: false,
        queue_mb: 0.4,
      },
    ],
    remote_sessions: [
      {
        station_id: "ws-it-014",
        station_name: "IT-WS-014",
        kind: "rdp",
        event_id: 4624,
        user: "d.morozov",
        source_ip: "198.51.100.14",
        detail: "RDP LogonType 10",
        process_name: null,
        share_name: null,
        observed_at_utc: "2026-12-17T07:50:00Z",
        active: true,
      },
    ],
    fleet_software: [
      {
        station_id: "ws-fin-004",
        station_name: "FIN-WS-004",
        scope: "user:s-1-5-21-100-1001",
        entry_id: "chatgpt-desktop",
        name: "ChatGPT Desktop",
        version: "1.2026.11",
        publisher: "OpenAI",
        location: "C:\\Users\\e.orlova\\AppData\\Local\\Programs\\ChatGPT\\ChatGPT.exe",
        category_id: "ai",
        category_name_en: "Shadow AI & Local LLMs",
        category_name_ru: "ИИ-клиенты и локальные LLM (Shadow AI)",
        severity: "high",
        matched_pattern: "ChatGPT",
        excepted: false,
        exception_id: null,
        source_type: "inventory",
      },
      {
        station_id: "ws-it-014",
        station_name: "IT-WS-014",
        scope: "process",
        entry_id: "4688:991",
        name: "rustdesk.exe",
        version: null,
        publisher: "unsigned",
        location: "C:\\Users\\d.morozov\\AppData\\Local\\Temp\\rustdesk.exe",
        category_id: "rmm",
        category_name_en: "Remote Access (RMM)",
        category_name_ru: "Удалённый доступ (RMM)",
        severity: "high",
        matched_pattern: "RustDesk",
        excepted: false,
        exception_id: null,
        source_type: "process",
        observed_at_utc: "2026-12-17T07:40:00Z",
      },
    ],
    unwanted_categories: [
      {
        category_id: "rmm",
        display_name_en: "Remote Access (RMM)",
        display_name_ru: "Удалённый доступ (RMM)",
        severity: "high",
        enabled: true,
        action_mode: "prohibited",
        patterns: ["AnyDesk", "RustDesk", "TeamViewer"],
        sort_order: 1,
        updated_at_utc: "2026-12-17T06:00:00Z",
        updated_by: "admin",
        hit_count: 1,
        station_count: 1,
        exceptions: [],
      },
      {
        category_id: "tunnels",
        display_name_en: "Tunnels & Proxies",
        display_name_ru: "Туннели и прокси",
        severity: "critical",
        enabled: true,
        action_mode: "prohibited",
        patterns: ["ngrok", "cloudflared"],
        sort_order: 2,
        updated_at_utc: null,
        updated_by: null,
        hit_count: 0,
        station_count: 0,
        exceptions: [],
      },
      {
        category_id: "offensive",
        display_name_en: "Security Scanners & Dumpers",
        display_name_ru: "Сканеры и утилиты ИБ",
        severity: "critical",
        enabled: true,
        action_mode: "prohibited",
        patterns: ["Mimikatz", "Nmap"],
        sort_order: 3,
        updated_at_utc: null,
        updated_by: null,
        hit_count: 0,
        station_count: 0,
        exceptions: [],
      },
      {
        category_id: "ai",
        display_name_en: "Shadow AI & Local LLMs",
        display_name_ru: "ИИ-клиенты и локальные LLM (Shadow AI)",
        severity: "high",
        enabled: true,
        action_mode: "prohibited",
        patterns: ["ChatGPT", "Claude", "Ollama"],
        sort_order: 4,
        updated_at_utc: null,
        updated_by: null,
        hit_count: 1,
        station_count: 1,
        exceptions: [],
      },
      {
        category_id: "cloud",
        display_name_en: "Personal Cloud & DLP",
        display_name_ru: "Личные облака и мессенджеры",
        severity: "medium",
        enabled: true,
        action_mode: "review",
        patterns: ["MegaSync", "rclone"],
        sort_order: 5,
        updated_at_utc: null,
        updated_by: null,
        hit_count: 0,
        station_count: 0,
        exceptions: [],
      },
      {
        category_id: "p2p",
        display_name_en: "Torrents & Miners",
        display_name_ru: "Торренты и майнеры",
        severity: "high",
        enabled: true,
        action_mode: "prohibited",
        patterns: ["qBittorrent", "XMRig"],
        sort_order: 6,
        updated_at_utc: null,
        updated_by: null,
        hit_count: 0,
        station_count: 0,
        exceptions: [],
      },
      {
        category_id: "unsigned_user",
        display_name_en: "Unsigned User-Profile Binaries",
        display_name_ru: "Неподписанное ПО в профиле",
        severity: "high",
        enabled: true,
        action_mode: "prohibited",
        patterns: ["*\\AppData\\*.exe"],
        sort_order: 7,
        updated_at_utc: null,
        updated_by: null,
        hit_count: 0,
        station_count: 0,
        exceptions: [],
      },
    ],
    folder_audits: {
      targets: [
        {
          target_id: "aaaaaaaa-aaaa-4000-8000-000000000001",
          agent_id: "11111111-1111-4000-8000-000000000004",
          station_key: "ws-fin-004",
          station_name: "FIN-WS-004",
          domain_id: 1,
          local_path: "C:\\Finance\\Keys",
          recursive: true,
          audit_read: true,
          audit_write_delete: true,
          audit_permissions: true,
          audit_denials: true,
          status: "active",
          status_detail: null,
          created_at_utc: "2026-12-16T10:00:00Z",
          created_by: "admin",
          updated_at_utc: "2026-12-16T10:01:00Z",
          recent_event_count: 1,
        },
      ],
      events: [
        {
          event_id: "ev-4663-1",
          station_id: "ws-fin-004",
          station_name: "FIN-WS-004",
          target_id: "aaaaaaaa-aaaa-4000-8000-000000000001",
          event_kind: 4663,
          path: "C:\\Finance\\Keys\\bank_key.p12",
          actor: "svc_helpdesk",
          access_mask: "0x1",
          process_name: "powershell.exe",
          outcome: "success",
          observed_at_utc: "2026-12-17T07:51:00Z",
        },
      ],
    },
    hardware_usb: {
      hardware_changes: [
        {
          id: "hw-1",
          station_id: "ws-fin-004",
          station_name: "FIN-WS-004",
          observed_at_utc: "2026-12-17T06:30:00Z",
          section: "memory",
          component: "DIMM B2",
          kind: "changed",
          field: "size",
          before: 17179869184,
          after: 8589934592,
          severity: "medium",
        },
      ],
      usb_events: [
        {
          event_id: "usb-6423-1",
          station_id: "ws-it-014",
          station_name: "IT-WS-014",
          event_kind: 6423,
          device_id: "USBSTOR\\DISK&VEN_KINGSTON",
          device_description: "Kingston DataTraveler",
          class_name: "DiskDrive",
          class_id: null,
          location: "Port_#0001",
          observed_at_utc: "2026-12-17T07:20:00Z",
        },
      ],
    },
    promoted_signals: [
      {
        signal_key: "defender_tampered",
        event_ids: [5001, 5007],
        severity: "critical",
        title_en: "Windows Defender protection disabled or modified",
        title_ru: "Защита Windows Defender отключена или изменена",
        count: 2,
        stations_affected: 1,
        latest_at_utc: "2026-12-17T07:52:00Z",
        powershell_command: "Get-MpComputerStatus",
        sample_events: [
          {
            event_id: "ev-5001-1",
            station_id: "ws-it-014",
            station_name: "IT-WS-014",
            event_kind: 5001,
            target: "Real-Time Protection",
            observed_at_utc: "2026-12-17T07:52:00Z",
          },
        ],
      },
      {
        signal_key: "folder_audit_access",
        event_ids: [4663, 4670],
        severity: "medium",
        title_en: "Audited folder access or ACL change",
        title_ru: "Доступ к контролируемой папке или изменение ACL",
        count: 1,
        stations_affected: 1,
        latest_at_utc: "2026-12-17T07:51:00Z",
        powershell_command: "Get-AuditPol /subcategory:'File System'",
        sample_events: [
          {
            event_id: "ev-4663-1",
            station_id: "ws-fin-004",
            station_name: "FIN-WS-004",
            event_kind: 4663,
            target: "C:\\Finance\\Keys\\bank_key.p12",
            observed_at_utc: "2026-12-17T07:51:00Z",
          },
        ],
      },
    ],
  };
}

let client: QueryClient;
let controlsState: WorkstationControlsDto;
let controlsTimeout: boolean;
let isAdmin: boolean;
let calls: Array<{ method: string; path: string; body?: unknown }>;

beforeEach(() => {
  controlsState = makeControlsFixture();
  controlsTimeout = false;
  isAdmin = true;
  calls = [];
  localStorage.clear();
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  vi.spyOn(app, "useEffectiveAccess").mockImplementation(
    () =>
      ({
        platform_owner: isAdmin,
        subject: { type: "session", id: 7, username: isAdmin ? "admin" : "viewer", coarse_role: isAdmin ? "admin" : "operator" },
        evaluated_at_utc: "v1",
        capabilities: isAdmin ? ["workstations.read", "access.manage"] : ["workstations.read"],
        reports: [{ report_key: WORKSTATIONS_KEY, allowed: true }],
      }) as unknown as ReturnType<typeof app.useEffectiveAccess>,
  );
  vi.spyOn(app, "useTimeZone").mockReturnValue({ timeZone: "UTC", setTimeZone: vi.fn() } as ReturnType<typeof app.useTimeZone>);

  window.history.replaceState(null, "", `/app/report/workstations.overview?period=custom&from=${from}&to=${to}`);

  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), window.location.origin);
      const method = (init?.method ?? "GET").toUpperCase();
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ method, path: url.pathname, body });

      if (url.pathname === `/api/v2/reports/${WORKSTATIONS_KEY}/data`) {
        const result: ReportResultDto = {
          contract_id: "sli.report-result.v2",
          report_key: WORKSTATIONS_KEY,
          state: "ok",
          items: STATIONS_DATA,
          has_more: false,
          next_cursor: null,
          filtered_count: STATIONS_DATA.length,
          metrics: [],
          series: {},
          coverage: {},
          filter_options: {},
          limitations: [],
          window: { from_utc: from, to_utc_exclusive: to },
          collections: { paging: [{ start: 1, has_previous: false, previous_cursor: null }] },
        };
        return Response.json(result);
      }

      if (url.pathname === `/api/v2/reports/${WORKSTATIONS_KEY}/controls`) {
        if (controlsTimeout) return Response.json({ error: "report_read_timeout" }, { status: 503 });
        return Response.json(controlsState);
      }

      if (url.pathname === `/api/v2/reports/${WORKSTATIONS_KEY}/unwanted-software/exceptions` && method === "POST") {
        const created = {
          exception_id: "bbbbbbbb-bbbb-4000-8000-000000000099",
          station_key: body.station_key,
          category_id: body.category_id,
          pattern: body.pattern,
          reason: body.reason ?? "",
          created_at_utc: "2026-12-17T08:00:00Z",
          created_by: "admin",
        };
        for (const hit of controlsState.fleet_software) {
          if (hit.station_id === body.station_key && hit.category_id === body.category_id) {
            hit.excepted = true;
            hit.exception_id = created.exception_id;
          }
        }
        const cat = controlsState.unwanted_categories.find((c) => c.category_id === body.category_id);
        if (cat) cat.exceptions.push(created);
        controlsState.posture_summary.unwanted_software_hits = controlsState.fleet_software.filter((h) => !h.excepted).length;
        return Response.json(created, { status: 201 });
      }

      if (url.pathname.startsWith(`/api/v2/reports/${WORKSTATIONS_KEY}/unwanted-software/exceptions/`) && method === "DELETE") {
        const exId = url.pathname.split("/").pop()!;
        for (const hit of controlsState.fleet_software) {
          if (hit.exception_id === exId) {
            hit.excepted = false;
            hit.exception_id = null;
          }
        }
        for (const cat of controlsState.unwanted_categories) {
          cat.exceptions = cat.exceptions.filter((e) => e.exception_id !== exId);
        }
        controlsState.posture_summary.unwanted_software_hits = controlsState.fleet_software.filter((h) => !h.excepted).length;
        return Response.json({ deleted: true, exception_id: exId });
      }

      if (url.pathname.startsWith(`/api/v2/reports/${WORKSTATIONS_KEY}/unwanted-software/categories/`) && method === "PUT") {
        const catId = url.pathname.split("/").pop()!;
        const cat = controlsState.unwanted_categories.find((c) => c.category_id === catId)!;
        if (typeof body.enabled === "boolean") cat.enabled = body.enabled;
        if (typeof body.severity === "string") cat.severity = body.severity;
        if (Array.isArray(body.patterns)) cat.patterns = body.patterns;
        return Response.json(cat);
      }

      if (url.pathname === `/api/v2/reports/${WORKSTATIONS_KEY}/folder-audits` && method === "POST") {
        const created = {
          target_id: "aaaaaaaa-aaaa-4000-8000-000000000099",
          agent_id: null,
          station_key: body.station_key,
          station_name: body.station_key === "ws-it-014" ? "IT-WS-014" : "FIN-WS-004",
          domain_id: 1,
          local_path: body.local_path,
          recursive: body.recursive,
          audit_read: body.audit_read,
          audit_write_delete: body.audit_write_delete,
          audit_permissions: body.audit_permissions,
          audit_denials: body.audit_denials,
          status: "pending",
          status_detail: null,
          created_at_utc: "2026-12-17T08:01:00Z",
          created_by: "admin",
          updated_at_utc: "2026-12-17T08:01:00Z",
          recent_event_count: 0,
        };
        controlsState.folder_audits.targets.push(created);
        controlsState.posture_summary.audited_folders_count = controlsState.folder_audits.targets.length;
        return Response.json(created, { status: 201 });
      }

      if (url.pathname.startsWith(`/api/v2/reports/${WORKSTATIONS_KEY}/folder-audits/`) && method === "DELETE") {
        const targetId = url.pathname.split("/").pop()!;
        controlsState.folder_audits.targets = controlsState.folder_audits.targets.filter((f) => f.target_id !== targetId);
        controlsState.posture_summary.audited_folders_count = controlsState.folder_audits.targets.length;
        return Response.json({ revoked: true, target_id: targetId });
      }

      if (url.pathname === "/api/v1/admin/agents") {
        return Response.json({ items: [] });
      }

      return Response.json({ ...definition, access: { allowed: true } });
    }),
  );
});

afterEach(() => {
  cleanup();
  client?.clear();
  setLocale("ru");
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function mount() {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <TimeZoneContext.Provider value={{ timeZone: "UTC", setTimeZone: () => undefined }}>
      <QueryClientProvider client={client}>
        <WorkstationsPage />
      </QueryClientProvider>
    </TimeZoneContext.Provider>,
  );
}

describe("Workstations Flagship 5-tab workspace", () => {
  it("scopes both requests and keeps the tabs when collection matches no stations", async () => {
    setLocale("ru");
    window.history.replaceState(null, "", "/app/report/workstations.overview?collection=disabled");
    const fallback = vi.mocked(fetch).getMockImplementation()!;
    vi.mocked(fetch).mockImplementation(async (input, options) => {
      const url = new URL(String(input), location.origin);
      const response = await fallback(input, options);
      if (url.searchParams.get("collection") !== "disabled") return response;
      if (url.pathname.endsWith("/data")) {
        return Response.json({ ...await response.json(), state: "empty", items: [], filtered_count: 0 });
      }
      if (url.pathname.endsWith("/controls")) {
        return Response.json({ ...controlsState, state: "empty", fleet_posture: [], promoted_signals: [],
          remote_sessions: [], fleet_software: [], hardware_usb: { usb_events: [], hardware_changes: [] },
          folder_audits: { events: [], targets: [] }, posture_summary: Object.fromEntries(
            Object.entries(controlsState.posture_summary).map(([key, value]) => [key, typeof value === "number" ? 0 : value])) });
      }
      return response;
    });
    mount();
    expect(await screen.findByText(t("workstations.workspace.fleet_empty_filtered"))).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Парк станций 0/ })).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Сигналы 0 · Активные сеансы 0/ })).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Контроль и сбор 0/ })).toBeTruthy();
    expect(screen.getByText(t("workstations.flagship.noc.posture_count", { count: "0" }))).toBeTruthy();
  });

  it("keeps the URL preset and core fleet columns at a 1000px container width", async () => {
    setLocale("ru");
    window.history.replaceState(null, "", "/app/report/workstations.overview?ws_preset=30d");
    let resize!: (width: number) => void;
    vi.stubGlobal("ResizeObserver", class {
      constructor(private notify: ResizeObserverCallback) {}
      observe(target: Element) {
        if (target.classList.contains("sli-workstations")) {
          resize = width => act(() => this.notify([{ target, contentRect: { width } } as ResizeObserverEntry], this));
        }
      }
      unobserve() {}
      disconnect() {}
    });
    Object.assign(controlsState.posture_summary, {
      bitlocker_off: 0, bitlocker_unknown: 1, defender_ok: 0, defender_degraded: 0, defender_unknown: 2,
    });
    const view = mount();
    const fleet = await screen.findByRole("table", { name: t("workstations.overview.stations") });
    await within(fleet).findAllByText("AC");
    const search = new URLSearchParams(window.location.search);
    expect(search.get("ws_preset")).toBe("30d");
    expect(Date.parse(search.get("to")!) - Date.parse(search.get("from")!)).toBe(30 * 86400000);
    const style = document.createElement("style");
    style.textContent = readFileSync(resolve(import.meta.dirname, "workstations.css"), "utf8");
    document.head.append(style);
    const tabs = screen.getByRole("tablist", { name: t("workstations.flagship.tabs_aria") });
    const summary = () => screen.getByRole("region", { name: t("workstations.flagship.noc_aria") });
    const checkCards = () => {
      for (const key of ["bitlocker", "defender", "secureboot", "sig_exec", "sig_network", "sig_device", "priv_risk", "unwanted_sw", "audited_folders"] as const) {
        const label = within(summary()).getByText(t(`workstations.flagship.noc.${key}`));
        expect(getComputedStyle(label).whiteSpace).toBe("normal");
        expect(getComputedStyle(label).overflow).toBe("visible");
      }
    };
    resize(1000);
    expect(getComputedStyle(tabs).flexWrap).toBe("nowrap");
    expect(summary().textContent).toContain("Нежелательное ПО 2");
    expect(summary().textContent).toContain("Папки 1");
    expect(summary().textContent).toContain("BitLocker 1/1 · Defender —");
    expect(summary().textContent).toContain("Сигналы 3");
    expect(within(summary()).queryByText("Защита парка")).toBeNull();
    fireEvent.click(within(summary()).getByRole("button", { name: "Показать сводку" }));
    checkCards();
    fireEvent.click(within(summary()).getByRole("button", { name: "Скрыть сводку" }));
    for (const name of ["ОС", "Вход", "Защита", "IP / пользователь"]) {
      expect(within(fleet).getByRole("columnheader", { name })).toBeTruthy();
    }
    expect(within(fleet).queryByRole("columnheader", { name: "Оборудование" })).toBeNull();
    const row = within(fleet).getByText("IT-WS-014").closest("tr")!;
    const link = within(row).getByRole("link", { name: "IT-WS-014" });
    const cell = link.parentElement!;
    expect(within(cell).getByRole("button", { name: t("workstations.flagship.fleet.expand_row") })).toBeTruthy();
    expect(getComputedStyle(cell).flexWrap).toBe("nowrap");
    expect(getComputedStyle(within(link).getByText("IT-WS-014").parentElement!).display).toBe("grid");
    expect(within(row).getByText("Windows 10 22H2").classList.contains("sli-ws-nowrap")).toBe(true);
    expect(within(row).getByText("17.12 07:45")).toBeTruthy();
    expect(link.classList.contains("sli-ws-nowrap")).toBe(true);
    for (const chip of ["BL", "DF", "SB", "FW", "AC"]) expect(within(row).getByText(chip)).toBeTruthy();
    resize(1440);
    checkCards();
    expect(getComputedStyle(tabs).flexWrap).toBe("nowrap");
    style.remove();
    expect(within(fleet).getByRole("columnheader", { name: "Оборудование" })).toBeTruthy();
    resize(1000);
    fireEvent.click(within(summary()).getByRole("button", { name: "Показать сводку" }));
    view.unmount();
    mount();
    await screen.findByText("Защита парка");
    resize(1000);
    expect(within(summary()).getByRole("button", { name: "Скрыть сводку" })).toBeTruthy();
  });

  it("counts incomplete plan rows and affected agents once, hiding a healthy badge", async () => {
    setLocale("en");
    const label = t("workstations.flagship.tab.controls");
    // Core, USB, folders and Sysmon lack coverage. One agent is blocked by GPO.
    const view = mount();
    expect(await screen.findByRole("tab", { name: label + " 5" })).toBeTruthy();
    view.unmount();
    const station = controlsState.fleet_posture[0];
    station.audit_status = "applied";
    station.gpo_conflict = false;
    const targets = controlsState.folder_audits.targets;
    targets.push({ ...targets[0], station_key: station.station_id, target_id: "folder-2" });
    controlsState.promoted_signals.push({ ...controlsState.promoted_signals[0], signal_key: "sysmon", count: 1 });
    mount();
    await screen.findByText(t("workstations.flagship.noc.posture_title"));
    expect(screen.getByRole("tab", { name: label })).toBeTruthy();
  });

  it("keeps the selected section through a controls timeout and retry", async () => {
    setLocale("en");
    controlsTimeout = true;
    mount();
    const message = t("workstations.flagship.controls_load_error");
    expect(await screen.findByText(message)).toBeTruthy();
    const tabs = screen.getByRole("tablist", { name: t("workstations.flagship.tabs_aria") });
    for (const key of ["fleet", "threats", "software", "hwusb", "controls"] as const) {
      fireEvent.click(within(tabs).getByRole("tab", { name: t(`workstations.flagship.tab.${key}`) }));
      expect(within(screen.getByRole("tabpanel")).getByText(message)).toBeTruthy();
    }
    expect(screen.queryByRole("table", { name: t("workstations.overview.stations") })).toBeNull();
    controlsTimeout = false;
    fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    expect(await screen.findByText(t("workstations.flagship.noc.posture_title"))).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Controls & Collection/, selected: true })).toBeTruthy();
    expect(screen.queryByText(message)).toBeNull();
  });

  it.each(["en", "ru"] as const)("names active and disabled firewall profiles in both views in %s", async locale => {
    setLocale(locale);
    Object.assign(controlsState.fleet_posture[0], {
      df: "ok", fw: "off", firewall_profiles: { domain: true, private: false, public: false },
      firewall_active_profiles: 3, firewall_service_running: false,
    });
    Object.assign(controlsState.posture_summary, { firewall_ok: 1, firewall_off: 1 });
    const details = locale === "ru"
      ? "Доменный (Активен) Вкл · Частный (Активен) Выкл · Общедоступный Выкл · Служба Выкл"
      : "Domain (Active) On · Private (Active) Off · Public Off · Service Off";
    mount();
    const fleet = await screen.findByRole("table", { name: t("workstations.overview.stations") });
    const row = (await within(fleet).findByText("IT-WS-014")).closest("tr")!;
    fireEvent.click(within(row).getByRole("button", { name: t("workstations.flagship.fleet.expand_row") }));
    expect(within(fleet).getByText(details)).toBeTruthy();
    expect(within(fleet).getByText(/Get-NetFirewallProfile -PolicyStore ActiveStore \| Select-Object Name, Enabled/)).toBeTruthy();
    expect(within(row).getByText("FW").dataset.tone).toBe("fail");
    const firewall = screen.getByRole("button", { name: /Windows Firewall|Брандмауэр Windows/ });
    expect(within(firewall).getByText("1/2 (1)")).toBeTruthy();
    fireEvent.click(row);
    const drawer = await screen.findByRole("dialog", { name: /IT-WS-014/ });
    expect(drawer.textContent).toContain(details);
    expect(computeStationSeverity({ ...controlsState.fleet_posture[1], bl: "ok", fw: "off" }, [], [])).toBe("medium");
  });

  it.each(["en", "ru"] as const)("keeps unknown firewall badges neutral and out of gaps in %s", async locale => {
    setLocale(locale);
    const [blocked, healthy] = controlsState.fleet_posture;
    Object.assign(blocked, { fw: "unknown", df: "ok", ac: "ok" });
    Object.assign(healthy, { fw: "unknown", bl: "ok" });
    controlsState.promoted_signals = [];
    controlsState.fleet_software = [];
    controlsState.posture_summary.firewall_ok = 0;
    controlsState.posture_summary.firewall_unknown = 2;
    expect(computeStationSeverity(healthy, [], [])).toBe("ok");
    expect(computeStationSeverity(blocked, [], [])).toBe("medium");

    mount();
    const fleet = await screen.findByRole("table", { name: t("workstations.overview.stations") });
    const title = locale === "ru" ? "Брандмауэр Windows: Не получено" : "Windows Firewall: Not reported";
    for (const badge of await within(fleet).findAllByText("FW")) {
      expect(badge.dataset.tone).toBe("off");
      expect(badge.title).toBe(title);
    }
    const firewall = screen.getByRole("button", { name: /Windows Firewall|Брандмауэр Windows/ });
    expect(within(firewall).getByText("—")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: t("workstations.flagship.fleet.sev_medium") }));
    expect(within(fleet).queryByText("FIN-WS-004")).toBeNull();
    expect(within(fleet).getByText("IT-WS-014")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: t("workstations.flagship.reset_filters") }));
    expect(within(fleet).getByText("FIN-WS-004")).toBeTruthy();
    fireEvent.click(firewall);
    expect(screen.queryByText("FIN-WS-004")).toBeNull();
    expect(screen.queryByText("IT-WS-014")).toBeNull();
  });

  it("renders NOC strip, 5 main tabs, posture glyphs, inline expand, and cross-filtering in EN", async () => {
    setLocale("en");
    mount();

    await screen.findByText(t("workstations.flagship.noc.posture_title"));
    const noc = screen.getByRole("region", { name: t("workstations.flagship.noc_aria") });
    expect(within(noc).getByText(t("workstations.flagship.noc.posture_title"))).toBeTruthy();
    expect(within(noc).getByText(t("workstations.flagship.noc.signals_title"))).toBeTruthy();
    expect(within(noc).getByText(t("workstations.flagship.noc.health_title"))).toBeTruthy();

    const tablist = screen.getByRole("tablist", { name: t("workstations.flagship.tabs_aria") });
    expect(within(tablist).getAllByRole("tab")).toHaveLength(5);

    const fleet = screen.getByRole("table", { name: t("workstations.overview.stations") });
    expect(within(fleet).getByText("IT-WS-014")).toBeTruthy();
    expect(within(fleet).getByText("FIN-WS-004")).toBeTruthy();
    expect(within(fleet).getAllByText("BL").length).toBe(2);
    expect(within(fleet).getByText(t("workstations.flagship.fleet.ad_priv"))).toBeTruthy();

    // Cross-filter by BitLocker gap -> isolates FIN-WS-004
    fireEvent.click(within(noc).getByRole("button", { name: /BitLocker/ }));
    expect(within(fleet).queryByText("IT-WS-014")).toBeNull();
    expect(within(fleet).getByText("FIN-WS-004")).toBeTruthy();
    expect(screen.getByRole("button", { name: t("workstations.flagship.reset_filters") })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: t("workstations.flagship.reset_filters") }));
    expect(within(fleet).getByText("IT-WS-014")).toBeTruthy();

    // Inline row expand with PowerShell
    const expandButtons = within(fleet).getAllByRole("button", { name: t("workstations.flagship.fleet.expand_row") });
    fireEvent.click(expandButtons[0]);
    expect(within(fleet).getByText(/Get-MpComputerStatus/)).toBeTruthy();
  });

  it.each(["en", "ru"] as const)("localizes volume states, signature evidence and inventory in %s", async locale => {
    setLocale(locale);
    const ru = locale === "ru";
    controlsState.fleet_posture[0].bitlocker_volumes = [
      { mount: "C:", bitlocker: "off", system: true },
      { mount: "D:", bitlocker: "on", system: false },
      { mount: "E:", bitlocker: "Paused", system: false },
      { mount: null, bitlocker: null, system: false },
      { mount: "F:", bitlocker: "", system: false },
    ];
    controlsState.fleet_posture[1].bitlocker_volumes = [];
    const signal = controlsState.promoted_signals[0];
    signal.sample_events = ["UnSiGnEd", "Microsoft Windows", "OtherStatus", null].map((signer, i) => ({
      ...signal.sample_events[0], event_id: `sample-${i}`, signer, process_name: `sample-${i}.exe`,
    }));
    mount();
    const fleet = await screen.findByRole("table", { name: t("workstations.overview.stations") });
    const expand = within(fleet).getAllByRole("button", { name: t("workstations.flagship.fleet.expand_row") });
    fireEvent.click(expand[0]);
    const volumes = ru ? "C: Выкл. · D: Вкл." : "C: Off · D: On";
    expect(within(fleet).getByText(`${volumes} · E: Paused · ? — · F: —`)).toBeTruthy();
    fireEvent.click(expand[0]);
    fireEvent.click(expand[1]);
    expect(within(fleet).getByText(t("workstations.flagship.fleet.bitlocker_kv")).nextElementSibling?.textContent).toBe("—");

    fireEvent.click(screen.getByText(t("workstations.flagship.tab.threats")));
    const search = screen.getByLabelText(t("workstations.flagship.threats.search_placeholder"));
    fireEvent.change(search, { target: { value: "unsigned" } });
    fireEvent.click(screen.getByRole("button", { name: ru ? signal.title_ru : signal.title_en }));
    const prefix = t("workstations.flagship.threats.signer_label");
    expect(screen.getByText(`${prefix}: ${ru ? "Без подписи" : "Unsigned"}`).dataset.tone).toBe("warning");
    expect(screen.getByText(`${prefix}: Microsoft Windows`)).toBeTruthy();
    expect(screen.getByText(`${prefix}: OtherStatus`).dataset.tone).toBeUndefined();
    expect(screen.getByText("sample-3.exe").closest(".sli-ws-sample-item")!.textContent).not.toContain(prefix);

    fireEvent.click(screen.getByText(t("workstations.flagship.tab.controls")));
    const channel = screen.getByText(ru ? "Инвентаризация агента" : "Agent inventory");
    expect(channel.closest("tr")?.textContent).toContain("2/2");
    expect(screen.getByText("Security + System")).toBeTruthy();
  });

  it("searches original and translated USB classes and refreshes labels on locale change", () => {
    setLocale("en");
    const usb = controlsState.hardware_usb.usb_events;
    usb[0].class_name = "PrintQueue";
    const tab = (searchQuery: string) => (
      <WorkstationHwUsbTab controls={controlsState} searchQuery={searchQuery} onOpenStationDrawer={vi.fn()} />
    );
    const view = render(tab("printqueue"));
    expect(screen.getByText(/ · Printer · Port_#0001/)).toBeTruthy();
    setLocale("ru");
    view.rerender(tab("принтер"));
    expect(screen.getByText(/ · Принтер · Port_#0001/)).toBeTruthy();
    view.rerender(tab("no-match"));
    expect(screen.queryByText("Kingston DataTraveler")).toBeNull();
  });

  it.each(["en", "ru"] as const)("renders USB classes and preserves device identity in %s", async locale => {
    setLocale(locale);
    const labels = locale === "ru"
      ? ["Сетевой адаптер", "Аудио", "Устройство ввода", "Принтер", "VendorClass"]
      : ["Network", "Audio", "Input device", "Printer", "VendorClass"];
    const usb = controlsState.hardware_usb.usb_events;
    const classes = ["network", "AudioEndpoint", "HIDClass", "PrintQueue", "VendorClass", null];
    controlsState.hardware_usb.usb_events = classes.map((class_name, i) => ({
      ...usb[0], event_id: `usb-${i}`, class_name, location: null,
      device_description: i < 2 ? `Device ${i}` : null, device_id: i < 3 ? `ID-${i}` : null,
    }));
    mount();
    const fleet = await screen.findByRole("table", { name: t("workstations.overview.stations") });
    fireEvent.click(within(fleet).getByText("IT-WS-014").closest("tr")!);
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.click(dialog.getByRole("tab", { name: /USB/ }));
    labels.forEach((label, i) => {
      const name = i < 2 ? `Device ${i}` : i === 2 ? "ID-2" : "USB";
      expect(dialog.getByText(`· ${label}`).textContent).toBe(`${name} · ${label}`);
    });
    expect(dialog.getAllByText("USB").some(el => el.parentElement?.textContent === "USB")).toBe(true);
    await userEvent.keyboard("{Escape}");
    fireEvent.click(screen.getByText(t("workstations.flagship.tab.hwusb")));
    const kind = t("workstations.flagship.hwusb.usb_6423");
    labels.forEach((label, i) => {
      const row = screen.getByText(`${kind} · ${label}`).closest("tr")!;
      expect(within(row).getByText(i < 2 ? `Device ${i}` : i === 2 ? "ID-2" : label)).toBeTruthy();
    });
    expect(within(screen.getByText(kind).closest("tr")!).getByText("USB", { selector: "strong" })).toBeTruthy();
  });

  it("opens the Right Slide-Over Station Drawer with wide toggle and all 5 inner tabs", async () => {
    setLocale("ru");
    mount();

    const fleet = await screen.findByRole("table", { name: t("workstations.overview.stations") });
    const row = within(fleet).getByText("IT-WS-014").closest("tr")!;
    fireEvent.click(row);

    const dialog = await screen.findByRole("dialog", { name: /IT-WS-014/ });
    expect(within(dialog).getByText(/1\.1\.26110\.4/)).toBeTruthy();
    expect(within(dialog).getAllByText("ВЫКЛ")).toHaveLength(3);

    // Wide mode toggle
    fireEvent.click(within(dialog).getByRole("button", { name: t("workstations.flagship.drawer.wide") }));
    expect(dialog.closest(".sli-ds-drawer")?.getAttribute("data-size")).toBe("wide");

    // 5 inner tabs
    const drawerTabs = within(dialog).getByRole("tablist");
    expect(within(drawerTabs).getAllByRole("tab")).toHaveLength(5);

    fireEvent.click(within(drawerTabs).getByRole("tab", { name: /Угрозы/ }));
    expect(within(dialog).getByText(/Защита Windows Defender отключена/)).toBeTruthy();

    fireEvent.click(within(drawerTabs).getByRole("tab", { name: /Сеансы и сеть/ }));
    expect(within(dialog).getByText(/198\.51\.100\.14/)).toBeTruthy();
    expect(within(dialog).getByText(/Domain Admins/)).toBeTruthy();

    fireEvent.click(within(drawerTabs).getByRole("tab", { name: /ПО/ }));
    expect(within(dialog).getByText("rustdesk.exe")).toBeTruthy();

    fireEvent.click(within(drawerTabs).getByRole("tab", { name: /Железо и USB/ }));
    expect(within(dialog).getByText(/Kingston DataTraveler/)).toBeTruthy();
  });

  it("supports Threats & Sessions (Tab 2) and Hardware, BitLocker & USB (Tab 4)", async () => {
    setLocale("en");
    const usb = controlsState.hardware_usb.usb_events;
    usb.push({ ...usb[0], event_id: "usb-6416-1", event_kind: 6416, device_description: "USB keyboard" });
    controlsState.promoted_signals.push({
      ...controlsState.promoted_signals[0],
      signal_key: "pnp_device_blocked",
      event_ids: [6423],
      title_en: "Device blocked",
      count: 1,
      sample_events: [],
    });
    mount();

    await screen.findByText(t("workstations.flagship.noc.posture_title"));
    const noc = screen.getByRole("region", { name: t("workstations.flagship.noc_aria") });
    fireEvent.click(within(noc).getByRole("button", { name: /Remote sessions/ }));

    expect(await screen.findByText("198.51.100.14")).toBeTruthy();
    fireEvent.click(screen.getByRole("radio", { name: /Signals & launches/ }));
    expect(await screen.findByText("Windows Defender protection disabled or modified")).toBeTruthy();

    const tablist = screen.getByRole("tablist", { name: t("workstations.flagship.tabs_aria") });
    const hardware = within(tablist).getByRole("tab", { name: /Hardware, BitLocker & USB/ });
    expect(within(hardware).getByText("4")).toBeTruthy();
    expect(within(noc).getByRole("button", { name: /Hardware, drives and USB 4$/ })).toBeTruthy();
    fireEvent.click(hardware);
    expect(await screen.findByText("USB keyboard")).toBeTruthy();
    expect(await screen.findByText("DIMM B2")).toBeTruthy();
    expect(screen.getByText("Kingston DataTraveler")).toBeTruthy();
    expect(screen.getByText(/BitLocker disabled on volume C:/)).toBeTruthy();
  });

  it("filters 7 categories including Shadow AI and persists exception + rule mutations (Tab 3)", async () => {
    setLocale("en");
    mount();

    await screen.findByText(t("workstations.flagship.noc.posture_title"));
    const tablist = screen.getByRole("tablist", { name: t("workstations.flagship.tabs_aria") });
    fireEvent.click(within(tablist).getByRole("tab", { name: /Fleet Software & Shadow IT/ }));

    expect(await screen.findByText("ChatGPT Desktop")).toBeTruthy();
    expect(screen.getByText("rustdesk.exe")).toBeTruthy();
    const softwareRow = screen.getByText("ChatGPT Desktop").closest("tr")!;
    expect(within(softwareRow).getByRole("button", { name: /-WS-/ }).classList.contains("sli-ws-nowrap")).toBe(true);

    // Filter by Shadow AI category pill
    fireEvent.click(screen.getByRole("button", { name: /Shadow AI & Local LLMs/ }));
    expect(screen.getByText("ChatGPT Desktop")).toBeTruthy();
    expect(screen.queryByText("rustdesk.exe")).toBeNull();

    // Exempt for PC -> POST .../exceptions
    fireEvent.click(screen.getByRole("button", { name: t("workstations.flagship.software.exempt_btn") }));
    await waitFor(() =>
      expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/unwanted-software/exceptions"))).toBe(true),
    );
    const postCall = calls.find((c) => c.method === "POST" && c.path.endsWith("/unwanted-software/exceptions"))!;
    expect(postCall.body).toMatchObject({
      station_key: "ws-fin-004",
      category_id: "ai",
      pattern: "ChatGPT",
    });

    // Switch to All matched & remove exception -> DELETE .../exceptions/{id}
    fireEvent.click(screen.getByRole("radio", { name: /All matched/ }));
    const removeBtn = await screen.findByRole("button", { name: t("workstations.flagship.software.remove_exempt") });
    fireEvent.click(removeBtn);
    await waitFor(() =>
      expect(calls.some((c) => c.method === "DELETE" && c.path.includes("/unwanted-software/exceptions/"))).toBe(true),
    );
  });

  it("manages folder audits (add modal + inline 4663 events + revoke modal) and categories in Tab 5", async () => {
    setLocale("en");
    mount();

    await screen.findByText(t("workstations.flagship.noc.posture_title"));
    const tablist = screen.getByRole("tablist", { name: t("workstations.flagship.tabs_aria") });
    fireEvent.click(within(tablist).getByRole("tab", { name: /Controls & Collection/ }));

    // Sub-tab 1: Collection plan with GPO override
    expect(await screen.findByText(/1 PCs/)).toBeTruthy();

    // Sub-tab 2: Folder audits + inline 4663 events + add modal + revoke modal
    fireEvent.click(screen.getByRole("radio", { name: /Station folder audits/ }));
    expect(await screen.findByText("C:\\Finance\\Keys")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "C:\\Finance\\Keys" }));
    expect(await screen.findByText("C:\\Finance\\Keys\\bank_key.p12")).toBeTruthy();
    expect(screen.getByText("svc_helpdesk")).toBeTruthy();

    // Add folder modal
    fireEvent.click(screen.getByRole("button", { name: t("workstations.flagship.controls.add_folder_btn") }));
    const addDialog = await screen.findByRole("dialog", { name: t("workstations.flagship.modal.folder_title") });
    expect(within(addDialog).queryByRole("button", { name: /^[A-Z]:\\/ })).toBeNull();
    expect(addDialog.textContent).not.toMatch(/SACL|DACL|GPO|Object Access/);
    for (const key of ["op_write_delete", "op_permissions", "op_denials", "op_read"] as const) {
      expect(within(addDialog).getByRole("checkbox", { name: new RegExp(t(`workstations.flagship.controls.${key}`)) })).toBeTruthy();
    }
    await chooseOption(within(addDialog).getByRole("button", { name: /Workstation/ }), "ws-it-014");
    fireEvent.change(within(addDialog).getByLabelText(t("workstations.flagship.modal.folder_path")), {
      target: { value: "C:\\Secrets" },
    });
    fireEvent.click(within(addDialog).getByRole("button", { name: t("workstations.flagship.modal.folder_submit") }));
    await waitFor(() =>
      expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/folder-audits"))).toBe(true),
    );
    expect(calls.find((c) => c.method === "POST" && c.path.endsWith("/folder-audits"))!.body).toEqual({
      station_key: "ws-it-014",
      local_path: "C:\\Secrets",
      recursive: true,
      audit_read: false,
      audit_write_delete: true,
      audit_permissions: true,
      audit_denials: true,
    });
    expect(await screen.findByText("C:\\Secrets")).toBeTruthy();

    // Revoke folder modal
    const revokeBtns = screen.getAllByRole("button", { name: t("workstations.flagship.controls.revoke_btn") });
    fireEvent.click(revokeBtns[0]);
    const revokeDialog = await screen.findByRole("dialog", { name: t("workstations.flagship.modal.revoke_title") });
    expect(revokeDialog.textContent).not.toMatch(/SACL|DACL/);
    fireEvent.click(within(revokeDialog).getByRole("button", { name: t("workstations.flagship.modal.revoke_confirm") }));
    await waitFor(() =>
      expect(calls.some((c) => c.method === "DELETE" && c.path.includes("/folder-audits/"))).toBe(true),
    );

    // Sub-tab 3: Unwanted categories Switch + Add Pattern Modal
    fireEvent.click(screen.getByRole("radio", { name: /Unwanted software/ }));
    const aiSwitch = await screen.findByRole("switch", { name: "Shadow AI & Local LLMs" });
    await userEvent.click(aiSwitch);
    await waitFor(() =>
      expect(calls.some((c) => c.method === "PUT" && c.path.endsWith("/unwanted-software/categories/ai"))).toBe(true),
    );

    // Sub-tab 4: Fleet agents
    fireEvent.click(screen.getByRole("radio", { name: /Fleet agents/ }));
    expect(await screen.findByText("1.4")).toBeTruthy();
  });

  it("handles empty /controls gracefully and enforces read-only controls for non-admin users", async () => {
    setLocale("en");
    isAdmin = false;
    controlsState = {
      ...makeControlsFixture(),
      fleet_posture: [],
      remote_sessions: [],
      fleet_software: [],
      folder_audits: { targets: [], events: [] },
      hardware_usb: { hardware_changes: [], usb_events: [] },
      promoted_signals: [],
    };
    mount();

    const tablist = await screen.findByRole("tablist", { name: t("workstations.flagship.tabs_aria") });
    fireEvent.click(within(tablist).getByRole("tab", { name: /Controls & Collection/ }));
    expect(await screen.findByText(t("workstations.flagship.controls.readonly_note"))).toBeTruthy();
    expect(screen.queryByRole("button", { name: t("workstations.flagship.controls.add_folder_btn") })).toBeNull();
  });

  it("neutralizes CSV formula payloads and supports enriched optional DTOs across all 5 tabs and drawer", async () => {
    expect(neutralizeCsvCell("=cmd|' /C calc'!A0")).toBe("'=cmd|' /C calc'!A0");
    expect(neutralizeCsvCell("+SUM(1,2)")).toBe('"\'+SUM(1,2)"');
    expect(neutralizeCsvCell("+1+2")).toBe("'+1+2");
    expect(neutralizeCsvCell("-1+1")).toBe("'-1+1");
    expect(neutralizeCsvCell("@SUM(A1)")).toBe("'@SUM(A1)");
    expect(neutralizeCsvCell("safe-host")).toBe("safe-host");

    setLocale("ru");
    controlsState.fleet_posture[0] = {
      ...controlsState.fleet_posture[0],
      ip_address: "198.51.100.24",
      last_user: "corp\\d.morozov",
      ou_dn: "OU=Workstations,DC=corp,DC=example",
      local_admin_events: 2,
      network_signal_events: 3,
      hw_spec: {
        cpu: "Intel Core i7-1365U",
        ram_gb: 32,
        bios: "LENOVO N3QET45W",
        mac_addresses: ["00:11:22:33:44:55"],
      },
    };
    controlsState.fleet_posture[1] = {
      ...controlsState.fleet_posture[1],
      agent_version: "25.9.100",
    };
    controlsState.promoted_signals[0].sample_events[0] = {
      ...controlsState.promoted_signals[0].sample_events[0],
      process_name: "powershell.exe",
      executable_path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      command_line: "powershell.exe -NoP -Command Set-MpPreference -DisableRealtimeMonitoring $true",
      actor: "corp\\d.morozov",
      signer: "Microsoft Windows",
      sha256: "abcdef0123456789abcdef0123456789",
    };
    controlsState.remote_sessions.push({
      station_id: "ws-fin-004",
      station_name: "FIN-WS-004",
      kind: "rdp_failed",
      event_id: 4625,
      user: "attacker",
      source_ip: "203.0.113.55",
      source_host: "jump-box-01",
      session_id: "0x42",
      duration_sec: 125,
      detail: "Failed NLA logon",
      process_name: null,
      share_name: null,
      observed_at_utc: "2026-12-17T07:53:00Z",
      active: false,
    });
    controlsState.software_inventory = [
      {
        station_id: "ws-fin-004",
        station_name: "FIN-WS-004",
        entry_id: "7zip-24",
        name: "7-Zip 24.08",
        version: "24.08",
        publisher: "Igor Pavlov",
        verified: true,
        observed_at_utc: "2026-12-17T07:00:00Z",
      },
    ];
    controlsState.software_changes = [
      {
        change_id: "chg-1",
        scope: "user:S-1-5-21-100000001-200000002-300000003-101",
        profile_name: "example-user",
        station_id: "ws-fin-004",
        station_name: "FIN-WS-004",
        name: "Google Chrome",
        kind: "version_changed",
        old_version: "130.0.1",
        new_version: "131.0.2",
        publisher: "Google LLC",
        observed_at_utc: "2026-12-17T06:00:00Z",
      },
    ];
    controlsState.hardware_usb.usb_events.push({
      event_id: "usb-virt-1",
      station_id: "ws-it-014",
      station_name: "IT-WS-014",
      event_kind: 6416,
      device_id: "ROOT\\COMPOSITEBUS\\0000",
      device_description: "Microsoft Virtual Drive",
      class_name: "System",
      class_id: null,
      location: null,
      observed_at_utc: "2026-12-17T07:10:00Z",
      is_virtual: true,
    });

    mount();

    // RU period badge localized in NOC card 3
    await screen.findByText(t("workstations.flagship.noc.posture_title"));
    const noc = screen.getByRole("region", { name: t("workstations.flagship.noc_aria") });
    expect(within(noc).getByText("24 ч")).toBeTruthy();

    // Fleet columns IP / User & Folders / SW + Agent issues filter + CSV export
    const fleet = screen.getByRole("table", { name: t("workstations.overview.stations") });
    expect(within(fleet).getByText("198.51.100.24")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: t("workstations.flagship.fleet.agent_issues") }));
    expect(within(fleet).getByText("IT-WS-014")).toBeTruthy();
    expect(within(fleet).queryByText("FIN-WS-004")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: t("workstations.flagship.reset_filters") }));
    fireEvent.click(screen.getByRole("button", { name: t("workstations.flagship.fleet.export_csv") }));
    expect(await screen.findByText(/Выгрузка парка в CSV готова/)).toBeTruthy();

    // Tab 4 badge count matches Все события (hw:1 + bl:1 + non-virtual usb:1 = 3, hiding virtual)
    const tablist = screen.getByRole("tablist", { name: t("workstations.flagship.tabs_aria") });
    const hwTab = within(tablist).getByRole("tab", { name: /Железо, BitLocker и USB/ });
    expect(within(hwTab).getByText("3")).toBeTruthy();
    expect(screen.getByRole("button", { name: /Оборудование, диски и USB 3$/ })).toBeTruthy();
    fireEvent.click(hwTab);
    expect(screen.getByRole("radio", { name: "Все события (3)" })).toBeTruthy();
    expect(screen.queryByText("Microsoft Virtual Drive")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Показать системные устройства \(1\)/ }));
    expect(await screen.findByText("Microsoft Virtual Drive")).toBeTruthy();

    // Tab 2: rich 4688 sample + SHA-256 copy + rdp_failed (4625)
    fireEvent.click(within(tablist).getByRole("tab", { name: /Угрозы и сеансы/ }));
    fireEvent.click(screen.getByRole("button", { name: /Защита Windows Defender отключена/ }));
    expect(await screen.findByText(/Set-MpPreference/)).toBeTruthy();
    expect(screen.getByRole("button", { name: t("workstations.flagship.threats.copy_sha256") })).toBeTruthy();
    fireEvent.click(screen.getByRole("radio", { name: /Удалённые сеансы/ }));
    expect(await screen.findByText("jump-box-01")).toBeTruthy();
    expect(screen.getByText("Ошибка входа по RDP")).toBeTruthy();
    expect(screen.getByText("Вход по RDP")).toBeTruthy();
    expect(document.body.textContent).not.toMatch(/4625|4688|Failed NLA logon|LogonType/);

    // Tab 3: Full inventory + Software changes
    fireEvent.click(within(tablist).getByRole("tab", { name: /ПО парка и Shadow IT/ }));
    fireEvent.click(screen.getByRole("radio", { name: /Полный реестр ПО/ }));
    expect(await screen.findByText("7-Zip 24.08")).toBeTruthy();
    expect(screen.getByText("Согласовано")).toBeTruthy();
    fireEvent.click(screen.getByRole("radio", { name: /Изменения ПО/ }));
    expect(await screen.findByText(/130\.0\.1 → 131\.0\.2/)).toBeTruthy();

    expect(screen.getByText("example-user")).toBeTruthy();
    expect(document.body.textContent).not.toContain("user:S-1-");

    // Tab 5: 8 channels + Load + Agents localized policy + Outdated + Re-check button
    fireEvent.click(within(tablist).getByRole("tab", { name: /Контроль и сбор/ }));
    expect(await screen.findByText(/Sysmon и правила Sigma/)).toBeTruthy();
    fireEvent.click(screen.getByRole("radio", { name: /Агенты парка/ }));
    expect(await screen.findByText("Применена")).toBeTruthy();
    expect(screen.getByText("Устарела")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: t("workstations.flagship.controls.recheck_policy") }));
    expect(await screen.findByText(t("workstations.flagship.controls.policy_rechecked"))).toBeTruthy();

    // Drawer: localized FW/AC/BitLocker + 4732/network tiles + HW spec card
    fireEvent.click(within(tablist).getByRole("tab", { name: /Парк станций/ }));
    const row = within(screen.getByRole("table", { name: t("workstations.overview.stations") }))
      .getByText("IT-WS-014")
      .closest("tr")!;
    fireEvent.click(row);
    const dialog = await screen.findByRole("dialog", { name: /IT-WS-014/ });
    expect(within(dialog).getByText(/FW: Вкл · AC: Выкл/)).toBeTruthy();
    expect(within(dialog).queryByText(/\boff\b/)).toBeNull();
    const drawerTabs = within(dialog).getByRole("tablist");
    fireEvent.click(within(drawerTabs).getByRole("tab", { name: /Сеансы и сеть/ }));
    expect(within(dialog).getByText(t("workstations.flagship.drawer.local_admins_tile"))).toBeTruthy();
    expect(within(dialog).getByText(t("workstations.flagship.drawer.network_signals_tile"))).toBeTruthy();
    fireEvent.click(within(drawerTabs).getByRole("tab", { name: /Железо и USB/ }));
    expect(within(dialog).getByText("Intel Core i7-1365U")).toBeTruthy();
    expect(within(dialog).getByText("OU=Workstations,DC=corp,DC=example")).toBeTruthy();
  });
});

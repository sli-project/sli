// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentCollectionHealth, AgentItem } from "../../api/client";
import { localeRuntime, setLocale, t } from "../../i18n";
import {
  agentAvailability,
  agentCounts,
  agentObservationFor,
  agentObservations,
  isApplyingCollectionPolicy,
  isSilentAgent,
  type AgentObservation,
} from "./agent-state";
import { collectionDiagnosis } from "./collection-diagnosis";
import { moduleStatusText } from "./plugin-status";

const serverTime = "2026-12-23T08:19:00.000Z";
const serverMs = Date.parse(serverTime);

function makeAgent(overrides: Partial<AgentItem> = {}): AgentItem {
  return {
    id: "agent-1",
    host_id: "host-1",
    host_name: "WORKSTATION-1",
    status: "active",
    last_seen: serverTime,
    checked_at_utc: serverTime,
    policy_revision: 1,
    applied_policy_revision: 1,
    collection_policy: {
      state: "active",
      interval_seconds: 60,
      batch_size: 32,
      rate_limit_per_minute: 120,
      spool_max_bytes: 67108864,
      manage_windows_audit: false,
    },
    assigned_modules: [{ module_id: "sli.workstations", enabled: true, config: {} }],
    certificates: [],
    rights_probe: {},
    ...overrides,
  };
}

function makeObservation(overrides: Partial<AgentObservation> = {}): AgentObservation {
  return {
    id: "agent-1",
    host_id: "host-1",
    name: "WORKSTATION-1",
    domains: [],
    state: "current",
    connection: "online",
    last_seen: serverTime,
    last_packet_at: serverTime,
    href: "/app/agents/agent-1",
    policy_revision: 1,
    applied_policy_revision: 1,
    collection_interval_seconds: 60,
    modules: [
      {
        module_id: "sli.workstations",
        channels: [
          {
            channel: "Security",
            state: "current",
            last_packet_at: serverTime,
            last_import_at: serverTime,
            import_lag_seconds: 0,
            budget_seconds: 300,
            failure_reason: null,
            issue_since_utc: null,
          },
        ],
      },
    ],
    ...overrides,
  };
}

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
});
afterEach(() => {
  setLocale("ru");
  vi.restoreAllMocks();
});

describe("agentAvailability server-time resolution", () => {
  it.each([-5_000, -600_000, 600_000])("ignores browser clock offset %i ms for inventory fallback", (offsetMs) => {
    vi.spyOn(Date, "now").mockReturnValue(serverMs + offsetMs);
    expect(agentAvailability(makeAgent())).toEqual({ state: "online" });
  });

  it.each([-600_000, 600_000])("applies exact whole-second budgets and rejects future last_seen (offset %i ms)", (offsetMs) => {
    vi.spyOn(Date, "now").mockReturnValue(serverMs + offsetMs);
    const at = (deltaMs: number) => new Date(serverMs - deltaMs).toISOString();

    expect(agentAvailability(makeAgent({ last_seen: at(300_000) }))).toEqual({ state: "online" });
    expect(agentAvailability(makeAgent({ last_seen: at(300_999) }))).toEqual({ state: "online" });
    expect(agentAvailability(makeAgent({ last_seen: at(301_000) }))).toEqual({
      state: "offline",
      since: at(301_000),
    });
    expect(agentAvailability(makeAgent({ last_seen: at(-1) }))).toEqual({
      state: "offline",
    });

    const slow = (deltaMs: number) =>
      makeAgent({
        last_seen: at(deltaMs),
        collection_policy: { ...makeAgent().collection_policy!, interval_seconds: 180 },
      });
    expect(agentAvailability(slow(540_000))).toEqual({ state: "online" });
    expect(agentAvailability(slow(540_999))).toEqual({ state: "online" });
    expect(agentAvailability(slow(541_000))).toEqual({
      state: "offline",
      since: at(541_000),
    });
  });

  it("uses unknown without browser fallback when server check time or timestamp is invalid", () => {
    vi.spyOn(Date, "now").mockReturnValue(serverMs);
    for (const checked_at_utc of [undefined, "", "not-a-date"]) {
      const unknown = makeAgent({ checked_at_utc });
      expect(agentAvailability(unknown)).toEqual({ state: "unknown" });
      expect(isSilentAgent(unknown)).toBe(false);
    }
    const malformedSeen = makeAgent({ last_seen: "not-a-date" });
    expect(agentAvailability(malformedSeen)).toEqual({ state: "unknown" });
    expect(isSilentAgent(malformedSeen)).toBe(false);

    expect(agentAvailability(makeAgent({ last_seen: null }))).toEqual({ state: "offline", since: null });
    expect(isSilentAgent(makeAgent({ last_seen: null }))).toBe(true);
    expect(agentAvailability(makeAgent({ status: "disabled" }))).toEqual({ state: "disabled" });
    expect(isSilentAgent(makeAgent({ status: "disabled" }))).toBe(false);
  });

  it("prefers matching setup observation unless inventory proves a newer heartbeat after setup.checked_at_utc", () => {
    const setupTime = "2026-12-23T08:19:00.000Z";
    const staleOffline = makeObservation({ connection: "offline", last_seen: "2026-12-23T08:10:00.000Z" });
    const sameReadAgent = makeAgent({
      last_seen: setupTime,
      checked_at_utc: "2026-12-23T08:19:30.000Z",
    });
    expect(agentAvailability(sameReadAgent, staleOffline, setupTime)).toEqual({
      state: "offline",
      since: "2026-12-23T08:10:00.000Z",
    });

    const freshPending = makeAgent({
      last_seen: "2026-12-23T08:19:10.000Z",
      checked_at_utc: "2026-12-23T08:19:15.000Z",
      policy_revision: 3,
      applied_policy_revision: 2,
    });
    expect(agentAvailability(freshPending, staleOffline, setupTime)).toEqual({ state: "online" });
    expect(isApplyingCollectionPolicy(freshPending, staleOffline, setupTime)).toBe(true);
    expect(isSilentAgent(freshPending, staleOffline, setupTime)).toBe(false);

    // Future heartbeat relative to inventory's own server time stays offline.
    const futureInv = makeAgent({
      last_seen: "2026-12-23T08:19:20.000Z",
      checked_at_utc: "2026-12-23T08:19:15.000Z",
    });
    expect(agentAvailability(futureInv, staleOffline, setupTime)).toEqual({
      state: "offline",
    });
  });

  it("keeps delivery outage detection separate from heartbeats and matches exact agent IDs", () => {
    const setupTime = "2026-12-23T08:19:00.000Z";
    const stoppedObs = makeObservation({
      connection: "online",
      last_packet_at: "2026-12-23T08:00:00.000Z",
      modules: [
        {
          module_id: "sli.workstations",
          channels: [
            {
              channel: "Security",
              state: "error",
              last_packet_at: "2026-12-23T08:00:00.000Z",
              last_import_at: "2026-12-23T08:00:00.000Z",
              import_lag_seconds: null,
              budget_seconds: 300,
              failure_reason: "packet_stale",
              issue_since_utc: "2026-12-23T08:05:00.000Z",
            },
          ],
        },
      ],
    });
    const newerHeartbeatNoPacket = makeAgent({
      last_seen: "2026-12-23T08:19:10.000Z",
      checked_at_utc: "2026-12-23T08:19:15.000Z",
      last_packet_at: "2026-12-23T08:00:00.000Z",
    });
    expect(agentAvailability(newerHeartbeatNoPacket, stoppedObs, setupTime)).toEqual({
      state: "silent",
      since: "2026-12-23T08:00:00.000Z",
    });
    expect(isSilentAgent(newerHeartbeatNoPacket, stoppedObs, setupTime)).toBe(true);

    const recoveredPacket = { ...newerHeartbeatNoPacket, last_packet_at: "2026-12-23T08:19:12.000Z" };
    expect(agentAvailability(recoveredPacket, stoppedObs, setupTime)).toEqual({ state: "online" });

    // Replacement agent on same host must not borrow previous agent's observation.
    const health: AgentCollectionHealth = {
      state: "current",
      checked_at_utc: setupTime,
      active_agents: 1,
      current_agents: 1,
      completeness: { state: "not_assessed" },
      items: [makeObservation({ id: "replacement-id", host_id: "host-1", connection: "online" })],
    };
    const observations = agentObservations(health);
    expect(agentObservationFor(makeAgent({ id: "old-id", host_id: "host-1" }), observations)).toBeUndefined();
    expect(agentCounts(health)).toEqual({ online: 1, total: 1, silent: 0 });
  });
});

describe("server-time diagnostics and plugin status", () => {
  it("evaluates collectionDiagnosis against explicit server check time under opposite browser offsets", () => {
    const diagAgent = makeAgent({
      eventlog_diagnostics: {
        reported_at: "2026-12-23T08:10:00Z",
        items: [
          {
            channel: "Security",
            observed_at_utc: "2026-12-23T08:10:00Z",
            policy_revision: 1,
            error: {
              exception_class: "Win32Exception",
              winerror: 5,
              hresult: null,
              channel: "Security",
              record_id: 1,
              bookmark_present: true,
              stage: "open",
            },
          },
        ],
      },
    });
    vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-12-23T09:10:00Z"));
    expect(collectionDiagnosis(diagAgent, "UTC", 60, "2026-12-23T08:15:00Z")?.state).toContain("Security");

    vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-12-23T08:10:00Z"));
    expect(collectionDiagnosis(diagAgent, "UTC", 60, "2026-12-23T08:30:00Z")).toBeNull();
    expect(collectionDiagnosis(diagAgent, "UTC", 60, undefined)).toBeNull();
  });

  it("computes file-audit silent hours from setup checked_at_utc without browser clock", () => {
    setLocale("en");
    const silent = makeObservation({
      name: "FS-01",
      connection: "offline",
      modules: [
        {
          module_id: "sli.file-audit",
          channels: [
            {
              channel: "Security",
              state: "error",
              last_packet_at: "2026-12-23T05:00:00Z",
              last_import_at: "2026-12-23T05:00:00Z",
              import_lag_seconds: null,
              budget_seconds: 300,
              failure_reason: "packet_stale",
              issue_since_utc: "2026-12-23T05:00:00Z",
            },
          ],
        },
      ],
    });
    const plugin = {
      plugin_id: "sli.file-audit",
      package_version: "1.0.0",
      installed: true,
      configured: true,
      enabled: true,
      receiving_data: false,
      component_runtime: "running",
      queue_state: "ok",
      revision: 1,
      last_data_at_utc: "2026-12-23T05:00:00Z",
      status: { state: "error" as const, reason: "collection_delayed" as const, last_data_at: "2026-12-23T05:00:00Z", error_at: null, error_object: "FS-01" },
    };
    vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-12-24T05:00:00Z"));
    expect(moduleStatusText(plugin, "UTC", 1, [silent], "2026-12-23T08:19:00Z")).toContain("3 hours");
    expect(moduleStatusText(plugin, "UTC", 1, [silent], undefined)).toBe(t("plugins.status.checkAgent", { name: "FS-01" }));
  });

  it("rejects malformed timestamps like \"0\" instead of treating them as year 2000 offline", () => {
    for (const bad of ["0", "123", "2026-02-30T00:00:00Z", "2026-12-23T08:19:00"]) {
      const item = makeAgent({
        last_seen: "2026-12-23T08:19:00Z",
        checked_at_utc: bad,
      });
      expect(agentAvailability(item), `checked_at_utc=${bad}`).toEqual({ state: "unknown" });
      expect(isSilentAgent(item), `isSilentAgent checked_at_utc=${bad}`).toBe(false);
    }
  });

  it("compares future contacts at microsecond precision matching server rules", () => {
    const futureMicro = makeAgent({
      checked_at_utc: "2026-12-24T08:19:10.000000Z",
      last_seen: "2026-12-24T08:19:10.000001Z",
    });
    expect(agentAvailability(futureMicro)).toEqual({ state: "offline" });

    const pastMicro = makeAgent({
      checked_at_utc: "2026-12-24T08:19:10.000001Z",
      last_seen: "2026-12-24T08:19:10.000000Z",
    });
    expect(agentAvailability(pastMicro)).toEqual({ state: "online" });
  });

  it("uses collectionDiagnosis with server checked_at_utc under both browser skew directions", () => {
    setLocale("en");
    const diagAgent = makeAgent({
      policy_revision: 1,
      applied_policy_revision: 1,
      eventlog_diagnostics: {
        reported_at: "2026-12-23T08:10:00Z",
        items: [
          {
            channel: "Security",
            observed_at_utc: "2026-12-23T08:10:00Z",
            policy_revision: 1,
            error: {
              exception_class: "Win32Exception",
              winerror: 5,
              hresult: null,
              channel: "Security",
              record_id: 1,
              bookmark_present: true,
              stage: "open",
            },
          },
        ],
      },
    });
    const serverMs = Date.parse("2026-12-23T08:15:00Z");
    for (const skew of [-600_000, 600_000]) {
      vi.spyOn(Date, "now").mockReturnValue(serverMs + skew);
      expect(collectionDiagnosis(diagAgent, "UTC", 60, "2026-12-23T08:15:00Z")?.state).toContain("Security");
      expect(collectionDiagnosis(diagAgent, "UTC", 60, "2026-12-23T08:30:00Z")).toBeNull();
      expect(collectionDiagnosis(diagAgent, "UTC", 60, "0")).toBeNull();
    }
  });
});

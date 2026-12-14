export type DcAuditSettingState = "ok" | "missing" | "managed_by_gpo" | "access_denied" | "unavailable" | "unknown" | "conflict" | "restored";
export type DcAuditSetting = { name: string; state: DcAuditSettingState; enabled: boolean | null };
export type AgentAuditPlanOption = { group: string; managed_event_channels: string[] };
export type DcAuditTaskObservation = { group: string; state: DcAuditSettingState;
  checks: Array<{ name: string; state: DcAuditSettingState; confirmed?: boolean | null; policy_name?: string | null; enabled_at?: string | null;
    detections?: number[] | null; domain_changes?: boolean; audit_level?: number | null }> };

export type AgentAuditPlanInput = {
  agent_id: string;
  expected_revision: number;
  groups: string[];
  windows: null | Record<string, boolean>;
};

export type AgentAuditPlan = {
  plan_sha256: string;
  can_apply: boolean;
  requires_agent_update: boolean;
  channel_unavailable?: boolean;
  awaiting_current_report: boolean;
  tasks?: DcAuditTaskObservation[];
  collection: {
    allow_event_ids_before: number[] | null;
    allow_event_ids_after: number[] | null;
    channels: Array<{ name: string; before: boolean; after: boolean; event_ids_before: number[]; event_ids_after: number[] }>;
  };
  windows: {
    requested: boolean;
    flags: Array<{ name: string; before: boolean; after: boolean }>;
    audit_groups_before: string[] | null;
    audit_groups_after: string[] | null;
    event_channels_before: string[] | null;
    event_channels_after: string[] | null;
    requirements: Array<{ name: string; success: boolean; failure: boolean }>;
  };
};

export type WorkstationAuditInput = {
  agent_id: string;
  expected_revision: number;
  groups: string[];
  command_line: boolean | null;
  restore: boolean;
};

export type WorkstationAuditPlan = {
  plan_sha256: string;
  can_apply: boolean;
  blocking_reason: string | null;
  unavailable_groups: string[];
  groups: Array<{
    group: string;
    event_ids: number[];
    unavailable: string | null;
    checks: Array<{
      name: string; success: boolean; failure: boolean; actual_success: boolean | null; actual_failure: boolean | null;
      state: "ok" | "unknown" | "missing" | "managed_by_gpo"; policy_name: string | null;
    }>;
  }>;
  active_groups: string[];
  command_line: boolean;
  resulting_groups: string[];
  resulting_command_line: boolean;
  command_line_enabled: boolean | null;
  powershell: { channel_enabled: boolean | null; script_block_logging_enabled: boolean | null } | null;
  powershell_unavailable: "not_admitted";
  observed_at: string | null;
};

export type DefenderInput = { agent_id: string; expected_revision: number; defender_observation: boolean | null };
export type DefenderPlan = {
  state: string; can_apply?: boolean; plan_sha256?: string; enabled?: boolean;
  fresh_seconds?: number; event_ids?: number[];
  observation?: {
    revision: number; observed_at: string; from_utc: string; journal: string; engine_version: string | null;
    snapshot: { state: string; components: Record<string, boolean | null> };
    counts: Record<string, number>;
  } | null;
};

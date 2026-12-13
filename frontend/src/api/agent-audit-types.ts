export type DcAuditSettingState = "ok" | "missing" | "managed_by_gpo" | "access_denied" | "unavailable" | "unknown" | "conflict" | "restored";
export type DcAuditSetting = { name: string; state: DcAuditSettingState; enabled: boolean | null };
export type AgentAuditPlanOption = { group: string; managed_event_channels: string[] };
export type DcAuditTaskObservation = { group: string; state: DcAuditSettingState;
  checks: Array<{ name: string; state: DcAuditSettingState; confirmed?: boolean | null; policy_name?: string | null; enabled_at?: string | null;
    detections?: number[] | null; domain_changes?: boolean }> };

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

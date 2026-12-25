export type DcAuditSettingState = "ok" | "missing" | "managed_by_gpo" | "access_denied" | "unavailable" | "unknown" | "conflict" | "restored";
export type DcAuditSetting = { name: string; state: DcAuditSettingState; enabled: boolean | null; step?: string; hresult?: number };
export type AgentAuditPlanOption = { group: string; managed_event_channels: string[] };
export type DcAuditTaskObservation = { group: string; state: DcAuditSettingState;
  checks: Array<{ name: string; state: DcAuditSettingState; confirmed?: boolean | null; policy_name?: string | null; enabled_at?: string | null;
    detections?: number[] | null; domain_changes?: boolean; audit_level?: number | null;
    failure?: { step?: string; hresult?: number } | string | null }> };

export type AgentAuditPlanInput = {
  agent_id: string;
  expected_revision: number;
  groups: string[];
  windows: null | Record<string, boolean | number>;
  remove_groups?: string[];
};

export type AgentAuditPlan = {
  plan_sha256: string;
  can_apply: boolean;
  requires_agent_update: boolean;
  channel_unavailable?: boolean;
  awaiting_current_report: boolean;
  supports_group_removal?: boolean;
  remove_groups?: string[];
  resulting_groups?: string[];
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
  remove_groups?: string[];
};

export type WorkstationSysmonChange = "probe" | "subscribe" | "stop";
export type WorkstationSysmonInput = {
  agent_id: string;
  expected_revision: number;
  sysmon_1: "inspect" | "recent" | WorkstationSysmonChange;
};
export type WorkstationSysmonPlan = {
  state: "hidden" | "recent" | "off" | "pending" | "offline" | "unconfirmed" | "paused" | "upgrade" | "excluded"
    | "probing" | "expired" | "changed" | "stale" | "waiting" | "read" | "gap" | "available" | "denied"
    | "unavailable" | "unsupported" | "disabled" | "missing" | "clock";
  enabled?: boolean; limit?: number;
  can_probe?: boolean; can_subscribe?: boolean; can_stop?: boolean; can_read?: boolean;
  can_apply?: boolean; plan_sha256?: string; received_at?: string | null;
  summary?: { count: number; present: number; omitted: number; more: boolean } | null;
  events?: { at: string; record: string; image: string; hash_status: "present" | "missing" | "invalid" | "other"; sha256: string | null }[];
};

export type WorkstationSigmaInput = { agent_id: string; expected_revision: number; sigma_4688: boolean | null };
export type WorkstationSigmaPlan = {
  state: "hidden" | "off" | "active" | "expired" | "changed" | "rules" | "pending" | "offline" | "unconfirmed" | "paused" | "upgrade" | "excluded";
  enabled?: boolean; can_enable?: boolean; can_stop?: boolean; can_apply?: boolean; plan_sha256?: string;
  rules?: number; until_utc?: string | null;
  counters?: { observed: number; image: number; unavailable: number; too_long: number; evaluated: number; matches: number; last_seen: string | null } | null;
};

export type WorkstationAuditPlan = {
  defender_event_ids?: number[];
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
  supports_group_removal?: boolean;
  command_line: boolean;
  resulting_groups: string[];
  resulting_command_line: boolean;
  command_line_enabled: boolean | null;
  powershell: { channel_enabled: boolean | null; script_block_logging_enabled: boolean | null } | null;
  powershell_unavailable: "not_admitted";
  observed_at: string | null;
};

export type DefenderInput = { agent_id: string; expected_revision: number; defender_observation: boolean | null };
export type FirewallAuditInput = {
  agent_id: string;
  expected_revision: number;
  action: "inspect" | "collect" | "manage" | "restore";
  groups: string[];
  expand_groups?: string[];
};
export type FirewallAuditCheck = {
  name: string;
  target_mask: number;
  current_mask: number | null;
  state: DcAuditSettingState | "applied" | "restore_required" | "registration_changed";
  owned: boolean;
};
export type FirewallAuditPlan = {
  agent_id: string;
  expected_revision: number;
  plan_sha256: string;
  can_apply: boolean;
  blocking_reason: string | null;
  workstation: boolean;
  current_groups: Array<{ name: string; event_ids: number[]; selected_ids: number[]; selected: boolean }>;
  active_settings: string[];
  checks: FirewallAuditCheck[];
  observed_at: string | null;
  settings_restored: boolean;
  safe_to_downgrade: boolean;
  older_collection_suspended: boolean;
  older_collection_suspended_after: boolean;
  added_event_ids: number[];
  removed_event_ids: number[];
  restore_required: boolean;
  can_restore: boolean;
  event_ids_after: number[];
  settings_after: string[];
};

export type AppControlLog = "deployment" | "script" | "integrity" | "outlook_ntlm" | "smb_client";
export type OutlookProcessMatch = "classic_name" | "classic_path" | "new_name" | "new_path" | "outlook_stem" | "olk_stem";
export type AppControlAction = "inspect" | "probe" | "enable" | "subscribe" | "stop" | "restore";
export type AppControlInput = {
  agent_id: string; expected_revision: number; app_control: AppControlLog; action: AppControlAction;
};
export type AppControlPlan = {
  state: string; revision?: number; channel?: string; provider?: string; event_ids?: number[];
  subscribed?: boolean; excluded?: boolean; restore_required?: boolean;
  can_probe?: boolean; can_enable?: boolean; can_subscribe?: boolean; can_restore?: boolean;
  can_apply?: boolean; plan_sha256?: string; fresh_seconds?: number;
  observation?: {
    observed_at: string; from_utc: string; status: string; enabled: boolean | null;
    owner: string; management: string; supported: number[]; clock_difference_seconds?: number;
    provider?: string; channel?: string; enhanced_logging?: boolean | null; event_version?: number | null;
    events: { id: number; record: string; at: string; activity?: string | null; process_match?: OutlookProcessMatch }[];
  } | null;
};

export type DefenderPlan = {
  state: string; can_apply?: boolean; plan_sha256?: string; enabled?: boolean;
  fresh_seconds?: number; event_ids?: number[];
  observation?: {
    revision: number; observed_at: string; from_utc: string; journal: string; engine_version: string | null;
    snapshot: { state: string; components: Record<string, boolean | null> };
    counts: Record<string, number>;
  } | null;
};

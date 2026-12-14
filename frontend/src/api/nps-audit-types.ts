export type NpsAuditRequest = { agent_id: string; expected_revision: number; action: "inspect" | "enable" | "restore" };

export type NpsPacketStatus = {
  state: "pending" | "paused" | "unconfirmed" | "received" | "stale";
  received_at?: string;
  observed_at?: string;
  observation_stale?: boolean;
};

export type NpsAuditPlan = {
  policy_revision: number;
  availability: "hidden" | "plugin_disabled" | "module_disabled" | "agent_disabled" | "not_assigned" | "agent_update" | "awaiting_report" | "ready";
  manage: boolean;
  can_enable: boolean;
  can_restore: boolean;
  can_apply: boolean;
  event_ids: number[];
  windows: {
    service: "running" | "stopped" | "missing" | "unknown";
    state: "ok" | "missing" | "restored" | "managed_by_gpo" | "access_denied" | "conflict" | "unknown";
    actual_mask: number | null;
    original_mask: number | null;
    policy_name: string | null;
    enabled_at: string | null;
  } | null;
  accounting_state: "not_assigned" | "route_unavailable" | "awaiting_read" | "readable" | "no_files" | "read_failed" | "collection_blocked";
  accounting_checked_at?: string | null;
  security_packet?: NpsPacketStatus;
  accounting_packet?: NpsPacketStatus;
  observed_at?: string | null;
  proposed_mask: number | null;
  plan_sha256: string;
};

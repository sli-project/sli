export type CaChange = "probe" | "subscribe" | "stop";
export type CaRequest = {
  agent_id: string; expected_revision: number; action: "inspect" | CaChange;
};
export type CaPlan = {
  state: "off" | "upgrade" | "paused" | "pending" | "offline" | "probing" | "expired" | "waiting"
    | "available" | "read" | "partial" | "changed" | "stale" | "denied" | "unavailable"
    | "unconfirmed" | "missing" | "stopped";
  revision: number; subscribed: boolean; channel: string; provider: string;
  limit: number; window_hours: number; event_ids: number[];
  can_probe: boolean; can_subscribe: boolean; can_stop: boolean; can_apply: boolean; plan_sha256: string;
  age_seconds: number | null; received_at: string | null; fresh_seconds: number | null;
  observed_at: string | null; from_utc: string | null;
  events: { id: 4882 | 4885; record: string; at: string }[];
};
export type CaResponse = { state: "hidden" } | CaPlan;

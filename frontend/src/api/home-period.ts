import type { PasswordAttackFactsDto } from "./report-v2-types";

export type DomainScoreCheck = {
  key: "domain.ldap_signing" | "domain.ldap_channel_binding" | "dc.advertising" | "dc.connectivity"
    | "dc.services" | "dc.sysvol" | "dc.netlogon" | "dc.dns";
  state: "passed" | "failed" | "unknown";
};
export type DomainScore = { state: "denied" } | { state: "select_domain" } | {
  state: "available" | "incomplete"; domain_id: number; domain_name: string;
  score: number | null; checked_count: number; expected_count: number; observed_at: string | null;
  ldap_controller: string | null; controller_count: number;
  sources: { section: "domain_posture" | "domain_health"; state: "missing" | "incomplete" | "stale" | "evidence_missing" | "available" }[];
  checks: DomainScoreCheck[];
};
export type DomainScoreHistory = { state: "available"; domain_id: number; points: {
  at: string; score: number | null; connected: boolean; changed_checks: DomainScoreCheck[] | null;
}[] } | { state: "denied" | "select_domain" };

type WeeklyUnavailable = { state: "denied" | "unavailable" };
type WeeklyScoreObservation = { at: string; score: number };
export type HomeWeeklyReview = { state: "denied" | "select_domain" } | {
  state: "available";
  domain_id: number;
  domain_name: string;
  time_zone: string;
  period: { from_utc: string; to_utc: string };
  generated_at: string;
  can_print: boolean;
  score: WeeklyUnavailable | {
    state: "available" | "missing" | "partial";
    expected_count: number;
    first: WeeklyScoreObservation | null;
    last: WeeklyScoreObservation | null;
    delta: number | null;
    changes: { at: string; checks: DomainScoreCheck[] }[];
    issues: ("window_gap" | "incomplete_observation" | "observation_gap" | "source_changed")[];
  };
  decisions: WeeklyUnavailable | { state: "available" | "empty"; marked_fixed: number; expected: number; false_positive: number };
  risks: WeeklyUnavailable | ({ state: "available" | "empty" | "partial" | "stale"; observed_at: string } & (
    { items: { id: number; severity: "critical" | "high"; rule: string | null; label: { text: string } | null; last_seen: string | null }[] }
    | { counts: Record<"critical" | "high", number> }
  ));
};

export type HomeSeverity = "critical" | "high" | "medium" | "low" | "unknown";
export type TrendSeverity = Exclude<HomeSeverity, "unknown">;
export type TrendCounts = Record<TrendSeverity, number>;
export type ProblemsTrendData = {
  bucket: "hour" | "day";
  from: string;
  to: string;
  items: (TrendCounts & { at: string; kinds: Record<string, number>;
    new_by_severity: TrendCounts; new_by_kind: Record<string, number> })[];
  kinds: { key: string; label: string }[];
  top_objects?: { name: string; count: number; severity: TrendSeverity; events?: number | null }[] | null;
  open_by_severity: TrendCounts;
};

export type HomeObservation = {
  at: string;
  event_id: number;
  source: string | null;
  href: string | null;
};

export type HomeProblem = {
  id: number;
  name: string | null;
  fact: string | null;
  severity: HomeSeverity;
  first_at?: string | null;
  attack?: PasswordAttackFactsDto | null;
  at: string | null;
  status: "new" | "confirmed" | "repeated" | "active" | "review";
  assignee: string | null;
  assignee_state: "assigned" | "unassigned" | "mixed" | "unknown";
  occurrence_count: number;
  repeats_href?: string | null;
  source: string | null;
  observations: HomeObservation[];
  observations_are_sample?: boolean;
  href: string;
  object_href: string | null;
};

export type HomeCheckReport = "ad.infrastructure" | "ad.users.v2" | "ad.computers.v6" | "ad.gpo.v2";

export type HomeWeakSpot = {
  id: string;
  label: string | null;
  label_key?: "reports.v2.ad.gpo.v2.reasons.version_mismatch.title" | null;
  name?: string | null;
  expected?: string | null;
  actual?: string | null;
  at?: string | null;
  report: HomeCheckReport;
  href: string | null;
};

export type HomeChange = {
  at: string;
  name: string | null;
  href?: string | null;
  before_at?: string | null;
} & (
  | { event_id: number; initiator: string | null; value: string | null;
      attribute?: string | null; attribute_key?: string | null; operation?: string | null; permissions?: unknown; before?: string | null; after?: string | null }
  | { kind: "password"; field: string; before: string | null; after: string | null }
  | { kind: "gpo"; operation: string; label: string | null; before: string | null; after: string | null }
);

export type HomePeriod = {
  section?: "queue" | "context";
  sidebar_counts?: { ad_failures: number | null; ad_failures_state?: "partial" | "stale" | null; domain_changes: number | null };
  domains: { id: number; name: string }[];
  domain_id: number | null;
  from: string;
  to: string;
  updated_at: string;
  active_operator_count: number | null;
  since_previous_login: {
    from: string;
    to: string;
    new_count: number;
    closed_count: number;
    new_href: string;
    closed_href?: string;
  } | null;
  problems: {
    open_count: number | null;
    unassigned_count: number | null;
    in_work_count: number | null;
    page: number | null;
    has_more?: boolean | null;
    items: HomeProblem[];
    href: string | null;
  } | null;
  weak_spots: { items: HomeWeakSpot[]; failed: HomeCheckReport[]; href?: string | null; total?: number } | null;
  changes: { items: HomeChange[]; href: string | null; total?: number | null; state?: "available" | "not_collected" | "unavailable" } | null;
};

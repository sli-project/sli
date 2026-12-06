export type SoftwareMode = "all" | "changes";
export type SoftwareWindow = "latest" | "unreviewed";
export type SoftwareChangeKind = "appeared" | "version_changed" | "not_found";
export type SoftwareFilter = "all" | SoftwareChangeKind | "not_reviewed";

export type SoftwareEntryDto = {
  name: string;
  publisher: string | null;
  version: string | null;
  location: string | null;
  source_date: string | null;
};

export type SoftwareItemDto = {
  scope: string;
  entry_id: string;
  entry: SoftwareEntryDto;
  kind: SoftwareChangeKind | null;
  before: SoftwareEntryDto | null;
  after: SoftwareEntryDto | null;
  source: { type: "registry" | "appx"; registry_view: "32" | "64" | null; profile_name: string | null };
  checked_at_utc: string | null;
  previous_check_utc: string | null;
  change_id: string | null;
  review_state: SoftwareReviewDto["review_state"] | null;
  reviewed_at_utc: string | null;
  reviewed_by: string | null;
};

export type SoftwareReviewDto = {
  change_id: string;
  review_state: "reviewed" | "not_reviewed";
  reviewed_at_utc: string | null;
  reviewed_by: string | null;
};

export type SoftwareResultDto = {
  state: "ok" | "empty" | "not_collected";
  agent_last_contact_utc: string | null;
  last_check_utc: string | null;
  previous_comparable_check_utc: string | null;
  scopes: { scope: string; profile_name: string | null }[];
  counts: Record<SoftwareFilter, number>;
  total: number;
  can_review: boolean;
  items: SoftwareItemDto[];
};

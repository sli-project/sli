import type { SoftwareEntryDto, SoftwareItemDto, SoftwareResultDto } from "../../api/workstation-software-types";

export const profileScope = "user:S-1-5-21-100000001-200000002-300000003-1001";
export const softwarePath = `C:\\${"a".repeat(285)}\\example.exe`;

const installed: SoftwareEntryDto = { name: "Example Editor", publisher: "Example Publisher", version: "2.1",
  location: softwarePath, source_date: "20261206" };
const previous = { ...installed, version: "1.9" };
const row: SoftwareItemDto = {
  scope: profileScope, entry_id: "editor", entry: installed, kind: "version_changed", before: previous, after: installed,
  change_id: "00000000-0000-4000-8000-000000000051", source: { type: "registry", registry_view: "64", profile_name: "Example User" },
  checked_at_utc: "2026-12-06T14:40:00Z", previous_check_utc: "2026-12-06T02:00:00Z",
  review_state: "not_reviewed", reviewed_at_utc: null, reviewed_by: null,
};
const removed = { ...installed, name: "Example Removed Tool", version: "4.0", location: null };

export function softwareFixture(params: URLSearchParams, options: { canReview?: boolean; reviewed?: boolean; notCollected?: boolean; extraRows?: number; profileName?: string } = {}): SoftwareResultDto {
  const changes = params.get("mode") === "changes";
  const reviewed = options.reviewed ?? false;
  const scope = params.get("scope");
  const search = params.get("search")?.toLowerCase();
  const filter = params.get("filter");
  const profileName = options.profileName ?? row.source.profile_name;
  const limit = Number(params.get("limit") ?? 50), page = Number(params.get("page") ?? 1);
  const inventory: SoftwareItemDto[] = [
    { ...row, source: { ...row.source, profile_name: profileName }, review_state: reviewed ? "reviewed" : "not_reviewed" },
    { ...row, scope: "machine", entry_id: "tool", change_id: "00000000-0000-4000-8000-000000000052", kind: "appeared",
      entry: { ...installed, name: "Example Tool" }, before: null, after: installed,
      source: { type: "registry", registry_view: "32", profile_name: null } },
    ...(changes ? [{ ...row, entry_id: "removed", change_id: "00000000-0000-4000-8000-000000000053", kind: "not_found" as const,
      entry: removed, before: removed, after: null }] : [{ ...row, entry_id: "store", change_id: null, kind: null, review_state: null,
      entry: { ...installed, name: "Example Store App" }, before: null, after: null, scope: profileScope.replace("user:", "appx:"),
      source: { type: "appx" as const, registry_view: null, profile_name: "Example User" } }]),
    ...Array.from({ length: options.extraRows ?? 0 }, (_, index): SoftwareItemDto => ({ ...row, entry_id: `extra-${index}`,
      change_id: changes ? `00000000-0000-4000-8000-${String(1000 + index).padStart(12, "0")}` : null,
      kind: changes ? "version_changed" : null, review_state: changes ? "not_reviewed" : null,
      entry: { ...installed, name: `Example Extra ${index}` } })),
  ];
  const candidates = options.notCollected ? [] : inventory.filter(item =>
    (!scope || scope === item.scope || scope === item.scope.split(":")[0]) &&
    (!search || [item.entry.name, item.entry.publisher, item.entry.version, item.source.profile_name].some(value => value?.toLowerCase().includes(search))) &&
    (!changes || params.get("window") !== "unreviewed" || item.review_state === "not_reviewed"));
  const counts = { all: candidates.length, appeared: 0, version_changed: 0, not_found: 0, not_reviewed: 0 };
  for (const item of candidates) {
    if (item.kind) counts[item.kind]++;
    if (item.review_state === "not_reviewed") counts.not_reviewed++;
  }
  const filtered = candidates.filter(item => filter === "not_reviewed" ? item.review_state === "not_reviewed" : !filter || filter === "all" || item.kind === filter);
  return { state: options.notCollected ? "not_collected" : filtered.length ? "ok" : "empty",
    agent_last_contact_utc: "2026-12-06T14:45:00Z", last_check_utc: options.notCollected ? null : row.checked_at_utc,
    previous_comparable_check_utc: options.notCollected ? null : row.previous_check_utc,
    scopes: options.notCollected ? [] : [{ scope: profileScope, profile_name: profileName }],
    counts, total: filtered.length, can_review: options.canReview ?? true,
    items: filtered.slice((page - 1) * limit, page * limit) };
}

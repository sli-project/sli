import type { SoftwareEntryDto, SoftwareFilter, SoftwareItemDto, SoftwareMode, SoftwareWindow } from "../../api/workstation-software-types";
import { sourceText, WORKSTATIONS_KEY } from "./model";

export function softwareProfileName(value?: string | null) {
  const name = sourceText(value);
  return name && !/^(?:user:|appx:)?S-1-/i.test(name.trim()) ? name : null;
}

export type SoftwareView = {
  mode: SoftwareMode;
  window: SoftwareWindow;
  filter: SoftwareFilter;
  scope: string;
  search: string;
  page: number;
  limit: number;
  expanded: string | null;
};

export const initialSoftwareView: SoftwareView = {
  mode: "all", window: "latest", filter: "all", scope: "", search: "", page: 1, limit: 50, expanded: null,
};

export function stationSoftwareKey(session: string, station: string) {
  return [WORKSTATIONS_KEY, session, "software", station] as const;
}

const allFilters: SoftwareFilter[] = ["all", "appeared", "version_changed", "not_reviewed"];
const changeFilters: SoftwareFilter[] = ["all", "appeared", "version_changed", "not_found", "not_reviewed"];
export const softwareFilters = (mode: SoftwareMode) => mode === "all" ? allFilters : changeFilters;

export function softwareParams(view: SoftwareView) {
  return new URLSearchParams({
    mode: view.mode, window: view.mode === "all" ? "latest" : view.window, filter: view.filter, scope: view.scope,
    search: view.search.replace(/[\u0000-\u001f\u007f-\u009f]/g, " ").trim().slice(0, 256),
    page: String(view.page), limit: String(view.limit),
  });
}

function entryFields(entry: SoftwareEntryDto) {
  return { name: sourceText(entry.name), publisher: sourceText(entry.publisher), version: sourceText(entry.version),
    path: sourceText(entry.location), sourceDate: sourceText(entry.source_date) };
}

export function softwareRow(item: SoftwareItemDto) {
  const entry = entryFields(item.entry);
  return {
    key: item.change_id ?? JSON.stringify([item.scope, item.entry_id]),
    changeId: item.change_id, kind: item.kind, review: item.review_state,
    entry, previous: item.before ? entryFields(item.before) : null,
    current: item.after ? entryFields(item.after) : item.kind ? null : entry,
    checkedAt: item.checked_at_utc, previousAt: item.previous_check_utc,
    area: item.source.type === "appx" ? "store" as const : item.scope === "machine" ? "computer" as const : "profile" as const,
    profile: softwareProfileName(item.source.profile_name), registryView: item.source.registry_view,
  };
}

export type SoftwareRow = ReturnType<typeof softwareRow>;

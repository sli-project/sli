import type { FleetPostureRow } from "../../plugins/workstations/controls-types";
import { t } from "../../i18n";
import { EMPTY_VALUE } from "../../shared/format";

export type WorkstationLogonScope =
  | { kind: "station"; station_id: string }
  | { kind: "ou"; domain_id: number; ou_path: string };

export type WorkstationLogonEntry = {
  scope: WorkstationLogonScope;
  timezone: string;
  weekdays: number[];
  start: string;
  end: string;
  include_cached_interactive: boolean;
};

export type WorkstationLogonPolicy = {
  version: number;
  enabled?: boolean;
  policies: WorkstationLogonEntry[];
};

export type ScopeOption = {
  key: string;
  scope: WorkstationLogonScope;
  /** Text displayed inside the dropdown list (bare name or disambiguated path). */
  optionLabel: string;
  /** Text displayed inside the combobox input and duplicate error message. */
  displayLabel: string;
  /** Domain name or path context for search matching. */
  searchText: string;
};

export type DraftHourRow = {
  uid: string;
  savedId: string | null;
  /** Saved or selected scope; null when user has not selected a valid option. */
  scope: WorkstationLogonScope | null;
  /** User-visible text in the combobox input. */
  label: string;
  /** Whether this row originated from saved data and its scope was never cleared/replaced. */
  fromSaved: boolean;
  timezone: string;
  weekdays: number[];
  start: string;
  end: string;
  include_cached_interactive: boolean;
};

export type HourFieldKey = "who" | "weekdays" | "start" | "end";
export type HourRowErrors = Partial<Record<HourFieldKey, string>>;

const TIME_PATTERN = /^([01]\d|2[0-3]):[0-5]\d$/;

export function isValidClockTime(value: string): boolean {
  return TIME_PATTERN.test(value);
}

export function isOvernightShift(start: string, end: string): boolean {
  return isValidClockTime(start) && isValidClockTime(end) && end < start;
}

export function scopeKey(scope: WorkstationLogonScope): string {
  return scope.kind === "station"
    ? `station:${scope.station_id}`
    : `ou:${scope.domain_id}:${scope.ou_path.toLowerCase()}`;
}

/** Split an RFC 4514 DN on unescaped commas, keeping raw escaped slices for canonical paths. */
function splitDnComponents(dn: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let escaped = false;
  for (let i = 0; i < dn.length; i++) {
    const ch = dn[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === ",") {
      const slice = dn.slice(start, i).trim();
      if (slice) parts.push(slice);
      start = i + 1;
    }
  }
  const tail = dn.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function unescapeDnValue(value: string): string {
  return value.replace(/\\([,+"\\<>;= ])/g, "$1");
}

export type OuNode = {
  ou_path: string;
  leaf: string;
  /** Path segments from top-most OU (closest to DC=) down to this OU. */
  segments: string[];
  /** Domain FQDN joined from DC= components (empty if absent). */
  domain: string;
};

/**
 * Extracts every OU from the leftmost component up to the first DC= component,
 * including all parent OUs with canonical DN suffixes.
 */
export function parseOuHierarchy(ouDn: string): OuNode[] {
  const raw = ouDn.trim();
  if (!raw) return [];
  const parts = splitDnComponents(raw);
  const dcIndex = parts.findIndex((part) => /^DC=/i.test(part));
  const prefix = dcIndex >= 0 ? parts.slice(0, dcIndex) : parts;
  const suffix = dcIndex >= 0 ? parts.slice(dcIndex) : [];
  const domain = suffix
    .filter((part) => /^DC=/i.test(part))
    .map((part) => unescapeDnValue(part.slice(3).trim()))
    .filter(Boolean)
    .join(".");

  const ouEntries: Array<{ index: number; name: string }> = [];
  for (let i = 0; i < prefix.length; i++) {
    const match = /^OU=(.+)$/i.exec(prefix[i]);
    if (match) ouEntries.push({ index: i, name: unescapeDnValue(match[1].trim()) });
  }
  if (!ouEntries.length) return [];

  // Build from leftmost (deepest) OU up to root-most OU before DC=.
  const nodes: OuNode[] = [];
  for (let j = 0; j < ouEntries.length; j++) {
    const entry = ouEntries[j];
    const ouPath = [...prefix.slice(entry.index), ...suffix].join(",");
    const segments = ouEntries.slice(j).reverse().map((item) => item.name);
    nodes.push({
      ou_path: ouPath,
      leaf: entry.name,
      segments,
      domain,
    });
  }
  return nodes;
}

export function ouLeafName(ouDn: string): string {
  const nodes = parseOuHierarchy(ouDn);
  if (nodes.length) return nodes[0].leaf;
  const match = /^OU=([^,\\]+)/i.exec(ouDn.trim());
  return match ? match[1].trim() : ouDn.trim();
}

export function formatOuDisplay(name: string): string {
  return t("stationHours.ouDisplay", { name });
}

export function buildScopeOptions(rows: Pick<FleetPostureRow, "station_id" | "display_name" | "host_name" | "domain_id" | "ou_dn">[]): {
  computers: ScopeOption[];
  ous: ScopeOption[];
  all: ScopeOption[];
  byKey: Map<string, ScopeOption>;
} {
  const computerMap = new Map<string, ScopeOption>();
  const ouRawMap = new Map<string, { domain_id: number; node: OuNode }>();

  for (const row of rows) {
    const name = (row.display_name || row.host_name || "").trim();
    if (row.station_id && name && !computerMap.has(row.station_id)) {
      const scope: WorkstationLogonScope = { kind: "station", station_id: row.station_id };
      computerMap.set(row.station_id, {
        key: scopeKey(scope),
        scope,
        optionLabel: name,
        displayLabel: name,
        searchText: name.toLowerCase(),
      });
    }
    if (row.domain_id && row.domain_id >= 1 && row.ou_dn) {
      for (const node of parseOuHierarchy(row.ou_dn)) {
        const key = `ou:${row.domain_id}:${node.ou_path.toLowerCase()}`;
        if (!ouRawMap.has(key)) ouRawMap.set(key, { domain_id: row.domain_id, node });
      }
    }
  }

  // Iteratively add parent OU segments on the left, then append domain from DC= when full path collides.
  const ouItems = [...ouRawMap.entries()].map(([key, { domain_id, node }]) => ({
    key,
    domain_id,
    node,
    depth: 1,
    withDomain: false,
  }));
  const formatOuItem = (item: typeof ouItems[number]) => {
    const base = item.node.segments.slice(-item.depth).join(" / ");
    return item.withDomain && item.node.domain ? `${base} (${item.node.domain})` : base;
  };
  const maxDepth = ouItems.reduce((max, item) => Math.max(max, item.node.segments.length), 1);
  for (let step = 0; step < maxDepth + 2; step++) {
    const groups = new Map<string, typeof ouItems>();
    for (const item of ouItems) {
      const folded = formatOuItem(item).toLowerCase();
      const group = groups.get(folded);
      if (group) group.push(item);
      else groups.set(folded, [item]);
    }
    let changed = false;
    for (const group of groups.values()) {
      if (group.length < 2) continue;
      for (const item of group) {
        if (item.depth < item.node.segments.length) {
          item.depth += 1;
          changed = true;
        } else if (!item.withDomain && item.node.domain) {
          item.withDomain = true;
          changed = true;
        }
      }
    }
    if (!changed) break;
  }

  const ous: ScopeOption[] = ouItems
    .map((item) => {
      const { key, domain_id, node } = item;
      const optionLabel = formatOuItem(item);
      const displayLabel = formatOuDisplay(optionLabel);
      const fullPath = node.segments.join(" / ");
      return {
        key,
        scope: { kind: "ou" as const, domain_id, ou_path: node.ou_path },
        optionLabel,
        displayLabel,
        searchText: `${optionLabel} ${fullPath} ${node.domain} ${node.ou_path}`.toLowerCase(),
      };
    })
    .sort((a, b) => a.optionLabel.localeCompare(b.optionLabel));

  const computers = [...computerMap.values()].sort((a, b) => a.optionLabel.localeCompare(b.optionLabel));
  const all = [...computers, ...ous];
  const byKey = new Map(all.map((opt) => [opt.key, opt]));
  return { computers, ous, all, byKey };
}

export function missingScopeLabel(scope: WorkstationLogonScope): string {
  return scope.kind === "station" ? EMPTY_VALUE : formatOuDisplay(ouLeafName(scope.ou_path));
}

export function labelForScope(scope: WorkstationLogonScope, byKey: Map<string, ScopeOption>): string {
  return byKey.get(scopeKey(scope))?.displayLabel ?? missingScopeLabel(scope);
}

export function sortHourRows(rows: DraftHourRow[]): DraftHourRow[] {
  const rank = (row: DraftHourRow) => {
    if (!row.scope) return 0;
    return row.scope.kind === "station" ? 1 : 2;
  };
  return [...rows].sort((a, b) => rank(a) - rank(b));
}

export function entryToDraft(entry: WorkstationLogonEntry, uid: string, byKey: Map<string, ScopeOption>): DraftHourRow {
  return {
    uid,
    savedId: uid,
    scope: entry.scope,
    label: labelForScope(entry.scope, byKey),
    fromSaved: true,
    timezone: entry.timezone,
    weekdays: [...entry.weekdays].sort((a, b) => a - b),
    start: entry.start,
    end: entry.end,
    include_cached_interactive: entry.include_cached_interactive,
  };
}

export function draftToEntry(row: DraftHourRow): WorkstationLogonEntry {
  return {
    scope: row.scope!,
    timezone: row.timezone,
    weekdays: [...row.weekdays].sort((a, b) => a - b),
    start: row.start,
    end: row.end,
    include_cached_interactive: row.include_cached_interactive,
  };
}

function sameEntry(a: WorkstationLogonEntry, b: WorkstationLogonEntry): boolean {
  return scopeKey(a.scope) === scopeKey(b.scope)
    && a.timezone === b.timezone
    && a.start === b.start
    && a.end === b.end
    && a.include_cached_interactive === b.include_cached_interactive
    && a.weekdays.length === b.weekdays.length
    && a.weekdays.slice().sort((x, y) => x - y).every((d, i) => d === b.weekdays.slice().sort((x, y) => x - y)[i]);
}

export function countHourChanges(saved: WorkstationLogonEntry[], drafts: DraftHourRow[], savedById: Map<string, WorkstationLogonEntry>): number {
  let changes = 0;
  const presentIds = new Set<string>();
  for (const row of drafts) {
    if (!row.savedId) {
      changes += 1;
      continue;
    }
    presentIds.add(row.savedId);
    const original = savedById.get(row.savedId);
    if (!original || !row.scope || !sameEntry(original, draftToEntry(row))) {
      changes += 1;
    }
  }
  for (const id of savedById.keys()) {
    if (!presentIds.has(id)) changes += 1;
  }
  // Guard if caller passed mismatched maps
  if (savedById.size === 0 && saved.length > 0) return drafts.length + saved.length;
  return changes;
}

export function validateHourRows(
  rows: DraftHourRow[],
  byKey: Map<string, ScopeOption>,
): { errors: Map<string, HourRowErrors>; firstInvalid: { uid: string; field: HourFieldKey } | null } {
  // Prefer untouched saved rows when detecting duplicates so the newly added duplicate is flagged.
  const ordered = [...rows].sort((a, b) => Number(b.fromSaved) - Number(a.fromSaved));
  const seen = new Set<string>();
  const duplicates = new Set<string>();
  for (const row of ordered) {
    if (!row.scope) continue;
    const key = scopeKey(row.scope);
    if (seen.has(key)) duplicates.add(row.uid);
    else seen.add(key);
  }

  const errors = new Map<string, HourRowErrors>();
  let firstInvalid: { uid: string; field: HourFieldKey } | null = null;
  const setErr = (uid: string, field: HourFieldKey, msg: string) => {
    const existing = errors.get(uid) ?? {};
    existing[field] = msg;
    errors.set(uid, existing);
    if (!firstInvalid) firstInvalid = { uid, field };
  };

  for (const row of rows) {
    if (!row.scope) {
      setErr(row.uid, "who", t("stationHours.err.whoRequired"));
    } else if (duplicates.has(row.uid)) {
      const targetName = byKey.get(scopeKey(row.scope))?.displayLabel ?? row.label ?? missingScopeLabel(row.scope);
      setErr(row.uid, "who", t("stationHours.err.duplicate", { name: targetName }));
    }
    if (!row.weekdays.length) {
      setErr(row.uid, "weekdays", t("stationHours.err.daysRequired"));
    }
    if (!isValidClockTime(row.start)) {
      setErr(row.uid, "start", t("stationHours.err.timeFormat"));
    }
    if (!isValidClockTime(row.end)) {
      setErr(row.uid, "end", t("stationHours.err.timeFormat"));
    } else if (isValidClockTime(row.start) && row.start === row.end) {
      setErr(row.uid, "end", t("stationHours.err.sameTime"));
    }
  }
  return { errors, firstInvalid };
}

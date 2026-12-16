import { useEffect, useState, type FormEvent, type MouseEvent } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import {
  Button, Checkbox, DataTable, DetailDrawer, FactList, FlagshipBarChart, FlagshipCard, ReportLayout, Select, SeverityBadge, TabList, TabPanel, Tabs,
  periodBounds, type FilterValues, type PeriodValue, type StackedBarPoint, type TableColumn,
} from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { browserTimeZone, createDateTimeFormatter, formatDateTime, isValidTimeZone, localDateTimeToUtc } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";
import { useTimeZone } from "../../shared/time-zone";
import { preserveNavigationView } from "../navigation";
import { readWorkspacePeriod, useWorkspacePeriod, workspacePeriodPresets, workspacePeriodSearch } from "../workspace-period";
import { useRouter } from "@tanstack/react-router";
import { CopyFactsButton } from "./DetailSection";
import { ReportDenied } from "./ReportDenied";
import { apiParams, paramOptions, searchFromValues, valuesFromSearch } from "./state";

const prefix = "reports.domain_changes." as const;
const labels = (key: string) => t(`${prefix}${key}` as MessageKey);
const views = ["all", "accounts", "groups", "passwords", "audit"] as const;
type Row = Record<string, unknown>;
type Change = {
  id: string;
  domain: string;
  event: string;
  time: string;
  first: string;
  count: number;
  title: string;
  sign: string;
  object: string;
  target: string;
  member: string;
  group: string;
  membership: "added" | "removed" | "";
  actor: string;
  actorFilter: string;
  targetFilter: string;
  groupFilter: string;
  fields: { label: string; value: string; previousAt?: string }[];
  host: string;
  result: string;
  record: string;
  channel: string;
  caller: string;
  ip: string;
  sourceFacts: { label: string; value: string }[];
  sideEvents: { id: string; event: string; time: string }[];
  problemId: string;
  severity: string;
};

const text = (value: unknown) => typeof value === "string" && !["", "-", "—"].includes(value.trim())
  ? Array.from(value.trim().slice(0, 2048)).slice(0, 512).join("") : typeof value === "number" && Number.isFinite(value) ? String(value) : "";
const object = (value: unknown): Row => value && typeof value === "object" && !Array.isArray(value) ? value as Row : {};
const identity = (value: Row) => (text(value.sid) === "S-1-0-0" ? "" : text(value.sid)) || text(value.name);
const pageSizes = [25, 50, 100, 200];
const dash = () => t("table.noValue");
const show = (value: string) => value || dash();
const lifecycleLabels: Record<string, string> = {
  created: "created", deleted: "deleted", enabled: "enabled", disabled: "disabled", unlocked: "unlocked",
  group_created: "created", group_deleted: "deleted",
};

function directoryName(value: string) {
  const parts = value.match(/(?:\\.|[^,\\])+/g);
  if (!parts || parts.length < 2 || parts.join(",") !== value || !/^(?:CN|OU)=/i.test(parts[0])
    || !parts.slice(1).every((part) => /^\s*(?:OU|CN|DC)=/i.test(part))) return value;
  const readable = (part: string) => part.trim().slice(3).replace(/\\([,=+<>#;"\\])/g, "$1");
  return readable(parts[0]);
}

const sid = /^S-1-(?:\d+-)*\d+$/i;
const guid = /^\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?$/i;
const displayValue = (value: unknown, timeZone: string) => {
  const display = directoryName(text(value));
  if (!display || sid.test(display) || guid.test(display) || /^(?:CN|OU|DC)=/i.test(display)
    || /%%\d+|\\(?:u[0-9a-f]{4}|U[0-9a-f]{8})/i.test(display)) return "";
  return /^\d{4}-\d{2}-\d{2}T/.test(display) ? formatDateTime(display, timeZone, { seconds: true }) : display;
};

const name = (value: Row, timeZone: string) => value.display_name_unreadable ? labels("unreadable_name")
  : displayValue(value.display_name ?? value.name, timeZone);

function auditChange(value: string) {
  const codes = new Set(value.split(/[\s,;]+/).filter(Boolean));
  if (!codes.size || [...codes].some((code) => !/^%%84(?:48|49|50|51)$/.test(code))) return "";
  if (codes.size === 2 && codes.has("%%8449") && codes.has("%%8451")) return labels("audit_both");
  if (codes.size === 2 && codes.has("%%8448") && codes.has("%%8450")) return labels("audit_none");
  return [
    ["%%8448", "%%8449", "audit_success_removed", "audit_success"],
    ["%%8450", "%%8451", "audit_failure_removed", "audit_failure"],
  ].flatMap(([off, on, removed, added]) => {
    if (codes.has(off) === codes.has(on)) return [];
    return [labels(codes.has(on) ? added : removed)];
  }).join(" · ");
}

function accountFlags(before: unknown, after: unknown, description: unknown) {
  // Windows OldUacValue/NewUacValue are SAM account flags.
  const mask = (value: unknown) => /^0x[0-9a-f]{1,8}$/i.test(text(value)) ? Number(text(value)) : undefined;
  const oldMask = mask(before), newMask = mask(after);
  if (newMask === undefined) return text(description) ? labels("flags_changed") : "";
  if (oldMask === newMask) return "";
  const changed = oldMask === undefined ? newMask : oldMask ^ newMask;
  const bits = [
    [0x0001, "disabled", "enabled"],
    [0x0004, "password_not_required", "password_required"],
    [0x0200, "password_never_expires", "password_expires"],
  ] as const;
  const names = bits.filter(([bit]) => changed & bit).map(([bit, set, cleared]) => labels(newMask & bit ? set : cleared));
  if (changed & ~0x0205 || !names.length) names.push(labels("flags_changed"));
  return names.join(" · ");
}

function toChange(row: Row, timeZone: string): Change {
  const event = text(row.event_id);
  const nativeChange = object(row.change);
  const template = event === "5136" && nativeChange.kind === "certificate_template";
  // Template records may only describe a category and the fragment(s) observed.
  const change: Row = template ? {} : nativeChange;
  const actor = object(row.actor), group = object(row.group), member = object(row.member), target = object(row.affected_account);
  const auditBatch = row.audit_problem_batch === true;
  const host = auditBatch && row.audit_batch_same_host !== true ? "" : displayValue(object(row.source_host).hostname, timeZone);
  const controller = host.split(".")[0];
  const actorName = name(actor, timeZone);
  const system = text(actor.sid) === "S-1-5-18" || controller && actorName.split("\\").at(-1)?.toLowerCase() === `${controller.toLowerCase()}$`;
  const actorDisplay = auditBatch && row.audit_batch_same_actor !== true ? ""
    : system ? controller ? t(`${prefix}controller_account`, { name: controller }) : labels("system") : actorName;
  const problem = object(row.change_problem);
  const kind = text(change.kind);
  const membership = kind === "member_added" ? "added" : kind === "member_removed" ? "removed" : "";
  const memberName = name(member, timeZone), groupName = name(group, timeZone), targetName = name(target, timeZone);
  const added = ["created", "group_created", "member_added"].includes(kind) || event === "5137";
  const removed = ["deleted", "group_deleted", "member_removed"].includes(kind) || event === "5141";
  const attributes = object(change.attributes);
  const previous = object(change.previous_attributes);
  const fields: Change["fields"] = Object.entries(attributes).flatMap(([key, value]) => {
    if (["user_account_control", "old_user_account_control", "new_user_account_control"].includes(key)) return [];
    const code = `${prefix}attribute.${key}`;
    const label = labels(`attribute.${key}`);
    const after = displayValue(value, timeZone);
    const before = displayValue(object(previous[key]).value, timeZone);
    return label !== code && after ? [{
      label, value: before ? `${before} → ${after}` : after,
      previousAt: before ? text(object(previous[key]).observed_at_utc) : undefined,
    }] : [];
  });
  if (template) {
    const field = text(nativeChange.template_attribute);
    const operation = text(nativeChange.operation);
    const known = ["subject_name", "enrollment", "usage", "security", "display_name", "description", "revision", "other"];
    fields.push({
      label: labels(`template_attribute.${known.includes(field) ? field : "unknown"}`),
      value: labels(`template_operation.${["pair", "removed", "added"].includes(operation) ? operation : "fragment"}`),
    });
  }
  const compare = (before: unknown, after: unknown) => displayValue(after, timeZone)
    ? [displayValue(before, timeZone), displayValue(after, timeZone)].filter(Boolean).join(" → ") : "";
  const transition = object(object(row.account_change).observed_transition);
  const rename = event === "4781" ? compare(object(transition.before).value, object(transition.after).value) : "";
  const groupType = compare(change.old_group_type, change.new_group_type);
  if (rename) fields.push({ label: t(`${prefix}name`), value: rename });
  if (groupType) fields.push({ label: t(`${prefix}group_type`), value: groupType });
  const attribute = text(change.attribute);
  const attributeKey = `attribute.${text(change.attribute_key)}`;
  const attributeLabel = labels(attributeKey);
  const observedValue = text(change.observed_value);
  const auditCodes = Array.isArray(change.observed_values) ? change.observed_values.map(text) : auditBatch ? [] : [observedValue];
  const auditValue = event === "4719" ? [...new Set(auditCodes.map(auditChange).filter(Boolean))].join(" · ") : "";
  if (attributeLabel !== `${prefix}${attributeKey}`) {
    const before = displayValue(change.observed_before, timeZone);
    const after = displayValue(observedValue, timeZone);
    fields.push({ label: attributeLabel, value: before ? `${before} → ${show(after)}` : after || labels("not_recorded") });
  }
  if (auditValue) fields.push({ label: labels("audit"), value: auditValue });
  const flags = accountFlags(attributes.old_user_account_control, attributes.new_user_account_control, attributes.user_account_control);
  if (flags) fields.push({ label: labels("attribute.user_account_control"), value: flags });
  if (memberName && groupName && membership) fields.push({ label: groupName, value: `${added ? "+" : "−"} ${memberName}` });
  if (!fields.length && Object.hasOwn(lifecycleLabels, kind)) {
    const field = kind.startsWith("group_") ? "group" : ["created", "deleted"].includes(kind) ? "account" : "account_state";
    fields.push({ label: labels(field), value: labels(lifecycleLabels[kind]) });
  }
  if (!fields.length && kind.startsWith("password_")) fields.push({ label: labels("password"), value: labels("password_operation") });
  if (!fields.length && !attribute && ["attributes_changed", "group_changed"].includes(kind))
    fields.push({ label: labels("field"), value: labels("not_recorded") });
  const sourceFacts = ([["initiator", actor], ["member", member], ["object", target], ["group", group]] as const)
    .flatMap(([role, participant]) => {
      const raw = text(participant.name);
      const distinguishedName = text(participant.distinguished_name) || (raw !== directoryName(raw) ? raw : "");
      const identifier = text(participant.sid) || (sid.test(raw) ? raw : "");
      const objectGuid = text(participant.object_guid) || (guid.test(raw) ? raw : "");
      return [
        { label: labels(`${role}_dn`), value: distinguishedName },
        { label: labels(`${role}_sid`), value: identifier },
        { label: labels(`${role}_guid`), value: objectGuid },
      ].filter(({ value }) => value);
    });
  if (attribute) sourceFacts.push({ label: labels("source_attribute"), value: attribute });
  if (event === "4719") {
    sourceFacts.push(
      { label: labels("source_audit_change"), value: observedValue },
      { label: labels("source_audit_category"), value: text(change.category_id) },
      { label: labels("source_audit_subcategory"), value: text(change.subcategory_id) },
      { label: labels("source_audit_guid"), value: text(change.subcategory_guid) },
    );
  }
  return {
    id: text(row.event_db_id), domain: text(row.domain_id), event,
    time: text(row.time_created_utc), first: text(row.first_seen_utc),
    count: typeof row.repeat_count === "number" ? row.repeat_count : 1,
    title: text(row.change_text) || labels("change"),
    sign: added ? "+" : removed ? "−" : "↻",
    object: memberName || targetName || groupName || (text(row.event_family) === "audit_configuration" ? host : ""),
    target: targetName, member: memberName, group: groupName, actor: actorDisplay, membership,
    actorFilter: identity(actor), targetFilter: identity(member) || identity(target), groupFilter: identity(group),
    fields, host, result: event === "4740" ? "locked" : auditBatch ? "" : text(row.outcome_code),
    record: text(row.event_record_id), channel: text(row.channel), sourceFacts: sourceFacts.filter(({ value }) => value),
    caller: displayValue(object(row.caller_computer).hostname, timeZone), ip: displayValue(row.source_ip, timeZone),
    sideEvents: Array.isArray(row.side_events) ? row.side_events.map(object).map((item) => ({
      id: text(item.event_db_id), event: text(item.event_id), time: text(item.time_created_utc),
    })) : [],
    problemId: /^[1-9]\d*$/.test(text(problem.id)) ? text(problem.id) : "", severity: text(problem.severity),
  };
}

function ErrorLine({ onRetry }: { onRetry: () => void }) {
  return <div role="alert">{t("reports.domain_events.load_failed")}{" "}<Button onClick={onRetry}>{t("state.retry")}</Button></div>;
}

const resultLabel = (value: string) => ["success", "failure", "unknown", "locked"].includes(value) ? labels(value) : "";

function Result({ value }: { value: string }) {
  const label = resultLabel(value);
  return value === "failure" ? <span className="sli-ds-error"><span aria-hidden="true">✗ </span>{label}</span>
    : value === "success" ? <span title={label}><span aria-hidden="true">✓</span><span className="sli-ds-sr-only">{label}</span></span> : show(label);
}

function ChangeDetails({ change, query, timeZone, problemHref, close, pivot }: {
  change: Change; query: string; timeZone: string; problemHref: string; close: () => void;
  pivot: (key: "target" | "actor" | "group", value: string, domain: string) => void;
}) {
  const [tab, setTab] = useState("change");
  const [wide, setWide] = useState(false);
  const tabs = ["change", "participants"];
  const when = formatDateTime(change.time, timeZone, { seconds: true });
  const title = change.membership ? [
    t(change.membership === "added" ? `${prefix}member_added_summary` : `${prefix}member_removed_summary`, {
      member: change.member || labels("unnamed_member"), group: change.group || labels("unnamed_group"),
    }),
    change.actor || labels("initiator_not_recorded"), when,
  ].join(" · ") : change.title;
  const participants = [
    ...(change.member ? [{ label: labels("member"), value: change.member }] : []),
    ...(change.target ? [{ label: labels("object"), value: change.target }] : []),
    ...(change.group ? [{ label: labels("group"), value: change.group }] : []),
    { label: labels("initiator"), value: change.actor || labels("initiator_not_recorded") },
  ];
  const sourceFacts = [
    { label: labels("event_id"), value: change.event },
    { label: labels("record"), value: change.record },
    { label: labels("channel"), value: change.channel },
    ...change.sourceFacts,
  ].filter(({ value }) => value);
  const lockout = change.event === "4740";
  const facts = [
    ...(change.membership ? [] : [
      ...participants,
      { label: labels("time"), value: when },
      ...change.fields.map(({ label, value, previousAt }) => ({
        label, value: previousAt ? `${value} · ${labels("previous_observation")} ${formatDateTime(previousAt, timeZone, { seconds: true })}` : value,
      })),
    ]),
    { label: labels("controller"), value: change.host },
    { label: labels("caller"), value: change.caller || (lockout ? labels("not_recorded") : "") },
    { label: labels("ip"), value: change.ip },
    { label: labels("result"), value: resultLabel(change.result) },
  ].filter(({ value }) => value);
  const pivots = [
    { key: "target", value: (change.target || change.member) && change.targetFilter, label: t(`${prefix}by_target`, { name: change.target || change.member }) },
    { key: "actor", value: change.actor && change.actorFilter, label: t(`${prefix}by_actor`, { name: change.actor }) },
    { key: "group", value: change.group && change.groupFilter, label: t(`${prefix}by_group`, { name: change.group }) },
  ] as const;
  const search = new URLSearchParams(query);
  const eventSearch = new URLSearchParams({ return_to: `${window.location.pathname}?${search}`, timezone: timeZone });
  for (const [from, to] of [["from", "time_from"], ["to", "time_to"]]) {
    const value = search.get(from);
    if (value) eventSearch.set(to, value);
  }
  const eventHref = (id: string) => `/app/events/${encodeURIComponent(id)}?${eventSearch}`;
  const timeline = new URLSearchParams({ period: "custom", q: change.target, pivot: "account" });
  for (const key of ["from", "to"]) {
    const value = search.get(key);
    if (value) timeline.set(key, value);
  }
  if (change.domain) timeline.set("domain_id", change.domain);
  return <DetailDrawer open inline={!wide} expanded={wide} inlineKeyboard={false} title={title} onClose={close}
    headerActions={<Button variant="ghost" aria-label={labels(wide ? "dock_details" : "expand_details")} onClick={() => setWide(!wide)}>{wide ? "↙" : "↗"}</Button>}
    footer={<>
      {change.id ? <a className="sli-ds-button" data-variant="primary" href={eventHref(change.id)}>{labels("open_event")}</a> : null}
      <CopyFactsButton text={[title, ...facts.map(({ label, value }) => `${label}: ${value}`)].join("\n")}/>
    </>}>
    <Tabs items={tabs.map((key) => ({ key, label: labels(key) }))} active={tab} onChange={setTab}>
      <div><TabList label={labels("details")}/></div>
      <TabPanel>
        <FactList columns={wide ? 2 : 1} facts={tab === "participants" ? participants : facts}/>
        {tab === "change" && change.event === "4722" && change.target
          ? <p>{t(`${prefix}verify_enabled`, { name: change.target })}</p> : null}
      </TabPanel>
    </Tabs>
    {problemHref ? <div><a href={problemHref}>{t(`${prefix}problem_number`, { id: change.problemId })}</a></div> : null}
    {lockout && change.target ? <div><a href={`/app/report/events.journal?${timeline}`}>{labels("account_timeline")}</a></div> : null}
    {change.sideEvents.length > 0 ? <section className="sli-ds-fact-section">
      <h3>{labels("side_events")}</h3>
      <ul className="sli-ds-list">{change.sideEvents.map((event) => {
        const key = `reports.v2.security.events.chains.actions.${event.event}` as MessageKey;
        const label = t(key);
        return <li key={event.id}><a href={eventHref(event.id)}>
          {label === key ? labels("change") : label}{", "}{formatDateTime(event.time, timeZone, { timeOnly: true, seconds: true })}
        </a></li>;
      })}</ul>
    </section> : null}
    {sourceFacts.length > 0 ? <details className="sli-ds-fact-section">
      <summary>{labels("source_data")}</summary>
      <FactList columns={wide ? 2 : 1} facts={sourceFacts}/>
    </details> : null}
    <div className="sli-ds-list">
      {pivots.filter(({ value }) => value).map(({ key, value, label }) =>
        <Button key={key} variant="ghost" icon="search" onClick={() => pivot(key, value, change.domain)}>{label} →</Button>)}
    </div>
  </DetailDrawer>;
}

function BatchRows({ id, domain, params, report, columns, colSpan, select, timeZone }: {
  id: string; domain: string; params: string; report: string; columns: TableColumn<Change>[]; colSpan: number; select: (row: Change) => void; timeZone: string;
}) {
  const data = useInfiniteQuery({
    queryKey: ["report-v2", "domain-changes-batch", report, params, domain, id],
    queryFn: ({ pageParam }) => {
      const request = new URLSearchParams(params);
      if (domain) request.set("domain", domain);
      request.set("batch", id);
      if (pageParam) request.set("cursor", pageParam);
      return api.reportV2Data(report, request);
    },
    initialPageParam: null as string | null,
    getNextPageParam: (page: ReportResultDto) => page.has_more ? page.next_cursor : null,
    retry: false,
    refetchOnWindowFocus: false,
  });
  const first = data.data?.pages[0];
  const rows = data.data?.pages.flatMap((page) => page.items.map((row) => toChange({ ...row, repeat_count: 1 }, timeZone))) ?? [];
  const available: Record<string, boolean> | undefined = first?.change_columns;
  const batchColumns = columns.filter(({ key }) => key === "problem"
    ? rows.some((row) => row.problemId)
    : available?.[key] ?? true);
  return <tr><td colSpan={colSpan}>
    {data.error || first?.state === "denied" || first?.state === "error"
      ? <ErrorLine onRetry={() => void data.refetch()}/>
      : data.isPending ? <span role="status">{t("state.loading")}</span>
        : <DataTable caption={t(`${prefix}batch`)} columns={batchColumns.map((column) => ({ ...column, hiddenByDefault: undefined }))}
            rows={rows}
            rowKey={(row) => row.id} onRowClick={select} stickyHeader={false} wrapCells
            showFooter={data.hasNextPage} hasMore={data.hasNextPage} loadingMore={data.isFetchingNextPage} onLoadMore={() => void data.fetchNextPage()}/>}
  </td></tr>;
}

export function DomainChanges({ definition, initialSearch }: { definition: ReportDefinitionDto; initialSearch?: string }) {
  const workspace = useWorkspacePeriod();
  const router = useRouter({ warn: false });
  const { timeZone: preferredZone } = useTimeZone();
  const routeParams = new URLSearchParams(initialSearch ?? window.location.search);
  const linkedZone = routeParams.get("period") === "custom" ? routeParams.get("tz") : null;
  const timeZone = linkedZone && isValidTimeZone(linkedZone) ? linkedZone
    : preferredZone === "browser" || isValidTimeZone(preferredZone) ? preferredZone : "UTC";
  const [filters, setFilters] = useState(() => {
    const routeSearch = initialSearch ?? window.location.search;
    const params = new URLSearchParams(routeSearch);
    if (params.has("domain_id") && !params.has("domain")) params.set("domain", params.get("domain_id")!);
    const values = valuesFromSearch(definition, params);
    values.period = readWorkspacePeriod("/report/security.events.chains", routeSearch, timeZone)
      ?? workspace?.period ?? { preset: "7d" };
    return values;
  });
  const [search, setSearch] = useState(text(filters.q));
  const [anchor, setAnchor] = useState(() => new Date());
  const [limit, setLimit] = useState(50);
  const [position, setPosition] = useState({ query: "", page: 0 });
  const [selection, setSelection] = useState<Change | null>(null);
  const [details, setDetails] = useState(true);
  const [expanded, setExpanded] = useState("");
  const active = views.find((key) => key === filters.changes_view) ?? "all";
  const collapse = filters.repeat_mode !== "individual";
  const period = (filters.period ?? { preset: "7d" }) as PeriodValue;
  const periodTimeZone = period.preset === "custom" && linkedZone && isValidTimeZone(linkedZone) ? linkedZone : undefined;
  const bounds = period.preset === "custom" ? null : periodBounds(period, anchor);
  const values: FilterValues = { ...filters, changes_view: active, repeat_mode: collapse ? "collapsed" : "individual", batch: undefined };
  const uiQuery = searchFromValues(definition, values);
  if (periodTimeZone) uiQuery.set("tz", periodTimeZone);
  const params = apiParams(definition, values, { limit, timeZone, view: "events" });
  if (bounds) {
    params.set("period", "custom");
    params.set("from", bounds.from);
    params.set("to", bounds.to);
  }
  for (const key of ["from", "to"]) {
    const value = params.get(key);
    if (!bounds && value?.includes("T") && !/(?:Z|[+-]\d\d:?\d\d)$/i.test(value)) {
      const utc = localDateTimeToUtc(value, timeZone);
      if (utc) params.set(key, utc);
    }
  }
  if (timeZone === "browser") params.set("tz", browserTimeZone() ?? "UTC");
  const query = params.toString();
  const pageIndex = position.query === query ? position.page : 0;
  const data = useInfiniteQuery({
    queryKey: ["report-v2", "domain-changes", definition.key, query],
    queryFn: ({ pageParam }) => {
      const request = new URLSearchParams(query);
      if (pageParam) request.set("cursor", pageParam);
      return api.reportV2Data(definition.key, request);
    },
    initialPageParam: null as string | null,
    getNextPageParam: (page: ReportResultDto) => page.has_more ? page.next_cursor : null,
    retry: false,
    refetchOnWindowFocus: false,
    staleTime: 60_000,
  });
  preserveNavigationView(uiQuery, window.location.search);
  const url = `${window.location.pathname}?${uiQuery}${window.location.hash}`;
  useEffect(() => {
    if (url !== `${window.location.pathname}${window.location.search}${window.location.hash}`)
      window.history.replaceState(window.history.state, "", url);
  }, [url]);
  const set = (next: FilterValues) => {
    setSelection(null);
    setExpanded("");
    setPosition({ query: "", page: 0 });
    setFilters(next);
    if (router && next.domain !== filters.domain) {
      const search = searchFromValues(definition, next);
      if (periodTimeZone) search.set("tz", periodTimeZone);
      preserveNavigationView(search, router.history.location.search);
      router.history.replace(`${router.history.location.pathname}?${search}`);
    }
  };
  const page = data.data?.pages[pageIndex];
  const rows = page?.items.map((row) => toChange(row, timeZone)) ?? [];
  const counts = page?.change_counts;
  const showTabs = active !== "all" || counts?.all !== 0;
  const narrowed = active !== "all" || ["event_id", "category", "q", "actor", "target", "group", "event_db_id", "entity_id"]
    .some((key) => text(values[key]).trim());
  const title = t("reports.v2.security.events.chains.title");
  const refresh = () => {
    setSelection(null);
    setExpanded("");
    setPosition({ query: "", page: 0 });
    if (period.preset === "custom") void data.refetch();
    else setAnchor(new Date());
  };
  const select = (row: Change) => { setSelection(row); setDetails(true); };
  const pivot = (key: "target" | "actor" | "group", value: string, domain: string) => {
    setSearch("");
    set({ ...values, category: undefined, event_id: undefined, event_db_id: undefined, actor: undefined,
      target: undefined, group: undefined, entity_id: undefined, q: undefined, domain, changes_view: "all", [key]: value });
  };
  const toggleBatch = (event: MouseEvent, id: string) => {
    event.stopPropagation();
    setExpanded(expanded === id ? "" : id);
  };
  const date = createDateTimeFormatter(timeZone, { withTime: false, withYear: false });
  const clock = createDateTimeFormatter(timeZone, { timeOnly: true, seconds: true });
  const rangeTime = (row: Change) => {
    const last = date(row.time);
    if (row.count <= 1 || !row.first) return `${last} ${clock(row.time)}`;
    if (Math.floor(Date.parse(row.first) / 60_000) === Math.floor(Date.parse(row.time) / 60_000)) return `${last} ${clock(row.time)}`;
    const first = date(row.first);
    return `${first} ${clock(row.first)}–${first === last ? "" : `${last} `}${clock(row.time)}`;
  };
  const problemHref = (row: Change) => row.problemId ? `/app/report/security.problems?${new URLSearchParams({
    ...workspacePeriodSearch("/", period, timeZone), id: row.problemId, domain: row.domain,
  })}` : "";
  const columns: TableColumn<Change>[] = [
    { key: "time", label: labels("time"), minWidth: "calc(5 * var(--sli-space-8))", sortable: true, render: rangeTime },
    { key: "change", label: labels("change"), minWidth: "calc(4.5 * var(--sli-space-8))", render: (row) => {
      if (row.count <= 1) return `${row.sign} ${row.title}`;
      const summary = `${row.title} ×${formatNumber(row.count)}`;
      return <span className="sli-ds-table__toolbar-choice">
        <Button variant="ghost" className="sli-ds-table__disclosure" icon="chevron" aria-expanded={expanded === row.id}
          aria-label={summary} onClick={(event) => toggleBatch(event, row.id)}/>
        <span>{summary}</span>
      </span>;
    } },
    { key: "object", label: labels("object"), minWidth: "calc(3 * var(--sli-space-8))", render: (row) => show(row.object) },
    { key: "field", label: labels("field"), hiddenByDefault: false, render: (row) => row.fields.map(({ label }) => label).join(" · ") || dash() },
    { key: "value", label: labels("value"), hiddenByDefault: false, render: (row) => row.fields.map(({ value }) => show(value)).join(" · ") || dash() },
    { key: "initiator", label: labels("initiator"), hiddenByDefault: false, render: (row) => show(row.actor) },
    { key: "dc", label: labels("dc"), minWidth: "calc(4.5 * var(--sli-space-8))", hiddenByDefault: true, render: (row) => show(row.host) },
    { key: "result", label: labels("result"), minWidth: "calc(3.5 * var(--sli-space-8))", hiddenByDefault: false, render: (row) =>
      row.result === "locked" && row.caller ? `${labels("locked")} · ${row.caller}` : <Result value={row.result}/> },
    { key: "problem", label: labels("problem"), minWidth: "calc(4 * var(--sli-space-8))", render: (row) => row.problemId ? <span>
      {row.severity ? <SeverityBadge severity={row.severity}/> : null}{" "}
      <span className="sli-ds-table__cell-line">
        <a href={problemHref(row)} onClick={(event) => event.stopPropagation()}>
          {t(`${prefix}problem_number`, { id: row.problemId })}
        </a>
      </span>
    </span> : null },
  ];
  const complete = pageIndex === 0 && page?.has_more === false;
  const populated: Record<string, boolean> = {
    field: rows.some((row) => row.fields.length > 0),
    value: rows.some((row) => row.fields.some(({ value }) => value)),
    result: rows.some((row) => resultLabel(row.result)),
  };
  const available: Record<string, boolean> | undefined = page?.change_columns;
  const visibleColumns = columns.filter(({ key }) => key === "problem"
    ? rows.some((row) => row.problemId)
    : populated[key] !== false || (available ? available[key] : !complete));
  const operations = paramOptions(definition, "event_id", page?.filter_options);
  const count = page?.filtered_count;
  const blocked = page?.state === "denied" || (data.error instanceof ApiResponseError && [401, 403].includes(data.error.status));
  if (blocked) return <ReportDenied reportKey={definition.key} page/>;
  const failed = !page && Boolean(data.error) || page?.state === "error";
  const state = data.isPending ? "loading" : failed ? "error" : page?.state === "not_collected" ? "partial" : page?.state ?? "ok";
  const collection = page?.coverage?.security_collection ?? [];
  const installAgent = collection.length > 0 && collection.every(({ agent_present }) => agent_present === false);
  const controllers = collection.flatMap(({ controllers }) => controllers);
  const noHistory = !narrowed && page?.coverage?.history_event_present === false;
  const emptyTable = <DataTable caption={title} columns={visibleColumns} rows={[]} rowKey={(row) => row.id}
    compact showFooter={false} emptyContent={page?.state === "not_collected" && !noHistory
      ? <span role="status">{installAgent
        ? <a href="/app/agents">{t("plugins.next.connect_domain_controller")}</a>
        : controllers.length ? controllers.map(({ hostname, last_security_event_utc }) => t(`${prefix}last_security_event`, {
          controller: show(hostname), time: formatDateTime(last_security_event_utc, timeZone, { seconds: true }),
        })).join(" · ") : t("reports.state.not_collected")}</span>
      : <span role="status">{t(narrowed ? "reports.domain_events.empty_filtered" : "reports.domain_events.empty")}</span>}/>;
  const exportHref = `/api/v2/reports/${encodeURIComponent(definition.key)}/export.csv?${query}`;
  const detailParams = new URLSearchParams(query);
  if (page?.window.from_utc) detailParams.set("from", page.window.from_utc);
  if (page?.window.to_utc_exclusive) detailParams.set("to", page.window.to_utc_exclusive);
  const detailsOpen = Boolean(details && selection);
  const chosen = detailsOpen && selection ? <ChangeDetails key={selection.id} change={selection} query={detailParams.toString()}
    timeZone={timeZone} problemHref={problemHref(selection)} close={() => setSelection(null)} pivot={pivot}/> : null;
  const submitSearch = (event: FormEvent) => {
    event.preventDefault();
    set({ ...values, q: search.trim(), actor: undefined, target: undefined, group: undefined });
  };
  const go = async (to: number) => {
    if (data.data && to >= data.data.pages.length) {
      const result = await data.fetchNextPage();
      if (!result.data?.pages[to]) return;
    }
    setSelection(null);
    setExpanded("");
    setPosition({ query, page: to });
  };
  const initiatorMap = new Map<string, { name: string; filter: string; domain: string; count: number; linked: number }>();
  for (const row of rows) {
    const actorName = row.actor || labels("initiator_not_recorded");
    const entry = initiatorMap.get(actorName) ?? { name: actorName, filter: row.actorFilter, domain: row.domain, count: 0, linked: 0 };
    entry.count += Math.max(1, row.count);
    if (row.problemId) entry.linked++;
    initiatorMap.set(actorName, entry);
  }
  const topInitiators = [...initiatorMap.values()].sort((a, b) => b.count - a.count).slice(0, 5);
  const maxInit = Math.max(1, ...topInitiators.map((i) => i.count));
  const bucketMap = new Map<string, StackedBarPoint>();
  for (const row of [...rows].reverse()) {
    const ts = Date.parse(row.time);
    if (!Number.isFinite(ts)) continue;
    const lbl = period.preset === "24h" ? clock(row.time).slice(0, 5) : date(row.time);
    const key = period.preset === "24h" ? `${lbl.slice(0, 2)}:00` : lbl;
    const cur = bucketMap.get(key) ?? { label: key, normal: 0, alert: 0 };
    if (row.problemId) cur.alert++;
    else cur.normal++;
    bucketMap.set(key, cur);
  }
  const activityPoints = [...bucketMap.values()].slice(-12);
  const linkedTotal = rows.filter((r) => Boolean(r.problemId)).length;
  const normalTotal = rows.length - linkedTotal;
  const categoryList = views.filter((key) => key !== "all" && (counts?.[key] ?? 0) > 0);

  return <Tabs items={views.filter((key) => key === "all" || key === active || counts?.[key] !== 0).map((key) => ({
    key, label: labels(key), count: counts && typeof counts[key] === "number" ? formatNumber(counts[key]) : undefined,
  }))}
    active={active} onChange={(key) => set({ ...values, changes_view: key })}>
    <ReportLayout title={title} tabbed={showTabs} state={state}
      controls={{
        onRefresh: refresh, refreshing: data.isFetching,
        period: { value: period, precision: "datetime-local", applyPresets: true, showSelection: true, strictRange: true, showPrevious: false,
          presets: workspacePeriodPresets,
          onChange: (next) => {
            if (next.preset === "custom" && (!localDateTimeToUtc(next.from!, timeZone) || !localDateTimeToUtc(next.to!, timeZone))) return;
            setAnchor(new Date());
            workspace?.setPeriod(next);
            set({ ...values, period: next });
          },
        },
      }}
      domainPicker={<Select label={labels("domain")} value={text(filters.domain)}
        options={[{ value: "", label: t("reports.filters.all_domains") }, ...paramOptions(definition, "domain", page?.filter_options)]}
        onChange={(domain) => set({ ...values, domain, scope: domain ? undefined : "all" })}/>}
      stateView={failed ? <ErrorLine onRetry={() => void data.refetch()}/> : state === "empty" ? emptyTable : <></>} busy={data.isFetching && !data.isPending}
      actions={definition.export ? <a className="sli-ds-button" href={exportHref} download>{labels("export_csv")}</a> : null}
      filters={<div className="sli-ds-filters" data-layout="inline"><div className="sli-ds-filters__fields">
        <form className="sli-ds-field" onSubmit={submitSearch}>
          <label className="sli-ds-sr-only" htmlFor="domain-changes-search">{labels("search")}</label>
          <input id="domain-changes-search" type="search" maxLength={256} value={search} placeholder={labels("search")} onChange={(event) => {
            setSearch(event.target.value);
            if (!event.target.value && values.q) set({ ...values, q: undefined });
          }}/>
          <button className="sli-ds-sr-only" type="submit">{labels("submit_search")}</button>
        </form>
        <div className="sli-ds-control-field"><span>{labels("operation")}</span>
          <Select label={labels("operation")} value={text(filters.event_id)}
            options={[{ value: "", label: labels("any_operation") }, ...operations.map(({ value }) => ({
              value, label: ["4739", "5136", "5137", "5139", "5141"].includes(value)
                ? t(`reports.v2.security.events.chains.actions.${value}` as MessageKey)
                : t(`security.events.action.${value}` as MessageKey),
            }))]} onChange={(eventId) => set({ ...values, event_id: eventId, category: undefined, changes_view: "all" })}/>
        </div>
      </div></div>}
      tabs={<div className="sli-ds-list-toolbar">
        {showTabs ? <TabList label={labels("views")}/> : null}
        {["actor", "target", "group"].some((key) => values[key]) ? <Button variant="ghost"
          onClick={() => set({ ...values, actor: undefined, target: undefined, group: undefined })}>
          {labels("clear_pivot")}
        </Button> : null}
        <div className="sli-ds-header__actions">
          <Checkbox checked={collapse} onChange={(event) => set({ ...values, repeat_mode: event.target.checked ? "collapsed" : "individual" })}>{labels("collapse")}</Checkbox>
        </div>
      </div>}
      side={chosen} sideSize="standard">
      <div className="sli-ds-report__views">
        {rows.length > 0 ? (
          <section className="sli-ds-flagship-grid" data-changes-intelligence>
            <FlagshipCard title={t("flagship.changes.initiators")} count={formatNumber(initiatorMap.size)}>
              <div className="sli-ds-matrix">
                {topInitiators.map((item) => {
                  const pressed = Boolean(item.filter && values.actor === item.filter);
                  return (
                    <button key={item.name} type="button" className="sli-ds-matrix__row"
                      disabled={!item.filter}
                      aria-pressed={pressed}
                      onClick={() => {
                        if (!item.filter) return;
                        if (pressed) set({ ...values, actor: undefined });
                        else pivot("actor", item.filter, item.domain);
                      }}>
                      <span className="sli-ds-matrix__label">
                        {`${item.name} (${formatNumber(item.count)})`}
                        {item.linked > 0 ? <span style={{ color: "var(--sli-severity-high-text)", marginInlineStart: 5 }}>◆{formatNumber(item.linked)}</span> : null}
                      </span>
                      <span className="sli-ds-bar-track">
                        <span className="sli-ds-bar-fill" data-tone={item.linked > 0 ? "warning" : undefined}
                          style={{ width: `${Math.max(12, Math.round((item.count / maxInit) * 100))}%` }} />
                      </span>
                      <span className="sli-ds-matrix__num">{`${formatNumber(item.count)} ×`}</span>
                    </button>
                  );
                })}
              </div>
            </FlagshipCard>

            <FlagshipCard title={t("flagship.changes.activity")} meta={<>
              <span>{t("flagship.changes.linkedLegend", { count: formatNumber(linkedTotal) })}</span>
              <span>·</span>
              <span>{t("flagship.changes.normalLegend", { count: formatNumber(normalTotal) })}</span>
            </>}>
              {activityPoints.length > 0 ? (
                <FlagshipBarChart points={activityPoints} ariaLabel={t("flagship.changes.activity")} />
              ) : <div className="sli-ds-muted">—</div>}
            </FlagshipCard>

            <FlagshipCard title={t("flagship.changes.categories")} count={counts?.all != null ? formatNumber(counts.all) : formatNumber(rows.length)}>
              <div className="sli-ds-matrix">
                {(categoryList.length ? categoryList : views.slice(1)).map((key) => {
                  const catCount = typeof counts?.[key] === "number" ? counts[key] : 0;
                  return (
                    <button key={key} type="button" className="sli-ds-matrix__row sli-ds-matrix__row--split"
                      aria-pressed={active === key}
                      onClick={() => set({ ...values, changes_view: active === key ? "all" : key })}>
                      <span className="sli-ds-matrix__label">{`${labels(key)} · ${formatNumber(catCount)}`}</span>
                    </button>
                  );
                })}
              </div>
            </FlagshipCard>
          </section>
        ) : null}
        {data.error && page ? <ErrorLine onRetry={() => void data.fetchNextPage()}/> : null}
        {!rows.length && (state === "ok" || page?.state === "not_collected") ? emptyTable
          : <DataTable caption={title} columns={visibleColumns} rows={rows} rowKey={(row) => row.id} wrapCells
            preferenceKey={definition.key} density="compact" densityOptions={["compact", "comfortable"]}
            sort={{ field: "time", direction: values.changes_order === "asc" ? "asc" : "desc" }}
            onSort={() => set({ ...values, changes_order: values.changes_order === "asc" ? "desc" : "asc" })}
            onRowClick={(row) => { if (row.count > 1) setExpanded(expanded === row.id ? "" : row.id); else select(row); }}
            selectedKey={detailsOpen ? selection?.id : null} total={count}
            toolbarEnd={<Button aria-pressed={detailsOpen} disabled={!selection} onClick={() => setDetails(!details)}>{labels("details")}</Button>}
            pageSize={{ value: limit, options: pageSizes, onChange: (size) => {
              setLimit(size); setSelection(null); setExpanded(""); setPosition({ query: "", page: 0 });
            }}}
            pagination={{ start: pageIndex * limit + 1, busy: data.isFetchingNextPage,
              onPrevious: pageIndex ? () => void go(pageIndex - 1) : undefined,
              onNext: page?.has_more ? () => void go(pageIndex + 1) : undefined }}
            renderExpanded={(row, colSpan) => expanded === row.id && row.count > 1
              ? <BatchRows id={row.id} domain={row.domain} params={query} report={definition.key} columns={columns} colSpan={colSpan} select={select} timeZone={timeZone}/> : null}/>}
      </div>
    </ReportLayout>
  </Tabs>;
}

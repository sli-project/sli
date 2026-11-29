import { useEffect, useState, type FormEvent, type MouseEvent } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import {
  Badge, Button, Checkbox, DataTable, DetailDrawer, FactList, ReportLayout, Select, SeverityBadge, TabList, TabPanel, Tabs,
  periodBounds, type FilterValues, type PeriodValue, type TableColumn,
} from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { browserTimeZone, formatClockWithOffset, formatDateTime, isValidTimeZone, localDateTimeToUtc } from "../../shared/date-time";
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
  directoryNames: { label: string; value: string }[];
  participantSids: { label: string; value: string }[];
  sideEvents: { id: string; event: string; record: string; time: string }[];
  problemId: string;
  severity: string;
};

const text = (value: unknown) => typeof value === "string" && !["", "-", "—"].includes(value.trim())
  ? value.trim() : typeof value === "number" && Number.isFinite(value) ? String(value) : "";
const object = (value: unknown): Row => value && typeof value === "object" && !Array.isArray(value) ? value as Row : {};
const identity = (value: Row) => (text(value.sid) === "S-1-0-0" ? "" : text(value.sid)) || text(value.name);
const pageSizes = [25, 50, 100, 200];
const dash = () => t("table.noValue");
const show = (value: string) => value || dash();
const lifecycleLabels: Record<string, string> = {
  created: "created", deleted: "deleted", enabled: "enabled", disabled: "disabled", locked: "locked", unlocked: "unlocked",
  group_created: "created", group_deleted: "deleted",
};

function directoryName(value: string) {
  const parts = value.match(/(?:\\.|[^,\\])+/g);
  if (!parts || parts.length < 2 || parts.join(",") !== value || !/^(?:CN|OU)=/i.test(parts[0])
    || !parts.slice(1).every((part) => /^\s*(?:OU|CN|DC)=/i.test(part))) return value;
  const readable = (part: string) => part.trim().slice(3).replace(/\\([,=+<>#;"\\])/g, "$1");
  return readable(parts[0]);
}

const name = (value: Row) => directoryName(text(value.name) || identity(value));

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

function toChange(row: Row): Change {
  const event = text(row.event_id);
  const change = object(row.change);
  const actor = object(row.actor), group = object(row.group), member = object(row.member), target = object(row.affected_account);
  const host = text(object(row.source_host).hostname);
  const controller = host.split(".")[0];
  const actorName = name(actor);
  const actorDisplay = controller && (text(actor.sid) === "S-1-5-18"
    || actorName.split("\\").at(-1)?.toLowerCase() === `${controller.toLowerCase()}$`)
    ? t(`${prefix}controller_account`, { name: controller }) : actorName;
  const problem = object(row.change_problem);
  const kind = text(change.kind);
  const added = ["created", "group_created", "member_added"].includes(kind) || event === "5137";
  const removed = ["deleted", "group_deleted", "member_removed"].includes(kind) || event === "5141";
  const attributes = object(change.attributes);
  const previous = object(change.previous_attributes);
  const fields: Change["fields"] = Object.entries(attributes).flatMap(([key, value]) => {
    if (["user_account_control", "old_user_account_control", "new_user_account_control"].includes(key)) return [];
    const code = `${prefix}attribute.${key}`;
    const label = labels(`attribute.${key}`);
    const after = directoryName(text(value));
    const before = directoryName(text(object(previous[key]).value));
    return label !== code && after ? [{
      label, value: before ? `${before} → ${after}` : after,
      previousAt: before ? text(object(previous[key]).observed_at_utc) : undefined,
    }] : [];
  });
  const compare = (before: unknown, after: unknown) => text(after)
    ? [text(before), text(after)].filter(Boolean).join(" → ") : "";
  const transition = object(object(row.account_change).observed_transition);
  const rename = event === "4781" ? compare(object(transition.before).value, object(transition.after).value) : "";
  const groupType = compare(change.old_group_type, change.new_group_type);
  if (rename) fields.push({ label: t(`${prefix}name`), value: rename });
  if (groupType) fields.push({ label: t(`${prefix}group_type`), value: groupType });
  if (text(change.attribute)) fields.push({ label: text(change.attribute), value: directoryName(text(change.observed_value)) });
  else if (text(change.observed_value)) fields.push({ label: t(`${prefix}audit`), value: text(change.observed_value) });
  const flags = accountFlags(attributes.old_user_account_control, attributes.new_user_account_control, attributes.user_account_control);
  if (flags) fields.push({ label: labels("attribute.user_account_control"), value: flags });
  if (name(member) && name(group) && (added || removed)) fields.push({ label: name(group), value: `${added ? "+" : "−"} ${name(member)}` });
  if (!fields.length && Object.hasOwn(lifecycleLabels, kind)) {
    const field = kind.startsWith("group_") ? "group" : ["created", "deleted"].includes(kind) ? "account" : "account_state";
    fields.push({ label: labels(field), value: labels(lifecycleLabels[kind]) });
  }
  if (!fields.length && kind.startsWith("password_")) fields.push({ label: labels("password"), value: "" });
  return {
    id: text(row.event_db_id), domain: text(row.domain_id), event,
    time: text(row.time_created_utc), first: text(row.first_seen_utc),
    count: typeof row.repeat_count === "number" ? row.repeat_count : 1,
    title: text(row.change_text) || labels("change"),
    sign: added ? "+" : removed ? "−" : "↻",
    object: name(member) || name(target) || name(group) || (text(row.event_family) === "audit_configuration" ? host : ""),
    target: name(target), member: name(member), group: name(group), actor: actorDisplay,
    actorFilter: identity(actor), targetFilter: identity(member) || identity(target), groupFilter: identity(group),
    fields, host, result: text(row.outcome_code), record: text(row.event_record_id), channel: text(row.channel),
    caller: text(object(row.caller_computer).hostname), ip: text(row.source_ip),
    directoryNames: ([["member_dn", member], ["object_dn", target], ["group_dn", group]] as const)
      .map(([label, value]) => ({ label: labels(label), value: text(value.name) }))
      .filter(({ value }) => value !== directoryName(value)),
    participantSids: ([["initiator", actor], ["member", member], ["object", target], ["group", group]] as const)
      .map(([role, participant]) => ({ label: labels(`${role}_sid`), value: text(participant.sid) }))
      .filter(({ value }) => /^S-1-(?:\d+-)*\d+$/i.test(value) && value !== "S-1-0-0"),
    sideEvents: Array.isArray(row.side_events) ? row.side_events.map(object).map((item) => ({
      id: text(item.event_db_id), event: text(item.event_id), record: text(item.event_record_id), time: text(item.time_created_utc),
    })) : [],
    problemId: /^[1-9]\d*$/.test(text(problem.id)) ? text(problem.id) : "", severity: text(problem.severity),
  };
}

function ErrorLine({ onRetry }: { onRetry: () => void }) {
  return <div role="alert">{t("reports.domain_events.load_failed")}{" "}<Button onClick={onRetry}>{t("state.retry")}</Button></div>;
}

const resultLabel = (value: string) => ["success", "failure", "unknown"].includes(value) ? labels(value) : "";

function Result({ value }: { value: string }) {
  const label = resultLabel(value);
  return value === "failure" ? <span className="sli-ds-error"><span aria-hidden="true">✗ </span>{label}</span>
    : value === "success" ? <span title={label}><span aria-hidden="true">✓</span><span className="sli-ds-sr-only">{label}</span></span> : show(label);
}

function ChangeDetails({ change, query, timeZone, close, pivot }: {
  change: Change; query: string; timeZone: string; close: () => void;
  pivot: (key: "target" | "actor" | "group", value: string, domain: string) => void;
}) {
  const [tab, setTab] = useState("change");
  const [wide, setWide] = useState(false);
  const tabs = ["change", "participants", "event"];
  const participants = [
    ...(change.member ? [{ label: labels("member"), value: change.member }] : []),
    ...(change.target || !change.member && !change.group ? [{ label: labels("object"), value: change.target || change.object }] : []),
    ...(change.group ? [{ label: labels("group"), value: change.group }] : []),
    { label: labels("initiator"), value: change.actor },
    ...change.directoryNames,
  ];
  const eventFacts = [
    { label: labels("time"), value: formatDateTime(change.time, timeZone, { seconds: true }) },
    { label: labels("dc"), value: change.host },
    ...(change.caller ? [{ label: labels("caller"), value: change.caller }] : []),
    ...(change.ip ? [{ label: labels("ip"), value: change.ip }] : []),
    { label: labels("event_id"), value: change.event },
    ...(change.record ? [{ label: labels("record"), value: change.record }] : []),
    ...(change.channel ? [{ label: labels("channel"), value: change.channel }] : []),
  ];
  const facts = [
    { label: labels("operation"), value: `${change.sign} ${change.title}` },
    ...(change.member ? [] : change.fields.map(({ label, value, previousAt }) => ({
      label, value: previousAt ? `${value} · ${labels("previous_observation")} ${formatDateTime(previousAt, timeZone, { seconds: true })}` : value,
    }))),
    ...participants,
    ...eventFacts,
    { label: labels("result"), value: resultLabel(change.result) },
  ];
  const pivots = [
    { key: "target", value: change.targetFilter, label: t(`${prefix}by_target`, { name: change.target || change.member }) },
    { key: "actor", value: change.actorFilter, label: t(`${prefix}by_actor`, { name: change.actor }) },
    { key: "group", value: change.groupFilter, label: t(`${prefix}by_group`, { name: change.group }) },
  ] as const;
  const search = new URLSearchParams(query);
  const eventSearch = new URLSearchParams({ return_to: `${window.location.pathname}?${search}`, timezone: timeZone });
  for (const [from, to] of [["from", "time_from"], ["to", "time_to"]]) {
    const value = search.get(from);
    if (value) eventSearch.set(to, value);
  }
  const eventHref = (id: string) => `/app/events/${encodeURIComponent(id)}?${eventSearch}`;
  return <DetailDrawer open inline={!wide} inlineKeyboard={false} title={change.title} subtitle={change.group || change.object} onClose={close}
    headerActions={<Button variant="ghost" aria-label={labels(wide ? "dock_details" : "expand_details")} onClick={() => setWide(!wide)}>{wide ? "↙" : "↗"}</Button>}
    footer={<>
      {change.id ? <a className="sli-ds-button" data-variant="primary" href={eventHref(change.id)}>{labels("open_event")}</a> : null}
      <CopyFactsButton text={facts.filter(({ value }) => value).map(({ label, value }) => `${label}: ${value}`).join("\n")}/>
    </>}>
    <Tabs items={tabs.map((key) => ({ key, label: labels(key) }))} active={tab} onChange={setTab}>
      <div><TabList label={labels("details")}/></div>
      <TabPanel>
        <FactList facts={tab === "participants" ? [...participants, ...change.participantSids] : tab === "event" ? eventFacts : facts}/>
        {tab === "change" && change.sideEvents.length > 0 ? <FactList facts={[{
          label: labels("side_events"),
          value: <ul className="sli-ds-list">{change.sideEvents.map((event) => <li key={event.id}>
            <a href={eventHref(event.id)}>{t(`reports.v2.security.events.chains.actions.${event.event}` as MessageKey)}</a>
            {" · "}{formatDateTime(event.time, timeZone, { seconds: true })}
            {event.record ? ` · ${labels("record")} ${event.record}` : null}
          </li>)}</ul>,
        }]}/> : null}
      </TabPanel>
    </Tabs>
    <div className="sli-ds-list">
      {pivots.filter(({ value }) => value).map(({ key, value, label }) =>
        <Button key={key} variant="ghost" icon="search" onClick={() => pivot(key, value, change.domain)}>{label} →</Button>)}
    </div>
  </DetailDrawer>;
}

function BatchRows({ id, domain, params, report, columns, colSpan, select }: {
  id: string; domain: string; params: string; report: string; columns: TableColumn<Change>[]; colSpan: number; select: (row: Change) => void;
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
  return <tr><td colSpan={colSpan}>
    {data.error || first?.state === "denied" || first?.state === "error"
      ? <ErrorLine onRetry={() => void data.refetch()}/>
      : data.isPending ? <span role="status">{t("state.loading")}</span>
        : <DataTable caption={t(`${prefix}batch`)} columns={columns.map((column) => ({ ...column, hiddenByDefault: undefined }))}
            rows={data.data?.pages.flatMap((page) => page.items.map((row) => toChange({ ...row, repeat_count: 1 }))) ?? []}
            rowKey={(row) => row.id} onRowClick={select} stickyHeader={false} wrapCells
            showFooter={data.hasNextPage} hasMore={data.hasNextPage} loadingMore={data.isFetchingNextPage} onLoadMore={() => void data.fetchNextPage()}/>}
  </td></tr>;
}

export function DomainChanges({ definition, initialSearch }: { definition: ReportDefinitionDto; initialSearch?: string }) {
  const workspace = useWorkspacePeriod();
  const router = useRouter({ warn: false });
  const { timeZone: preferredZone } = useTimeZone();
  const timeZone = preferredZone === "browser" || isValidTimeZone(preferredZone) ? preferredZone : "UTC";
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
  const [density, setDensity] = useState<"compact" | "comfortable">("compact");
  const active = views.find((key) => key === filters.changes_view) ?? "all";
  const collapse = filters.repeat_mode !== "individual";
  const period = (filters.period ?? { preset: "7d" }) as PeriodValue;
  const bounds = period.preset === "custom" ? null : periodBounds(period, anchor);
  const values: FilterValues = { ...filters, changes_view: active, repeat_mode: collapse ? "collapsed" : "individual", batch: undefined };
  const uiQuery = searchFromValues(definition, values);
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
      preserveNavigationView(search, router.history.location.search);
      router.history.replace(`${router.history.location.pathname}?${search}`);
    }
  };
  const page = data.data?.pages[pageIndex];
  const rows = page?.items.map(toChange) ?? [];
  const counts = page?.change_counts;
  const visibleView = counts?.[active] === 0 ? "all" : active;
  useEffect(() => {
    if (active !== visibleView) {
      setSelection(null);
      setExpanded("");
      setFilters((current) => ({ ...current, changes_view: visibleView }));
    }
  }, [active, visibleView]);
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
  const rangeTime = (row: Change) => {
    const date = (value: string) => formatDateTime(value, timeZone, { withTime: false, withYear: false });
    const clock = (value: string) => formatDateTime(value, timeZone, { timeOnly: true, seconds: true });
    const last = date(row.time);
    if (row.count <= 1 || !row.first) return `${last} ${clock(row.time)}`;
    const first = date(row.first);
    if (Math.floor(Date.parse(row.first) / 60_000) === Math.floor(Date.parse(row.time) / 60_000)) return `${last} ${clock(row.time)}`;
    return `${first} ${clock(row.first)}–${first === last ? "" : `${last} `}${clock(row.time)}`;
  };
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
    { key: "result", label: labels("result"), minWidth: "calc(3.5 * var(--sli-space-8))", hiddenByDefault: false, render: (row) => <Result value={row.result}/> },
    { key: "problem", label: labels("problem"), minWidth: "calc(4 * var(--sli-space-8))", render: (row) => row.problemId ? <span>
      {row.severity ? <SeverityBadge severity={row.severity}/> : null}{" "}
      <span className="sli-ds-table__cell-line">
        <a href={`/app/report/security.problems?${new URLSearchParams({
          ...workspacePeriodSearch("/", period, timeZone), id: row.problemId, domain: row.domain,
        })}`} onClick={(event) => event.stopPropagation()}>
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
  const exportHref = `/api/v2/reports/${encodeURIComponent(definition.key)}/export.csv?${query}`;
  const when = page?.window.to_utc_exclusive ?? bounds?.to;
  const zone = formatClockWithOffset(when && Number.isFinite(Date.parse(when)) ? new Date(when) : anchor, timeZone).zone;
  const detailParams = new URLSearchParams(query);
  if (page?.window.from_utc) detailParams.set("from", page.window.from_utc);
  if (page?.window.to_utc_exclusive) detailParams.set("to", page.window.to_utc_exclusive);
  const chosen = details && selection ? <ChangeDetails key={selection.id} change={selection} query={detailParams.toString()} timeZone={timeZone} close={() => setSelection(null)} pivot={pivot}/> : null;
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
  return <Tabs items={views.filter((key) => key === "all" || counts?.[key] !== 0).map((key) => ({
    key, label: labels(key), count: counts && typeof counts[key] === "number" ? formatNumber(counts[key]) : undefined,
  }))}
    active={visibleView} onChange={(key) => set({ ...values, changes_view: key })}>
    <ReportLayout title={title} tabbed={counts?.all !== 0} state={state}
      controls={{
        onRefresh: refresh, refreshing: data.isFetching,
        period: { value: period, precision: "datetime-local", applyPresets: false, showSelection: true, strictRange: true, showPrevious: false,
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
      stateView={failed ? <ErrorLine onRetry={() => void data.refetch()}/> : state === "empty"
        ? <p role="status">{t("reports.domain_events.empty")}</p> : <></>} busy={data.isFetching && !data.isPending}
      actions={definition.export ? <a className="sli-ds-button" href={exportHref} download>{labels("export_csv")}</a> : null}
      filters={<div className="sli-ds-filters" data-layout="inline"><div className="sli-ds-filters__fields">
        <Badge>{zone}</Badge>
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
              value, label: ["4739", "5136", "5137", "5141"].includes(value)
                ? t(`reports.v2.security.events.chains.actions.${value}` as MessageKey)
                : t(`security.events.action.${value}` as MessageKey),
            }))]} onChange={(eventId) => set({ ...values, event_id: eventId, category: undefined, changes_view: "all" })}/>
        </div>
      </div></div>}
      tabs={<div className="sli-ds-list-toolbar">
        {counts?.all !== 0 ? <TabList label={labels("views")}/> : null}
        {["actor", "target", "group"].some((key) => values[key]) ? <Button variant="ghost"
          onClick={() => set({ ...values, actor: undefined, target: undefined, group: undefined })}>
          {labels("clear_pivot")} · {text(values.actor || values.target || values.group)}
        </Button> : null}
        <div className="sli-ds-header__actions">
          <Checkbox checked={collapse} onChange={(event) => set({ ...values, repeat_mode: event.target.checked ? "collapsed" : "individual" })}>{labels("collapse")}</Checkbox>
          <Select label={labels("density")} value={density}
            options={[{ value: "compact", label: labels("compact") }, { value: "comfortable", label: labels("comfortable") }]}
            onChange={(value) => setDensity(value === "compact" ? "compact" : "comfortable")}/>
        </div>
      </div>}
      side={chosen} sideSize="standard">
      <div className="sli-ds-report__views">
        {data.error && page ? <ErrorLine onRetry={() => void data.fetchNextPage()}/> : null}
        <DataTable caption={title} columns={visibleColumns} rows={rows} rowKey={(row) => row.id} wrapCells density={density}
          sort={{ field: "time", direction: values.changes_order === "asc" ? "asc" : "desc" }}
          onSort={() => set({ ...values, changes_order: values.changes_order === "asc" ? "desc" : "asc" })}
          onRowClick={(row) => { if (row.count > 1) setExpanded(expanded === row.id ? "" : row.id); else select(row); }}
          selectedKey={details ? selection?.id : null} total={count}
          toolbarEnd={<Button aria-pressed={details} onClick={() => setDetails(!details)}>{labels("details")}</Button>}
          pageSize={{ value: limit, options: pageSizes, onChange: (size) => {
            setLimit(size); setSelection(null); setExpanded(""); setPosition({ query: "", page: 0 });
          }}}
          pagination={{ start: pageIndex * limit + 1, busy: data.isFetchingNextPage,
            onPrevious: pageIndex ? () => void go(pageIndex - 1) : undefined,
            onNext: page?.has_more ? () => void go(pageIndex + 1) : undefined }}
          renderExpanded={(row, colSpan) => expanded === row.id && row.count > 1
            ? <BatchRows id={row.id} domain={row.domain} params={query} report={definition.key} columns={visibleColumns} colSpan={colSpan} select={select}/> : null}/>
        {page?.state === "ok" && !rows.length ? <p role="status">{t("reports.domain_events.empty")}</p> : null}
      </div>
    </ReportLayout>
  </Tabs>;
}

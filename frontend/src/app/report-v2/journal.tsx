import { useEffect, useId, useRef, useState, type MouseEvent, type ReactNode } from "react";
import { useInfiniteQuery, useMutation, useQuery } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import {
  Button, Chart, DataTable, DetailDrawer, FactList, FilterBar, FlagshipCard, ReportLayout, SeverityBadge,
  TabList, TabPanel, Tabs, type FilterField, type FilterValues, type PeriodValue, type TableColumn,
} from "../../design-system";
import { plural, t } from "../../i18n";
import { dayKey, formatClockWithOffset, formatDateTime, isValidTimeZone } from "../../shared/date-time";
import { EMPTY_VALUE, formatNumber } from "../../shared/format";
import { useTimeZone } from "../../shared/time-zone";
import { preserveNavigationView } from "../navigation";
import { safeInvestigationReturnTo } from "../investigation-context";
import { readWorkspacePeriod, useWorkspacePeriod, workspacePeriodPresets } from "../workspace-period";
import { CopyFactsButton } from "./DetailSection";
import { JournalValidationEvidence } from "./JournalValidationEvidence";
import { withReturnTo } from "./legacy";
import { ReportDenied } from "./ReportDenied";
import { FirstAdSource, isEmptyFirstAdReportResult, useFirstAdSource } from "../first-ad-source";
import { apiParams, defaultValues, filterFields, searchFromValues, valuesFromSearch, valuesReady } from "./state";

const categories = ["all", "authentication", "failures", "service"] as const;
const sizes = [25, 50, 100, 200];
const kerberosCodes = ["4768", "4769", "4770", "4771", "4772", "4773"] as const;
const logonTypeCodes = ["2", "3", "4", "5", "7", "8", "9", "10", "11", "12", "13"] as const;
type JournalTextKey<T> = T extends `reports.v2.events.journal.${infer Key}` ? Key : never;
const journalText = (key: JournalTextKey<Parameters<typeof t>[0]>, params?: Record<string, string | number>) =>
  t(`reports.v2.events.journal.${key}`, params);
function principalLabel(value: string) {
  if (/^(S-1-5-18|NT AUTHORITY\\(?:SYSTEM|СИСТЕМА))$/i.test(value)) return journalText("system");
  if (/^(S-1-5-(?:19|20)$|S-1-5-83-|NT VIRTUAL MACHINE\\|NT AUTHORITY\\(?:LOCAL SERVICE|NETWORK SERVICE)$)/i.test(value))
    return journalText("service_account");
  return value;
}
type Pivot = "account" | "address" | "computer";
type JournalRow = {
  key: string;
  id?: string;
  linkAvailable: boolean;
  code: string;
  title: string;
  time: string;
  first: string;
  last: string;
  count: number;
  sourceCount: number;
  expandable: boolean;
  service: string;
  account: string;
  reportedAccount: string;
  initiator: string;
  computer: string;
  multipleComputers: boolean;
  address: string;
  workstation: string;
  result: string;
  channel: string;
  logonType: string;
  findingId: string;
  changeDomain: string;
  summary: boolean;
  failedLogonCount: boolean;
  sampleNames: { name: string; count: number }[];
  problem?: { id: number; title: string; severity: string; address_count: number; attempts?: Record<string, unknown>[] };
  groupKey?: string;
  memberPage?: number;
};

function certificateDetails(code: string, data: unknown) {
  if (!data || typeof data !== "object") return [];
  const field = (key: string) => {
    const raw = (data as Record<string, unknown>)[key];
    const text = typeof raw === "string" || typeof raw === "number" ? String(raw).slice(0, 256).trim() : "";
    return text === "-" || text === "—" ? "" : text;
  };
  const name = field("template");
  if (code === "4898") return [name];
  if (code === "4886" || code === "4887") {
    return [name && journalText("certificate.template", { name }), code === "4887" && field("serial")];
  }
  if (code === "4870") {
    const raw = field("reason");
    const known = (["0", "1", "2", "3", "4", "5", "6"] as const).find((value) => value === raw);
    const reason = known ? journalText(`certificate.${known}`) : raw;
    return [field("serial"), reason && journalText("certificate.reason", { reason })];
  }
  return [];
}

function decode(row: Record<string, unknown>): JournalRow {
  const value = (key: string) => ["string", "number"].includes(typeof row[key]) && !["-", "—"].includes(String(row[key]).trim()) ? String(row[key]).trim() : "";
  const id = value("id");
  const messages = row.presentation_messages as Record<string, { code?: string }> | undefined;
  const reportedAccount = value("journal_reported_account");
  const initiator = value("journal_initiator");
  const account = value("journal_account") === "S-1-0-0"
    ? [reportedAccount, initiator].find((name) => name && name !== "S-1-0-0") ?? ""
    : value("journal_account");
  const code = value("event_id");
  const action = value("journal_action");
  const kerberos = kerberosCodes.find((eventCode) => eventCode === code);
  const rawLogonType = value("logon_type");
  const logonType = logonTypeCodes.find((type) => type === rawLogonType);
  const count = typeof row.event_count === "number" ? row.event_count : 1;
  const sampleNames = Array.isArray(row.journal_failed_logon_samples)
    ? row.journal_failed_logon_samples.filter((sample): sample is { name: string; count: number } =>
      sample != null && typeof sample.name === "string" && typeof sample.count === "number")
    : [];
  let title = messages?.title_text?.code === "events.unknown_type" ? "" : value("title_text");
  if (action === "failed_logon" || action === "privileged_logon") title = journalText(`action.${action}`);
  else if (kerberos && title) title = journalText(`event.${kerberos}`);
  if (/^\d+$/.test(code)) {
    const codeSuffix = new RegExp(`(?:\\s*\\(${code}\\)|\\s*[·–—:#]\\s*${code}|\\s+${code})$`);
    title = title.replace(codeSuffix, "").trimEnd();
  }
  if (row.journal_certificate) {
    title = [title, ...certificateDetails(code, row.journal_certificate)].filter(Boolean).join(" · ");
  }
  return {
    key: id || `${value("day")}:${value("summary_key") || [value("time_created_utc"), value("event_id"), account, value("journal_computer")].join(":")}`,
    id: /^[1-9][0-9]*$/.test(id) ? id : undefined,
    linkAvailable: row.event_link_available !== false,
    code, title,
    time: value("time_created_utc"),
    first: value("first_seen_utc"), last: value("last_seen_utc"),
    count, sourceCount: typeof row.journal_source_count === "number" ? row.journal_source_count : count,
    summary: Boolean(value("day") && value("summary_key")),
    failedLogonCount: row.journal_failed_logon_count === true, sampleNames,
    expandable: row.journal_expandable === true,
    service: value("journal_service_name"),
    account, reportedAccount: reportedAccount === "S-1-0-0" ? "" : reportedAccount,
    initiator: initiator === "S-1-0-0" ? "" : initiator,
    computer: value("journal_computer"), multipleComputers: row.journal_multiple_computers === true,
    address: value("journal_address"), result: value("journal_result"),
    workstation: value("journal_workstation"), channel: value("channel"),
    logonType: logonType ? journalText(`logon_type.${logonType}`) : "",
    findingId: /^[1-9][0-9]*$/.test(value("journal_finding_id")) ? value("journal_finding_id") : "",
    changeDomain: /^[1-9][0-9]*$/.test(value("journal_change_domain")) ? value("journal_change_domain") : "",
    problem: row.journal_problem as JournalRow["problem"],
  };
}

function pageWindow(result?: ReportResultDto) {
  const from = result?.window.from_utc;
  const to = result?.window.to_utc_exclusive;
  return from && to ? { from, to } : undefined;
}

function followup(params: URLSearchParams, window?: { from: string; to: string }, cursor?: string | null) {
  const next = new URLSearchParams(params);
  if (window) {
    next.set("period", "custom");
    next.set("from", window.from);
    next.set("to", window.to);
  }
  if (cursor) next.set("cursor", cursor);
  return next;
}

export function earlierEventParams(id: string, time: string | null | undefined, source: URLSearchParams, zone: string) {
  const at = Date.parse(time ?? "");
  if (!Number.isFinite(at) || !/^[1-9]\d*$/.test(id)) return undefined;
  const params = new URLSearchParams();
  for (const key of ["domain", "finding", "source_plugin", "source_instance_id"])
    if (source.has(key)) params.set(key, source.get(key)!);
  const selectedStart = Date.parse(source.get("journal_from") ?? source.get("from") ?? "");
  const start = Math.max(at - 600_000, Number.isFinite(selectedStart) && selectedStart <= at ? selectedStart : -Infinity);
  params.set("period", "custom");
  params.set("from", new Date(start).toISOString());
  params.set("to", new Date(at + 1).toISOString());
  params.set("tz", zone);
  params.set("before", id);
  params.set("limit", "5");
  return params;
}

export function EarlierJournalEvents({ items, zone, onSelect, href }: {
  items: Record<string, unknown>[]; zone: string; onSelect?: (row: JournalRow) => void; href?: (id: string) => string;
}) {
  const headingId = useId();
  return <section className="sli-ds-report__views">
    <h3 id={headingId}>{journalText("before")}</h3>
    <DataTable compact labelledBy={headingId} rows={items.map(decode)} rowKey={(item) => item.key} onRowClick={onSelect}
      stickyHeader={false} showFooter={false} columns={[
        { key: "time", label: journalText("columns.time.label"), kind: "datetime", render: (item) => eventTime(item, zone) },
        { key: "title", label: journalText("columns.event.label"), render: (item) => onSelect
          ? <button type="button" className="sli-ds-link" onClick={(event) => { event.stopPropagation(); onSelect(item); }}>{eventTitle(item)}</button>
          : item.id && href && item.count === 1 ? <a href={href(item.id)}>{eventTitle(item)}</a> : eventTitle(item) },
        { key: "account", label: journalText("account"), render: (item) => principalLabel(item.account) || EMPTY_VALUE },
        { key: "source", label: journalText("address"), render: (item) => item.address || item.workstation || EMPTY_VALUE },
        { key: "result", label: journalText("result"), render: (item) => resultLabel(item.result) },
      ]}/>
  </section>;
}

function resultLabel(value: string) {
  return value === "success" || value === "failure" ? journalText(`result.${value}`) : EMPTY_VALUE;
}

function eventName(row: JournalRow) {
  if (row.failedLogonCount) {
    const attempts = journalText(`attempts.${plural(row.count, { one: "one", few: "few", many: "many" }) as "one" | "few" | "many"}`, { count: formatNumber(row.count) });
    return journalText("unknown_account_attempts", { attempts });
  }
  const title = row.title || journalText("unknown_type");
  return row.summary ? `${journalText("summary")} · ${title}` : title;
}

function eventTitle(row: JournalRow) {
  return !row.failedLogonCount && row.count > 1 ? <>{eventName(row)}{" "}<span>×{formatNumber(row.sourceCount)}</span></> : eventName(row);
}

function eventTime(row: JournalRow, zone: string, details = false, showDate = false) {
  const format = (value: string, dates: boolean) => {
    if (!value || !Number.isFinite(Date.parse(value))) return EMPTY_VALUE;
    if (dates || (zone !== "browser" && !isValidTimeZone(zone))) return formatDateTime(value, zone, { seconds: true, withYear: details });
    return formatClockWithOffset(new Date(value), zone, true).time;
  };
  if (row.count > 1 && row.first && row.last) {
    const dates = details || dayKey(row.first, zone) !== dayKey(row.last, zone);
    return `${format(row.first, dates || showDate)} – ${format(row.last, dates)}`;
  }
  return format(row.last || row.time, details || showDate);
}

function pivotLink(value: string, type: Pivot, href: (type: Pivot, value: string) => string, onPivot: (type: Pivot, value: string) => void, label = value) {
  const principal = type === "account" ? principalLabel(value) : value;
  if (principal !== value) return principal;
  return value ? <a href={href(type, value)} onClick={(event) => {
    event.stopPropagation();
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    onPivot(type, value);
  }}>{label}</a> : EMPTY_VALUE;
}

function rememberEventReturn(event: MouseEvent<HTMLAnchorElement>) {
  event.stopPropagation();
  if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  const source = new URL(event.currentTarget.href).searchParams.get("return_to");
  if (source) window.history.replaceState(window.history.state, "", source);
}

function RepeatRows({ params, row, columns, onSelect, restoredMember, restoredPage }: {
  params: URLSearchParams; row: JournalRow; columns: TableColumn<JournalRow>[]; onSelect: (row: JournalRow) => void;
  restoredMember?: string; restoredPage?: number;
}) {
  const [page, setPage] = useState(0);
  const pendingRestore = useRef(true);
  const input = new URLSearchParams(params);
  input.set("expand", row.id!);
  input.set("limit", "25");
  const repeats = useInfiniteQuery({
    queryKey: ["journal", "repeats", input.toString()],
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) => api.reportV2Data("events.journal", followup(input, undefined, pageParam), signal),
    getNextPageParam: (last) => last.next_cursor || undefined,
    retry: false,
  });
  const loadedPages = repeats.data?.pages.length ?? 0;
  useEffect(() => {
    if (!pendingRestore.current || restoredPage === undefined || !loadedPages || repeats.isFetching || repeats.isError) return;
    if (loadedPages <= restoredPage && repeats.hasNextPage) void repeats.fetchNextPage();
    else {
      pendingRestore.current = false;
      setPage(Math.min(restoredPage, loadedPages - 1));
    }
  }, [restoredPage, loadedPages, repeats.isFetching, repeats.isError, repeats.hasNextPage, repeats.fetchNextPage]);
  const rows = repeats.data?.pages[page]?.items.map((item) => {
    const member = decode(item);
    return { ...member, account: row.account || member.account, groupKey: row.key, memberPage: page };
  }) ?? [];
  if (repeats.isLoading) return <span role="status">{t("state.loading")}</span>;
  return <>
    {rows.length ? <DataTable compact showEmptyColumns caption={journalText("expand")} rows={rows} rowKey={(item) => item.key} columns={columns}
      onRowClick={onSelect} selectedKey={restoredMember} stickyHeader={false}
      showFooter={page > 0 || repeats.hasNextPage}
      total={repeats.data?.pages[0]?.filtered_count}
      pagination={{
        start: page * 25 + 1, busy: repeats.isFetchingNextPage,
        onPrevious: page > 0 ? () => setPage(page - 1) : undefined,
        onNext: (repeats.data?.pages.length ?? 0) > page + 1 ? () => setPage(page + 1) : repeats.hasNextPage ? () => {
          void repeats.fetchNextPage().then((next) => { if ((next.data?.pages.length ?? 0) > page + 1) setPage(page + 1); });
        } : undefined,
      }}/> : null}
    {repeats.isError ? <div role="alert">{journalText("repeats_failed")}{" "}<Button onClick={() => void repeats.refetch()}>{t("state.retry")}</Button></div> : null}
  </>;
}

function JournalDetail({ row, params, zone, onClose, onSelect, onExpand, inline, link, pivot, eventHref }: {
  row: JournalRow; params: URLSearchParams; zone: string; onClose: () => void;
  onSelect: (row: JournalRow) => void; onExpand?: () => void; inline: boolean;
  link: (type: Pivot, value: string) => string; pivot: (type: Pivot, value: string) => void;
  eventHref: (row: JournalRow) => string;
}) {
  const context = earlierEventParams(row.id ?? "", row.time, params, zone);
  const earlier = useQuery({
    queryKey: ["journal", "before", context?.toString()],
    queryFn: ({ signal }) => api.reportV2Data("events.journal", context!, signal),
    enabled: Boolean(context && !row.expandable && params.has("from") && params.has("to")),
    retry: false,
  });
  const source = useQuery({
    queryKey: ["event", row.id],
    queryFn: ({ signal }) => api.event(row.id!, signal),
    enabled: Boolean(row.id && !row.expandable),
    retry: false,
  });
  const event = source.data?.item;
  const related = earlier.data?.items ?? [];
  const authentication = event?.event_data?.AuthenticationPackageName;
  const packageName = typeof authentication === "string" ? authentication.slice(0, 256) : "";
  const facts = [
    { label: journalText("result"), text: row.result === "success" || row.result === "failure" ? journalText(`result.${row.result}`) : "" },
    { label: journalText("service_name"), text: row.service || event?.card_facts?.service || "" },
    { label: journalText("account"), text: principalLabel(row.account), value: pivotLink(row.account, "account", link, pivot) },
    { label: journalText("reported_account"), text: row.reportedAccount !== row.account ? principalLabel(row.reportedAccount) : "" },
    { label: journalText("initiator"), text: principalLabel(row.initiator) },
    { label: journalText("address"), text: row.address, value: pivotLink(row.address, "address", link, pivot) },
    { label: journalText("workstation"), text: row.workstation },
    { label: journalText("computer"), text: row.multipleComputers ? journalText("multiple_computers") : row.computer,
      value: row.multipleComputers ? journalText("multiple_computers") : pivotLink(row.computer, "computer", link, pivot) },
    { label: journalText("logon_type"), text: row.logonType },
    { label: journalText("authentication"), text: packageName.toLowerCase() === "negotiate" ? journalText("negotiate") : packageName },
    { label: journalText("occurrences"), text: row.count > 1 ? formatNumber(row.count) : "" },
    { label: journalText("columns.channel.label"), text: row.channel },
  ].filter((fact) => fact.text);
  const title = `${eventName(row)}${!row.failedLogonCount && row.count > 1 ? ` ×${formatNumber(row.sourceCount)}` : ""}`;
  const sampled = row.sampleNames.reduce((sum, sample) => sum + sample.count, 0);
  const sampleCaption = sampled > 0 && sampled < row.count
    ? journalText("sample_coverage", { shown: formatNumber(sampled), total: formatNumber(row.count) })
    : journalText("sample_names");
  const stamp = new Date(row.last || row.time);
  const offset = Number.isFinite(stamp.getTime()) && (zone === "browser" || isValidTimeZone(zone)) ? formatClockWithOffset(stamp, zone).zone : "";
  const when = eventTime(row, zone, true);
  return <DetailDrawer open inline={inline} title={title} onClose={onClose}
    subtitle={[row.code, when, offset].filter(Boolean).join(" · ")}
    footer={<>
      {row.findingId ? <a className="sli-ds-button" href={`/app/report/security.problems?id=${row.findingId}`}>{journalText("open_problem")}</a> : null}
      {event && row.id ? row.linkAvailable
        ? <a className="sli-ds-button" href={eventHref(row)} onClick={rememberEventReturn}>{journalText("original")}</a>
        : <span>{EMPTY_VALUE}</span> : null}
      <CopyFactsButton text={[title, when, ...facts.map((fact) => `${fact.label} · ${fact.text}`)].join("\n")}/>
    </>}>
    <FactList facts={facts.map((fact) => ({ label: fact.label, value: fact.value ?? fact.text }))}/>
    {row.sampleNames.length > 0 ? <DataTable caption={sampleCaption} compact rows={row.sampleNames}
      rowKey={(sample) => sample.name} columns={[
        { key: "name", label: journalText("account"), render: (sample) => sample.name },
        { key: "count", label: journalText("occurrences"), render: (sample) => formatNumber(sample.count) },
      ]}/> : null}
    {related.length ? <EarlierJournalEvents items={related} zone={zone} onSelect={onSelect}/> : null}
    {earlier.isError || earlier.data?.state === "error" ? <div role="alert">{journalText("before_failed")}{" "}<Button onClick={() => void earlier.refetch()}>{t("state.retry")}</Button></div> : null}
    {onExpand ? <Button onClick={onExpand}>{journalText("source_count", { count: formatNumber(row.sourceCount) })}</Button> : null}
    <div className="sli-ds-header__meta">
      {(["account", "address", "computer"] as const).map((type) => row[type] && (type !== "account" || principalLabel(row.account) === row.account)
        ? <span key={type}>{pivotLink(row[type], type, link, pivot, journalText(`pivot.${type}`))}</span> : null)}
    </div>
  </DetailDrawer>;
}

function journalRouteValues(definition: ReportDefinitionDto, routeSearch: string): FilterValues {
  const search = new URLSearchParams(routeSearch);
  if (search.get("hide_open_problem_evidence") === "on") search.delete("hide_open_problem_evidence");
  const legacyDomain = search.get("domain_id");
  if (legacyDomain && !search.has("domain")) search.set("domain", legacyDomain);
  if (!categories.some((category) => category === search.get("view"))) {
    if (search.has("finding")) search.set("view", "failures");
    else search.delete("view");
  }
  search.delete("journal_part");
  return { collapse: "on", ...valuesFromSearch(definition, search) };
}

function journalFilterSearch(definition: ReportDefinitionDto, values: FilterValues, source: URLSearchParams) {
  const search = searchFromValues(definition, values);
  if (source.get("event_context") === "1") search.set("event_context", "1");
  return search;
}

function journalReturnSelection(search: URLSearchParams) {
  const row = search.get("journal_row");
  const group = search.get("journal_group");
  const page = Number(search.get("journal_page"));
  const size = Number(search.get("journal_size"));
  const memberPage = Number(search.get("journal_member_page"));
  const from = search.get("journal_from");
  const to = search.get("journal_to");
  if (!row || !/^[1-9]\d*$/.test(row) || !from || !to || !(Date.parse(from) < Date.parse(to)) ||
      !sizes.includes(size) || !Number.isSafeInteger(page) || page < 0) return undefined;
  return { row, page, size, from, to, group: group && /^[1-9]\d*$/.test(group) ? group : undefined,
    memberPage: Number.isSafeInteger(memberPage) && memberPage >= 0 ? memberPage : undefined };
}

export function EventJournal({ definition, initialSearch }: { definition: ReportDefinitionDto; initialSearch?: string }) {
  const { timeZone } = useTimeZone();
  const workspace = useWorkspacePeriod();
  const history = useRouter({ warn: false })?.history;
  const routeValues = (search: string) => {
    const values = journalRouteValues(definition, search);
    const explicitPeriod = readWorkspacePeriod("/report/events.journal", search, timeZone);
    values.period = explicitPeriod ?? (values.finding ? undefined : workspace?.period) ?? values.period;
    return values;
  };
  const [values, setValues] = useState(() => routeValues(initialSearch ?? window.location.search));
  const [routeSearch, setRouteSearch] = useState(initialSearch);
  const [entrySearch] = useState(() => new URLSearchParams(initialSearch ?? window.location.search));
  const [restored, setRestored] = useState(() => journalReturnSelection(entrySearch));
  const pendingRestore = useRef(Boolean(restored));
  const returnValues = new URLSearchParams(initialSearch ?? window.location.search).getAll("return_to");
  const returnTo = returnValues.length === 1 ? safeInvestigationReturnTo(returnValues[0], "") : "";
  const [size, setSize] = useState(restored?.size ?? 50);
  const [page, setPage] = useState(0);
  const [refresh, setRefresh] = useState(0);
  const [selection, setSelection] = useState<JournalRow | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [wide, setWide] = useState(false);
  if (initialSearch !== routeSearch) {
    setRouteSearch(initialSearch);
    if (initialSearch !== undefined) {
      const next = routeValues(initialSearch);
      // The router also sees the journal's own URL normalization.
      if (searchFromValues(definition, next).toString() !== searchFromValues(definition, values).toString()) {
        setValues(next);
        setPage(0);
        setExpanded(null);
        setSelection(null);
        setRestored(undefined);
      }
    }
  }
  useEffect(() => {
    const media = window.matchMedia?.("(min-width: 1376px)");
    if (!media) return;
    const update = () => setWide(media.matches);
    update();
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  useEffect(() => {
    const sourceSearch = new URLSearchParams(initialSearch ?? window.location.search);
    // The period picker can replace the URL before the route props update.
    const contextSearch = new URLSearchParams(history?.location.search ?? sourceSearch);
    const search = journalFilterSearch(definition, values, contextSearch);
    // Let finding links use the evidence window without changing the workspace period.
    if (values.finding && !sourceSearch.has("period")) search.delete("period");
    preserveNavigationView(search, window.location.search);
    if (returnTo) search.set("return_to", returnTo);
    const query = search.toString();
    const next = query ? `?${query}` : "";
    if (next !== window.location.search)
      window.history.replaceState(window.history.state, "", `${window.location.pathname}${next}${window.location.hash}`);
  }, [definition, history, initialSearch, values, returnTo]);

  const collapse = values.collapse !== "off";
  const finding = typeof values.finding === "string" ? values.finding : "";
  const problemLink = finding ? `/app/report/security.problems?${new URLSearchParams({
    id: finding, ...(typeof values.domain === "string" ? { domain: values.domain } : {}),
  })}` : "";
  const active = categories.find((category) => category === values.view) ?? "all";
  const valid = valuesReady(definition, values);
  const params = apiParams(definition, { ...values, view: active, collapse: collapse ? "on" : "off" }, { timeZone, limit: size });
  const overview = active === "all" && !String(values.q ?? "").trim() && !finding
    && !["source_instance_id", "expand", "before", "hide_open_problem_evidence", "pivot", "event_code", "source_ip", "computer"].some((key) => params.has(key));
  const period = values.period as PeriodValue;
  const longPeriod = period?.preset === "custom" ? Date.parse(period.to ?? "") - Date.parse(period.from ?? "") > 86_400_000
    : ["7d", "30d", "90d"].includes(period?.preset ?? "");
  const loadRowsFirst = !overview && (period?.preset === "24h" || longPeriod || Boolean(finding) || Boolean(values.q))
    && !["source_instance_id", "expand", "before"].some((key) => params.has(key));
  const requestKey = `${params}:${refresh}:${restored?.from ?? ""}:${restored?.to ?? ""}`;
  const currentRequest = useRef(requestKey);
  currentRequest.current = requestKey;
  const data = useInfiniteQuery({
    queryKey: ["journal", definition.key, params.toString(), refresh, restored?.from, restored?.to],
    initialPageParam: { window: restored } as { cursor?: string; window?: { from: string; to: string } },
    queryFn: ({ pageParam, signal }) => {
      const request = followup(params, pageParam.window, pageParam.cursor);
      if (overview) request.set("journal_part", "overview");
      else if (loadRowsFirst && !pageParam.cursor) request.set("journal_part", "rows");
      return api.reportV2Data(definition.key, request, signal);
    },
    getNextPageParam: (last, all) => last.next_cursor && (!overview || last.has_more)
      ? { cursor: last.next_cursor, window: pageWindow(all[0]) } : undefined,
    enabled: valid,
    retry: false,
  });
  const loadedPages = data.data?.pages.length ?? 0;
  useEffect(() => {
    if (!pendingRestore.current || !restored || !loadedPages || data.isFetching || data.isError) return;
    if (loadedPages <= restored.page && data.hasNextPage) void data.fetchNextPage();
    else {
      pendingRestore.current = false;
      setPage(Math.min(restored.page, loadedPages - 1));
      setExpanded(restored.group ?? null);
    }
  }, [restored, loadedPages, data.isFetching, data.isError, data.hasNextPage, data.fetchNextPage]);
  useEffect(() => {
    if (restored && loadedPages > 0 && page === restored.page)
      document.querySelector<HTMLElement>('tr[data-selected="true"]')?.scrollIntoView?.({ block: "nearest" });
  }, [restored, page, loadedPages]);
  const first = data.data?.pages[0];
  const result = data.data?.pages[page];
  const rows = result?.items.map(decode) ?? [];
  const windowBounds = pageWindow(first);
  const multiDay = !!windowBounds && Date.parse(windowBounds.to) - Date.parse(windowBounds.from) > 86_400_000;
  const fixedParams = followup(params, windowBounds);
  const overviewLinks = new URLSearchParams(windowBounds ? {
    period: "custom", ...windowBounds, ...(typeof values.domain === "string" ? { domain: values.domain } : {}),
  } : {});
  if (values.scope === "all") overviewLinks.set("scope", "all");
  const summaryParams = new URLSearchParams(fixedParams);
  summaryParams.set("journal_part", "summary");
  summaryParams.set("limit", "1");
  const needsSummary = first?.journal_summary_pending === true && Boolean(windowBounds);
  const summary = useQuery({
    queryKey: ["journal-summary", definition.key, summaryParams.toString(), refresh],
    queryFn: ({ signal }) => api.reportV2Data(definition.key, summaryParams, signal),
    enabled: valid && needsSummary,
    retry: false,
  });
  const summaryFailed = needsSummary && (summary.isError || summary.data?.state === "error" || summary.data?.state === "denied");
  const periodSummary = needsSummary && !summaryFailed ? summary.data ?? first : first;
  const csv = useMutation({ mutationFn: async (input: URLSearchParams) => {
    const { blob, truncated } = await api.exportJournalCsv(input);
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "events.journal.csv";
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    return { truncated, input: input.toString() };
  } });
  const change = (next: FilterValues) => {
    setPage(0); setExpanded(null); setSelection(null); setRestored(undefined); setValues(next);
  };
  const pivotValues = (type: Pivot, value: string) => ({ ...values, q: value, pivot: type, view: finding ? active : "all",
    server: undefined, result: undefined, source_ip: undefined, computer: undefined, event_code: undefined });
  const currentSearch = new URLSearchParams(initialSearch ?? window.location.search);
  const link = (type: Pivot, value: string) =>
    `?${journalFilterSearch(definition, pivotValues(type, value), new URLSearchParams(history?.location.search ?? currentSearch))}`;
  const pivot = (type: Pivot, value: string) => change(pivotValues(type, value));
  const pickPage = (index: number) => { setPage(index); setExpanded(null); setSelection(null); };
  const eventHref = (row: JournalRow) => {
    if (!row.id) return "";
    const query = new URLSearchParams(window.location.search);
    query.delete("journal_group");
    query.delete("journal_member_page");
    if (windowBounds) {
      query.set("journal_row", row.id);
      query.set("journal_page", String(page));
      query.set("journal_size", String(size));
      query.set("journal_from", windowBounds.from);
      query.set("journal_to", windowBounds.to);
      if (row.groupKey) {
        query.set("journal_group", row.groupKey);
        query.set("journal_member_page", String(row.memberPage ?? 0));
      }
    }
    const exact = new URLSearchParams({ event_db_id: row.id });
    return withReturnTo(`/app/events/${row.id}?${exact}`, `${window.location.pathname}?${query}`);
  };
  const counts = periodSummary?.journal_counts;
  const tabs = categories.map((key) => ({
    key, label: <>{journalText(`view.${key}`)}{typeof counts?.[key] === "number" ? ` ${formatNumber(counts[key])}` : null}</>,
  }));
  const defaults = { ...defaultValues(definition), collapse: "on" };
  const hasExplicitScope = ["domain", "domain_id", "scope"].some(key => entrySearch.has(key) || currentSearch.has(key));
  const firstAdSource = useFirstAdSource(currentSearch, !finding && !hasExplicitScope && page === 0 && active === "all"
    && searchFromValues(definition, values).toString() === searchFromValues(definition, defaults).toString()
    && definition.access?.allowed !== false && data.isSuccess && !data.isFetching && isEmptyFirstAdReportResult(first));
  const filterDefinitions: FilterField[] = filterFields(definition).filter((field) => ["q", "result", "source_ip", "computer", "event_code"].includes(field.key)).map((field) => (
    field.key === "q" && field.kind === "text" ? { ...field, immediate: true, placeholder: journalText("search") }
      : field.key === "result" && field.kind === "select" ? { ...field, label: journalText("result"), immediate: true, hideLabel: true, options: [
          { value: "", label: journalText("result.any") },
          { value: "success", label: journalText("result.success") },
          { value: "failure", label: journalText("result.failure") },
        ] } : field.kind === "text" ? { ...field, label: field.key === "source_ip" ? journalText("source_ip")
          : field.key === "computer" ? journalText("computer") : journalText("event_code") } : field
  ));
  filterDefinitions.push(
    { key: "collapse", kind: "checkbox", label: journalText("collapse"), onValue: "on", offValue: "off" },
  );
  if (overview && rows.length > 0) filterDefinitions.push({ key: "show_problem_attempts", kind: "checkbox",
    label: journalText("show_problem_attempts"), onValue: "on", offValue: "off" });
  const quantity = (key: "attempts" | "addresses", count: number) => journalText(
    `${key}.${plural(count, { one: "one", few: "few", many: "many" }) as "one" | "few" | "many"}`, { count: formatNumber(count) });
  const serviceOnly = active === "service" || (rows.length > 0 && rows.every((row) => row.service));
  const columns = ([
    { key: "time", label: journalText("columns.time.label"), kind: "datetime", render: (row) => eventTime(row, timeZone, false, multiDay) },
    { key: "title", label: journalText("columns.event.label"), wrap: true, render: (row) => row.problem ? <>
        <SeverityBadge severity={row.problem.severity}/>{" "}
        {journalText("problem_totals", { title: row.problem.title, attempts: quantity("attempts", row.count),
          addresses: quantity("addresses", row.problem.address_count) })}{" · "}
        <a href={`/app/report/security.problems?id=${row.problem.id}`}>{journalText("problem_number", { id: row.problem.id })} →</a>
      </> : <span className="sli-ds-table__cell-line">
        {row.expandable && row.id ? <Button variant="ghost" icon={expanded === row.key ? "chevron-down" : "chevron"}
          aria-label={journalText(expanded === row.key ? "fold" : "expand")} aria-expanded={expanded === row.key}
          onClick={(event) => { event.stopPropagation(); setExpanded(expanded === row.key ? null : row.key); }}/> : null}
        <span title={row.failedLogonCount ? eventName(row) : row.title || undefined}>{eventTitle(row)}{row.service ? " · " + row.service : ""}</span>
        {row.code ? row.id && row.linkAvailable && row.count === 1 && !row.expandable
          ? <a href={eventHref(row)} onClick={rememberEventReturn}>{row.code}</a>
          : <span className="sli-ds-muted">{row.code}</span> : null}
        {!finding && row.findingId ? <a href={`/app/report/security.problems?id=${row.findingId}`}
          onClick={(event) => event.stopPropagation()}>{journalText("problem_number", { id: row.findingId })}</a> : null}
        {row.id && row.changeDomain && windowBounds ? <a className="sli-ds-button" data-variant="ghost" href={`/app/report/security.events.chains?${new URLSearchParams({
          domain: row.changeDomain, period: "custom", from: windowBounds.from, to: windowBounds.to,
          event_db_id: row.id, repeat_mode: "individual",
        })}`} onClick={(event) => event.stopPropagation()}>{journalText("open_change")}</a> : null}
      </span> },
    { key: "account", label: journalText("account"), render: (row) => row.problem ? null : pivotLink(row.account, "account", link, pivot) },
    { key: "initiator", label: journalText("initiator"), mobile: false, render: (row) => row.problem ? null : pivotLink(row.initiator, "account", link, pivot) },
    { key: "address", label: journalText("address"), mobile: false,
      render: (row) => row.problem ? null : row.address ? pivotLink(row.address, "address", link, pivot) : row.workstation || EMPTY_VALUE },
    { key: "computer", label: journalText("computer"),
      render: (row) => row.problem ? null : row.multipleComputers ? journalText("multiple_computers") : pivotLink(row.computer, "computer", link, pivot) },
    { key: "result", label: journalText("result"), render: (row) => row.problem ? null : resultLabel(row.result) },
  ] satisfies TableColumn<JournalRow>[]).filter((column) => {
    if (!serviceOnly) return true;
    switch (column.key) {
      case "account": return rows.some((row) => row.account);
      case "initiator": return rows.some((row) => row.initiator);
      case "address": return rows.some((row) => row.address || row.workstation);
      case "result": return rows.some((row) => row.result);
      default: return true;
    }
  });
  const denied = first?.state === "denied" || data.error instanceof ApiResponseError && data.error.status === 403;
  if (denied) return <ReportDenied reportKey={definition.key} page/>;
  const drawer = selection ? <JournalDetail row={selection} params={fixedParams} zone={timeZone}
    inline={wide} onClose={() => setSelection(null)} onSelect={setSelection}
    link={link} pivot={pivot} eventHref={eventHref} onExpand={selection.expandable ? () => setExpanded(selection.key) : undefined}/> : undefined;
  const footer = <><div className="sli-ds-header__meta" role="group" aria-label={journalText("page_size")}>
    {journalText("page_size")}{sizes.map((value) => <button type="button" className="sli-ds-chip" key={value} aria-pressed={size === value}
      onClick={() => { pickPage(0); setRestored(undefined); setSize(value); }}>{value}</button>)}
    </div>
    {typeof periodSummary?.journal_event_count === "number" ? <span>{journalText("event_count", { count: formatNumber(periodSummary.journal_event_count) })}</span> : null}</>;
  let content: ReactNode;
  if (!rows.length) content = firstAdSource ? <FirstAdSource/>
    : <p role="status">{journalText(first?.state === "not_collected" ? "not_loaded" : "empty")}</p>;
  else content = <DataTable compact showEmptyColumns caption={definition.title} rows={rows} rowKey={(row) => row.key}
    preferenceKey={definition.key} densityOptions={["compact", "comfortable"]}
    columns={columns.map((column) => ({ ...column, hiddenByDefault: column.key === "title" ? undefined : false }))}
    sort={{ field: "time", direction: "desc" }} selectedKey={selection?.key ?? (restored?.page === page ? restored.group ?? restored.row : undefined)} onRowClick={setSelection}
    canActivateRow={(row) => !row.problem} footerControls={footer}
    expanded={(row) => row.problem?.attempts && values.show_problem_attempts === "on" ? <>
      {row.problem.attempts.length > 0 ? <DataTable compact showEmptyColumns showFooter={false} columns={columns}
        caption={journalText("show_problem_attempts")} rows={row.problem.attempts.map((attempt) => {
          const decoded = decode(attempt);
          return { ...decoded, title: decoded.title || journalText(decoded.result === "success" ? "logon_success" : "logon_failure") };
        })} rowKey={(attempt) => attempt.key}/> : null}
      {row.count > row.problem.attempts.length && windowBounds ? <a href={`/app/report/events.journal?${new URLSearchParams({
        ...Object.fromEntries(overviewLinks), finding: String(row.problem.id), view: "all", collapse: "off",
      })}`}>{journalText("more_problem_attempts", { count: formatNumber(row.count - row.problem.attempts.length) })}</a> : null}
    </> : expanded === row.key && row.id ? <RepeatRows params={fixedParams} row={row} columns={columns} onSelect={setSelection}
      restoredMember={restored?.group === row.key ? restored.row : undefined}
      restoredPage={restored?.group === row.key ? restored.memberPage : undefined}/> : null}
    pagination={{ start: page * size + 1, busy: data.isFetchingNextPage,
      label: journalText("page_number", { page: page + 1 }),
      nextLabel: overview ? t("table.loadMore") : undefined,
      onPrevious: page > 0 ? () => pickPage(page - 1) : undefined,
      onNext: data.data && page < data.data.pages.length - 1 ? () => pickPage(page + 1) : data.hasNextPage ? () => {
        void data.fetchNextPage().then((next) => {
          if (currentRequest.current === requestKey && next.data && next.data.pages.length > page + 1) pickPage(page + 1);
        });
      } : undefined,
    }}/>;
  const loadFailure = journalText(values.q ? "search_failed" : "load_failed");
  const failed = data.isError && !data.isFetchNextPageError || first?.state === "error";
  const histogram = overview && first?.state !== "empty" && first?.items.length ? first.histogram : undefined;
  const facets = failed || first?.state === "denied" || summaryFailed ? undefined
    : (needsSummary ? summary.data : first)?.journal_facets;
  const codeTitles = new Map<string, string>();
  const hosts = new Set<string>();
  for (const row of rows) {
    if (row.code && !codeTitles.has(row.code)) codeTitles.set(row.code, row.title || row.code);
    if (row.computer && !row.multipleComputers) hosts.add(row.computer);
  }
  const topFacets = (counts: Record<string, number> | undefined, labels: Iterable<string>) => counts
    ? Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 5)
    : Array.from(labels).slice(0, 5).map((label) => [label, undefined] as const);
  const topCodes = topFacets(facets?.event_codes, codeTitles.keys());
  const topHosts = topFacets(facets?.computers, hosts);
  const showFacets = rows.length > 0 && !finding && (topCodes.length > 0 || topHosts.length > 0);
  return <Tabs items={tabs} active={active} onChange={(key) => change({ ...values, view: key })}>
    <ReportLayout title={definition.title} domain={typeof values.domain === "string" ? values.domain : undefined}
      metrics={histogram?.buckets?.length ? <Chart height={120}
        title={journalText(histogram.interval === "hour" ? "events_by_hour" : "events_by_day")}
        spec={{ kind: "timeseries", stacked: true, bars: true, bucket: histogram.interval, series: (["success", "failure"] as const).map((outcome) => ({
          name: resultLabel(outcome), points: histogram.buckets.map((bucket) => ({
            x: histogram.interval === "day" ? bucket.at.slice(0, 10) : bucket.at, y: bucket[outcome],
          })),
        })) }}/> : undefined}
      controls={{
        period: finding ? undefined : {
          value: period?.preset === "custom" && windowBounds ? { preset: "custom", ...windowBounds } : period,
          presets: workspace ? workspacePeriodPresets : definition.params.find((param) => param.key === "period")?.presets,
          bounds: windowBounds,
          showBounds: true,
          precision: "datetime-local",
          strictRange: true,
          onChange: (period) => {
            workspace?.setPeriod(period);
            change({ ...values, period });
          },
        },
        updatedAt: first?.window.generated_at_utc ?? (first ? data.dataUpdatedAt : undefined),
        refreshing: data.isFetching,
        onRefresh: valid ? () => { pickPage(0); setRestored(undefined); setRefresh((value) => value + 1); } : undefined,
      }}
      actions={<>
        {problemLink ? <a className="sli-ds-button" href={problemLink}>{journalText("problem_number", { id: finding })}</a> : null}
        {returnTo ? <a className="sli-ds-button" href={returnTo}>{t("investigations.case.return_to_source_report")}</a> : null}
        {definition.export && windowBounds && valid && !params.has("expand") && !params.has("before") ? <Button icon="download" disabled={csv.isPending}
          onClick={() => csv.mutate(fixedParams)}>{journalText("export_csv")}</Button> : null}
      </>}
      filters={<><TabList label={journalText("params.view.label")}/><FilterBar layout="inline" fields={filterDefinitions} primaryKeys={["q", "result", "collapse", "show_problem_attempts"]} values={values} applyInline
        defaults={{ ...defaults, domain: values.domain, period: values.period }}
        onApply={(next) => change({ ...next, pivot: next.q === values.q ? values.pivot : undefined })}/></>}
      state={data.isLoading ? "loading" : failed ? "error" : "ok"}
      stateView={failed ? <div role="alert">{loadFailure} <Button onClick={() => void data.refetch()}>{t("state.retry")}</Button></div> : undefined}
      busy={data.isFetching && !data.isLoading} drawer={!wide ? drawer : undefined} inlineDrawer={wide ? drawer : undefined}>
      <TabPanel>{overview && windowBounds && typeof first?.journal_change_count === "number" && first.journal_change_count > 0
        ? <div className="sli-ds-link-list">
          <span>{journalText("changes_in_period", { count: formatNumber(first.journal_change_count) })}</span>
          <a href={`/app/report/security.events.chains?${overviewLinks}`}>{journalText("open_changes")}</a>
        </div> : null}
        {(overview || active === "authentication" || active === "failures") && !finding && windowBounds && !failed &&
          <JournalValidationEvidence domain={typeof values.domain === "string" ? values.domain : ""}
            from={windowBounds.from} to={windowBounds.to}/>}
        {showFacets ? (
          <section className="sli-ds-flagship-grid-2" data-journal-facets aria-label={t("flagship.journal.facets")}>
            <FlagshipCard title={t("flagship.journal.eventIds")} count={facets?.event_codes ? formatNumber(Object.keys(facets.event_codes).length) : EMPTY_VALUE}>
              <div className="sli-ds-matrix">
                {topCodes.map(([code, count]) => {
                  const title = codeTitles.get(code) ?? code;
                  const pressed = String(values.event_code ?? "") === code;
                  return (
                    <button key={code} type="button" className="sli-ds-matrix__row sli-ds-matrix__row--split"
                      aria-pressed={pressed} title={title !== code ? `${code} — ${title}` : code}
                      onClick={() => change({ ...values, event_code: pressed ? "" : code })}>
                      <span className="sli-ds-matrix__label sli-ds-mono">{`ID ${code}`}</span>
                      <span className="sli-ds-matrix__num">{formatNumber(count)}</span>
                    </button>
                  );
                })}
              </div>
            </FlagshipCard>
            <FlagshipCard title={t("flagship.journal.hosts")} count={facets?.computers ? formatNumber(Object.keys(facets.computers).length) : EMPTY_VALUE}>
              <div className="sli-ds-matrix">
                {topHosts.map(([host, cnt]) => {
                  const pressed = String(values.computer ?? "") === host;
                  const shortHost = host.split(".")[0];
                  return (
                    <button key={host} type="button" className="sli-ds-matrix__row sli-ds-matrix__row--split"
                      aria-pressed={pressed} title={host}
                      onClick={() => change({ ...values, computer: pressed ? "" : host })}>
                      <span className="sli-ds-matrix__label">{`${shortHost} · ${formatNumber(cnt)}`}</span>
                    </button>
                  );
                })}
              </div>
            </FlagshipCard>
          </section>
        ) : null}
        {content}{data.isFetchNextPageError ? <div role="alert">{loadFailure}</div> : null}
        {summaryFailed ? <div role="status">{journalText("summary_failed")} <Button onClick={() => void summary.refetch()}>{t("state.retry")}</Button></div> : null}
        {csv.data?.truncated && csv.data.input === fixedParams.toString() ? <span role="status">{journalText("export_truncated")}</span> : null}
        {csv.isError && csv.variables?.toString() === fixedParams.toString() ? <span role="alert">{journalText("export_failed")}</span> : null}
      </TabPanel>
    </ReportLayout>
  </Tabs>;
}

import { Select } from "../../design-system/Select";
import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto } from "../../api/report-v2-types";
import { DataTable, DetailDrawer, Icon, ReportLayout, SeverityBadge, type TableColumn } from "../../design-system";
import { getLocale, plural, t, type MessageKey } from "../../i18n";
import { formatNumber, EMPTY_VALUE } from "../../shared/format";
import { useTimeZone } from "../../shared/time-zone";
import { adRequirementExcerptTranslations } from "../../i18n/ru";
import { safeInvestigationReturnTo } from "../investigation-context";
import { preserveNavigationView } from "../navigation";
import { useEffectiveAccess } from "../App";
import { adSettingsHref } from "../admin/ad-settings-link";
import { withReturnTo } from "./legacy";
import { ReportDenied } from "./ReportDenied";
import { apiParams, searchFromValues, valuesFromSearch, valuesReady, paramOptions } from "./state";

type Row = Record<string, unknown>;
const categories = ["domain_controllers", "replication", "dns", "policies", "trusts", "other"] as const;
const objectTypes = ["password_policy", "domain_controller", "domain", "replication_link", "domain_trust"] as const;
const category = (row: Row) => categories.find((key) => key === row.category) ?? "other";
const results = ["all", "failed", "not_evaluated", "policy_not_defined", "passed"] as const;
type ParameterFilters = { result: (typeof results)[number]; query: string; category: string; objectType: string };
const copy = (key: string, params?: Record<string, string | number>) => t(`reports.ad.state.${key}` as MessageKey, params);
const id = (row: Row) => String(row.row_id ?? row.id ?? "");
const text = (value: unknown) => typeof value === "string" && value.trim() ? value.trim().slice(0, 512) : undefined;
const controllerName = (value: unknown) => {
  const name = text(value);
  return name?.match(/^CN=(?:NTDS Settings,CN=)?([^,]+),/i)?.[1] ?? name;
};

const observed = (row: Row) => row.actual_value != null
  && !["", "—", "unknown", "unavailable", "timeout", "not_collected", "not_evaluated", "partial"].includes(String(row.actual_value).toLowerCase());
const group = (row: Row) => row.qualification === "failed" || row.qualification === "passed" || row.qualification === "policy_not_defined"
  ? row.qualification : "not_evaluated";
const outcome = (row: Row) => row.qualification === "failed" ? copy("deviation") : row.qualification === "passed" ? copy("passed")
  : row.qualification === "policy_not_defined" ? copy("no_requirement") : copy("filter.not_evaluated");
const label = (row: Row) => row.control_id === "dc.sysvol" || row.control_id === "dc.netlogon"
  ? t(`reports.v2.ad.infrastructure.controls.${row.control_id}.label`) : text(row.label) ?? EMPTY_VALUE;
const objectName = (row: Row) => {
  const name = text(row.entity_type === "password_policy" ? row.domain_name : row.entity_name);
  return name ? name.split(/\s*(?:→|->)\s*/).map(controllerName).join(" → ") : EMPTY_VALUE;
};
const expected = (row: Row) => row.authority === "not_defined" || group(row) === "policy_not_defined" ? EMPTY_VALUE
  : text(row.expected_condition)?.replace(/^(?:Правило отчёта|Report rule) v1:\s*/i, "") || undefined;
const entityId = (entity: unknown) => /^[1-9]\d*$/.test(String(entity)) ? String(entity) : null;
const inApp = (path: string) => withReturnTo(path, `${window.location.pathname}${window.location.search}`);

function entityLink(name: string, entity: unknown) {
  return entityId(entity) ? <a href={inApp(`/app/entities/${encodeURIComponent(String(entity))}`)} onClick={(event) => event.stopPropagation()}>{name}</a> : name;
}

function objectLink(row: Row) {
  return entityLink(objectName(row), row.entity_type === "password_policy" ? row.domain_entity_id : row.entity_id);
}

function Failure({ subject, retry }: { subject: string; retry: () => void }) {
  return <div role="alert">{copy("load_failed", { subject })}{" "}<button type="button" className="sli-ds-button" onClick={retry}>{t("state.retry")}</button></div>;
}

function quantity(unit: "characters" | "passwords" | "attempts" | "days" | "minutes", count: number) {
  const form = plural(count, { one: "one", few: "few", many: "many", other: "many" });
  return copy(`${unit}.${form}`, { count: formatNumber(count) });
}

function valueText(item: Row): string {
  const value = item.actual_value;
  if (item.control_id === "dc.security_updates" && value === "—") return EMPTY_VALUE;
  if (!observed(item)) return copy("not_collected");
  if (value === "not_required") return copy("not_required");
  if (value === "single_controller") return copy("single_controller");
  const number = typeof value === "number" ? value : typeof value === "string" && /^\d+$/.test(value) ? Number(value) : null;
  switch (item.control_id) {
    case "dc.dns": if (value === "passed" || value === "failed") return copy(value === "passed" ? "dns_registered" : "dns_missing"); break;
    case "dc.advertising": if (value === "passed") return copy("advertised"); break;
    case "dc.connectivity": if (value === "passed") return copy("responding"); break;
    case "dc.services": if (value === "passed" || value === "failed") return copy(value === "passed" ? "running" : "service_check_failed"); break;
    case "dc.sysvol": case "dc.netlogon": if (value === "passed" || value === "failed") return copy(value === "passed" ? "accessible" : "share_check_failed"); break;
    case "domain.krbtgt": return number === null ? EMPTY_VALUE : quantity("days", number);
    case "password.minimum_length": return number === null ? EMPTY_VALUE : quantity("characters", number);
    case "password.history_length": return number === null ? EMPTY_VALUE : quantity("passwords", number);
    case "password.lockout_threshold": return number === 0 ? copy("disabled") : number === null ? EMPTY_VALUE : quantity("attempts", number);
    case "password.minimum_age": case "password.maximum_age": case "password.lockout_duration": case "password.lockout_observation_window": {
      const duration = /^(?:(\d+)\.)?(\d{2}):(\d{2}):(\d{2})$/.exec(String(value));
      if (!duration) break;
      const minutes = Number(duration[1] ?? 0) * 1440 + Number(duration[2]) * 60 + Number(duration[3]) + Number(duration[4]) / 60;
      if (minutes === 0 && item.control_id === "password.maximum_age") return copy("never_expires");
      if (minutes === 0 && item.control_id === "password.lockout_duration") return copy("manual_unlock");
      return minutes % 1440 === 0 && item.control_id.toString().endsWith("age") ? quantity("days", minutes / 1440) : quantity("minutes", minutes);
    }
    case "password.properties": return number === null ? EMPTY_VALUE : copy(number % 2 === 1 ? "enabled" : "disabled");
    case "domain.functional_level": case "forest.functional_level": {
      const versions: Record<string, string> = { "0": "2000", "1": "2003", "2": "2003", "3": "2008", "4": "2008 R2", "5": "2012", "6": "2012 R2", "7": "2016", "10": "2025" };
      if (Object.hasOwn(versions, String(value))) return `Windows Server ${versions[String(value)]}`;
    }
  }
  if (value === "passed" || value === "failed") return copy(value === "passed" ? "check_passed" : "check_failed");
  return String(item.actual_text ?? EMPTY_VALUE).slice(0, 512);
}

const detailCopy = (key: string, params?: Record<string, string>) =>
  t(`reports.v2.ad.infrastructure.controls.${key}` as MessageKey, params);

function stamp(value: unknown, zone: string) {
  const at = text(value);
  if (!at || !Number.isFinite(Date.parse(at))) return EMPTY_VALUE;
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone: zone === "browser" ? undefined : zone, day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23",
  }).formatToParts(new Date(at));
  const part = (key: string) => parts.find((p) => p.type === key)?.value;
  return `${part("day")}.${part("month")}, ${part("hour")}:${part("minute")}`;
}

function factText(row: Row, zone: string) {
  if (row.control_id !== "replication.pair") return valueText(row);
  const time = stamp(row.last_success_utc, zone);
  if (row.actual_value === "since") return detailCopy("replication.pair.fact.since", { time });
  return row.actual_value === "success" ? time : text(row.actual_text) ?? EMPTY_VALUE;
}

function Fact({ row }: { row: Row }) {
  const { timeZone } = useTimeZone();
  const at = text(row.previous_at_utc);
  return <span className={group(row) === "not_evaluated" ? "sli-ds-muted" : undefined}>{factText(row, timeZone)}
    {at && Number.isFinite(Date.parse(at)) ? <> · <time dateTime={at}>{stamp(at, timeZone)}</time></> : null}</span>;
}

function ResultSign({ row }: { row: Row }) {
  const status = group(row);
  const color = status === "failed" ? "var(--sli-danger-text)" : "var(--sli-text-muted)";
  const sign = { failed: "✕", passed: "✓", policy_not_defined: "–", not_evaluated: "?" }[status];
  return <span aria-hidden="true" title={outcome(row)} style={{ color }}>{sign}</span>;
}

function RequirementSource({ source, alternative = false }: { source: unknown; alternative?: boolean }) {
  if (!source || typeof source !== "object") return null;
  const { title, url, excerpt } = source as Row;
  if (typeof url !== "string" || !url.startsWith("https://") || typeof title !== "string" || typeof excerpt !== "string") return null;
  const quote = getLocale() === "ru" ? adRequirementExcerptTranslations.get(excerpt) : excerpt;
  const link = <a className="sli-ds-link-button" href={url} target="_blank" rel="noopener noreferrer">{title}</a>;
  return <div className="sli-ds-muted">
    {alternative ? <>{link}{" · "}</> : <>{link}<br/></>}
    {quote ? <>«{quote}»</> : null}
  </div>;
}

function DetailTable({ row, exportHref }: { row: Row; exportHref?: string }) {
  const { timeZone } = useTimeZone();
  const owners = row.control_id === "domain.spn";
  const data = owners ? row.owners : row.partitions;
  if (!Array.isArray(data) || !data.length) return null;
  const rows: Row[] = data.map((item, index) => ({ ...item, id: index }));
  const columns: TableColumn<Row>[] = owners ? [
    { key: "spn", label: detailCopy("domain.spn.name"), render: (item) => text(item.spn) ?? EMPTY_VALUE },
    { key: "owner", label: detailCopy("domain.spn.owner"), render: (item) => entityLink(text(item.entity_name) ?? copy("not_collected"), item.entity_id) },
  ] : [
    { key: "partition", label: detailCopy("replication.pair.partition"), render: (item) => {
      const name = text(item.naming_context);
      if (!name) return EMPTY_VALUE;
      return <span title={name}>{name.match(/^CN=([^,]+)/i)?.[1] ?? name.replace(/^DC=/i, "").replace(/,DC=/gi, ".")}</span>;
    } },
    { key: "success", label: detailCopy("replication.pair.success"), render: (item) => stamp(item.last_replication_success_utc, timeZone) },
    { key: "failures", label: detailCopy("replication.pair.failures"), render: (item) => typeof item.consecutive_failure_count === "number" ? item.consecutive_failure_count : EMPTY_VALUE },
  ];
  const params = new URLSearchParams({ tab: "controls", lang: getLocale(), domain: String(row.domain_id), row_id: id(row) });
  return <section>
    <DataTable caption={label(row)} columns={columns} rows={rows} rowKey={id} wrapCells="all"/>
    {owners && exportHref ? <a className="sli-ds-button" href={`${exportHref}?${params}`} download
      aria-label={t("reports.renderer.export_csv")}><Icon name="download"/>CSV</a> : null}
  </section>;
}

function CheckPanel({ row, close, inline, exportHref }: { exportHref?: string; row: Row; inline: boolean; close: () => void }) {
  const status = group(row);
  const requirement = expected(row);
  const name = objectName(row);
  const controller = status === "failed" && row.entity_type === "domain_controller" ? entityId(row.entity_id) : null;
  const returnUrl = new URL(window.location.href);
  returnUrl.searchParams.set("row_id", id(row));
  const sectionHeading = { margin: "0 0 var(--sli-space-1)", color: "var(--sli-text-muted)", fontSize: "var(--sli-text-sm)" };
  return <DetailDrawer open inline={inline} inlineDialog onClose={close} title={<><ResultSign row={row}/>{" "}{label(row)} · {name}</>}
    footer={controller ? <a className="sli-ds-link-button" href={withReturnTo(`/app/entities/${controller}`, returnUrl.pathname + returnUrl.search)}>{copy("controller_card", { name })}</a> : undefined}>
    {status === "failed" && row.severity ? <SeverityBadge severity={row.severity}/> : null}
    {status === "failed" ? ([["finding", "what_found"], ["threat", "what_risk"], ["action", "what_action"]] as const).map(([field, heading]) => {
      const value = text(row[field]);
      if (!value) return null;
      return field === "action"
        ? <section key={field} className="sli-ds-action-box" style={{ overflowWrap: "anywhere" }}><h3 className="sli-ds-action-box__label">{copy(heading)}</h3>{value}</section>
        : <section key={field} style={{ overflowWrap: "anywhere" }}><h3 style={sectionHeading}>{copy(heading)}</h3>{value}</section>;
    }) : status !== "passed" ? <Fact row={row}/> : null}
    {row.control_id === "domain.spn" || row.control_id === "replication.pair"
      ? <DetailTable row={row} exportHref={exportHref}/> : null}
    {requirement && !(status === "failed" && (row.control_id === "domain.spn" || row.control_id === "replication.pair")) && status !== "policy_not_defined" ? <section style={{ overflowWrap: "anywhere" }}>
      <h3 style={sectionHeading}>{copy("expected")}</h3>
      <div>{requirement}</div>
      <RequirementSource source={row.basis}/>
      <RequirementSource source={row.alternative} alternative/>
    </section> : null}
  </DetailDrawer>;
}

function Parameters({ exportHref, rows, selectedId, setSelectedId, filters, setFilters }: {
  exportHref?: string; rows: Row[]; selectedId?: string; setSelectedId: (id?: string) => void;
  filters: ParameterFilters; setFilters: (filters: ParameterFilters) => void;
}) {
  const { timeZone } = useTimeZone();
  const access = useEffectiveAccess();
  const canEditThreshold = !access?.preview && (access?.platform_owner === true || (access?.subject.coarse_role === "admin"
    && access.capabilities.includes("operations.view") && access.capabilities.includes("access.manage")));
  const [pageSize, setPageSize] = useState(50);
  const [requestedPage, setPage] = useState<number>();
  const updateFilters = (next: ParameterFilters) => { setPage(0); setSelectedId(); setFilters(next); };
  const { result, query, category: filterCategory, objectType } = filters;
  const search = query.trim().toLocaleLowerCase();
  const matching = rows.filter((row) => (!filterCategory || category(row) === filterCategory)
    && (!objectType || row.entity_type === objectType)
    && (!search || [label(row), objectName(row), factText(row, timeZone) + (row.previous_at_utc ? " · " + stamp(row.previous_at_utc, timeZone) : "")].some((value) => value.toLocaleLowerCase().includes(search))));
  const count = (status: string) => status === "all" ? matching.length : matching.filter((row) => group(row) === status).length;
  const visible = results.slice(1).filter((status) => result === "all" || status === result)
    .flatMap((status) => matching.filter((row) => group(row) === status)
      .sort((a, b) => objectName(a).localeCompare(objectName(b)) || label(a).localeCompare(label(b)) || id(a).localeCompare(id(b))));
  const columns: TableColumn<Row>[] = [
    { key: "label", label: copy("check"), render: (row) => <button type="button" className="sli-ds-table__disclosure" aria-description={outcome(row)} aria-expanded={selectedId === id(row)}
      onClick={(event) => { event.stopPropagation(); open(row); }}>
      <ResultSign row={row}/>{label(row)}</button> },
    { key: "object", label: copy("object"), width: "var(--sli-field-min-width)", render: (row) => <span>{objectLink(row)}</span> },
    { key: "actual", label: copy("actual"), render: (row) => <Fact row={row}/> },
    { key: "expected", label: copy("expected"), render: (row) => <>
      <span>{expected(row) ?? copy("no_requirement")}</span>
      {canEditThreshold && row.control_id === "password.maximum_age" && group(row) !== "policy_not_defined" ? <> <a
        href={adSettingsHref("ad.password_max_age_days")} onClick={(event) => event.stopPropagation()}>{copy("edit_threshold")}</a></> : null}
    </> },
  ];
  const selectedIndex = visible.findIndex((row) => id(row) === selectedId);
  const selectedRow = visible[selectedIndex];
  const [wide, setWide] = useState(() => window.innerWidth >= 1400);
  useEffect(() => {
    const resize = () => setWide(window.innerWidth >= 1400);
    window.addEventListener("resize", resize);
    return () => window.removeEventListener("resize", resize);
  }, []);
  const page = Math.min(requestedPage ?? Math.max(0, Math.floor(selectedIndex / pageSize)), Math.max(0, Math.ceil(visible.length / pageSize) - 1));
  const close = () => { setPage(page); setSelectedId(); };
  const open = (row: Row) => { if (selectedId === id(row)) close(); else setSelectedId(id(row)); };
  const start = page * pageSize;
  const pageRows = visible.slice(start, start + pageSize);
  const all = [{ value: "", label: copy("filter.all") }];
  return <>
    <div className="sli-ds-table__toolbar" role="group" aria-label={copy("result")}>
      {results.map((status) => ({ status, total: count(status) }))
        .filter(({ status, total }) => status === "all" || status === result || total > 0)
        .map(({ status, total }) => <button key={status} type="button" className="sli-ds-chip" aria-pressed={status === result}
          onClick={() => updateFilters({ ...filters, result: status })}>{copy(`filter.${status}`)} <strong>{formatNumber(total)}</strong></button>)}
      <label className="sli-ds-field"><input type="search" maxLength={256} aria-label={copy("search")} placeholder={copy("search")} value={query}
        onChange={(event) => updateFilters({ ...filters, query: event.target.value })}/></label>
      <div className="sli-ds-table__toolbar-choice"><span>{copy("category")}</span><Select label={copy("category")} value={filterCategory} onChange={(value) => updateFilters({ ...filters, category: value })}
        options={all.concat(categories.filter((key) => rows.some((row) => category(row) === key)).map((key) => ({ value: key, label: copy(`category.${key}`) })))}/></div>
      <div className="sli-ds-table__toolbar-choice"><span>{copy("object_type")}</span><Select label={copy("object_type")} value={objectType} onChange={(value) => updateFilters({ ...filters, objectType: value })}
        options={all.concat(objectTypes.filter((key) => rows.some((row) => row.entity_type === key)).map((key) => ({ value: key, label: copy(`area.${key}`) })))}/></div>
    </div>
    <div className={selectedRow && wide ? "sli-ds-report__side" : undefined} data-size={selectedRow && wide ? "standard" : undefined}>
      <div className="sli-ds-report__list">
        <DataTable caption={copy("tab.controls")} columns={columns} rows={pageRows} columnSample={visible} rowKey={id} total={visible.length}
      pageSize={{ value: pageSize, options: [25, 50, 100, 200], onChange: (size) => { setPageSize(size); setPage(0); setSelectedId(); } }}
      pagination={{ start: start + 1, onPrevious: page > 0 ? () => { setPage(page - 1); setSelectedId(); } : undefined,
        onNext: start + pageSize < visible.length ? () => { setPage(page + 1); setSelectedId(); } : undefined,
        pageLabel: t("table.range", { from: formatNumber(pageRows.length ? start + 1 : 0), to: formatNumber(start + pageRows.length), total: formatNumber(visible.length) }) }}
      emptyContent={copy("no_checks")} pageScroll wrapCells="all" selectedKey={selectedId} onRowClick={open}/>
      </div>
      {selectedRow ? <CheckPanel exportHref={exportHref} inline={wide} row={selectedRow} close={close}/> : null}
    </div>
  </>;
}

export function AdStateReport({ definition: sourceDefinition, initialSearch }: { definition: ReportDefinitionDto; initialSearch?: string }) {
  const { timeZone } = useTimeZone();
  const definition = useMemo(() => ({ ...sourceDefinition,
    params: sourceDefinition.params.filter((param) => param.kind !== "period"),
  }), [sourceDefinition]);
  const [values, setValues] = useState(() => {
    const initial = valuesFromSearch(definition, new URLSearchParams(initialSearch ?? window.location.search));
    if (initial.view === "all") initial.view = "overview";
    return initial;
  });
  const [filters, setFilters] = useState<ParameterFilters>(() => ({
    result: results.find((status) => status === values.qualification) ?? (values.view === "risks" ? "failed" : "all"),
    query: typeof values.q === "string" ? values.q : "",
    objectType: objectTypes.find((type) => type === values.entity_type) ?? "",
    category: categories.find((key) => key === values.view) ?? "",
  }));
  const active = definition.views.find((view) => view.key === "controls")!;
  const selectedCheck = typeof values.row_id === "string" ? values.row_id : undefined;
  const selectCheck = (row_id?: string) => setValues((current) => ({ ...current, row_id }));
  const ready = valuesReady(definition, values, active.key);
  const params = apiParams(definition, values, { timeZone, view: active.key });
  for (const name of ["row_id", "qualification", "entity_type", "q", "period", "from", "to"]) params.delete(name);
  params.set("tab", "controls");
  params.set("view", "overview");
  const current = useQuery({
    queryKey: ["report-v2", "data", definition.key, params.toString()],
    queryFn: () => api.reportV2Data(definition.key, params),
    enabled: ready && active.access?.allowed !== false, retry: false, staleTime: 60_000, refetchOnWindowFocus: false,
  });
  const controls = (current.data?.items ?? []).filter((row) =>
    row.control_id !== "domain.ldap_channel_binding" || observed(row));
  useEffect(() => {
    if (filters.result === "not_evaluated" && current.data && ["ok", "empty", "partial", "stale"].includes(current.data.state)
      && !current.data.items.some((row) => group(row) === "not_evaluated")) {
      setFilters((previous) => ({ ...previous, result: "all" }));
    }
  }, [filters.result, current.data]);
  const denied = active.access?.allowed === false || current.data?.state === "denied" || current.error instanceof ApiResponseError && [401, 403].includes(current.error.status);
  const failed = current.isError || current.data?.state === "error";
  const exportParams = new URLSearchParams(params);
  const domain = String(values.domain ?? values.domain_id ?? "") || undefined;
  const domains = paramOptions(sourceDefinition, "domain");
  const domainField = domains.length ? <Select label={copy("domain")} value={domain ?? ""} options={[{ value: "", label: copy("filter.all") }, ...domains]}
    onChange={(value) => setValues((current) => ({ ...current, domain: value || undefined, domain_id: undefined,
      scope: value ? undefined : "all", row_id: undefined }))}/> : null;
  exportParams.set("lang", getLocale());
  exportParams.delete("limit");
  exportParams.delete("include_previous");
  if (filters.result !== "all") exportParams.set("qualification", filters.result);
  if (filters.query.trim()) exportParams.set("q", filters.query.trim());
  if (filters.objectType) exportParams.set("entity_type", filters.objectType);
  if (filters.category && filters.category !== "other") exportParams.set("view", filters.category);
  useEffect(() => {
    const search = searchFromValues(definition, { ...values,
      view: filters.category && filters.category !== "other" ? filters.category : "overview",
      qualification: filters.result !== "all" ? filters.result : undefined,
      q: filters.query.trim() || undefined, entity_type: filters.objectType || undefined,
    });
    for (const key of ["tab", "period", "from", "to"]) search.delete(key);
    const currentSearch = window.location.search;
    preserveNavigationView(search, currentSearch);
    const returnTo = safeInvestigationReturnTo(new URLSearchParams(currentSearch).get("return_to"), "");
    if (returnTo) search.set("return_to", returnTo);
    const query = search.toString();
    window.history.replaceState(window.history.state, "", `${window.location.pathname}${query ? `?${query}` : ""}${window.location.hash}`);
  }, [definition, filters, values]);
  const observedAt = typeof current.data?.coverage.observed_at_utc === "string" ? current.data.coverage.observed_at_utc : undefined;
  const exportLabel = t("reports.renderer.export_csv");

  return <ReportLayout title={copy("title")} domain={domain} domainPicker={domainField}
      state={denied ? "denied" : failed ? "error" : current.isLoading ? "loading" : "ok"}
      stateView={denied ? <ReportDenied reportKey={definition.key} title={copy("title")}/> : failed ? <Failure subject={copy("title")} retry={() => void current.refetch()}/> : undefined}
      controls={denied ? undefined : {
        onRefresh: ready ? () => void current.refetch({ cancelRefetch: false }) : undefined,
        refreshing: current.isFetching,
        dataAsOf: !failed ? observedAt : undefined,
      }}
      actions={definition.export && ready && !denied && !failed && filters.category !== "other" ? <a className="sli-ds-button" href={`/api/v2/reports/${definition.key}/export.csv?${exportParams}`}
        aria-label={exportLabel} title={exportLabel} download><Icon name="download"/>CSV</a> : null}>
      <Parameters exportHref={definition.export && ready && !denied && !failed ? `/api/v2/reports/${definition.key}/export.csv` : undefined} key={domain} rows={controls} filters={filters} setFilters={setFilters} selectedId={selectedCheck} setSelectedId={selectCheck}/>
    </ReportLayout>;
}

import { Select } from "../../design-system/Select";
import { useEffect, useMemo, useState } from "react";
import { useInfiniteQuery, useQueries } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto } from "../../api/report-v2-types";
import { DataTable, DetailDrawer, FlagshipCard, Icon, ReportLayout, SegmentedHealthBar, SeverityBadge, TabList, Tabs, type TableColumn } from "../../design-system";
import { getLocale, plural, t, type MessageKey } from "../../i18n";
import { formatNumber, EMPTY_VALUE } from "../../shared/format";
import { useTimeZone } from "../../shared/time-zone";
import { adRequirementExcerptTranslations } from "../../i18n/ru";
import { safeInvestigationReturnTo } from "../investigation-context";
import { preserveNavigationView } from "../navigation";
import { useEffectiveAccess } from "../App";
import { adSettingsHref } from "../admin/ad-settings-link";
import { tableColumns } from "./DetailSection";
import { withReturnTo } from "./legacy";
import { AdAuditCoverage } from "./AdAuditCoverage";
import { ReportDenied } from "./ReportDenied";
import { apiParams, searchFromValues, valuesFromSearch, valuesReady, reportHref, paramOptions } from "./state";

type Row = Record<string, unknown>;
const tabs = ["controls", "replication_events", "ntlm_events", "ldap_audit", "dpapi_activity", "changes", "privileged_changes", "spn_collisions", "semantic"] as const;
const historyTabs = ["changes", "privileged_changes", "replication_events", "ntlm_events", "ldap_audit", "dpapi_activity"];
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

function problemLink(row: Row) {
  return /^[1-9]\d*$/.test(String(row.finding_id))
    ? <a href={reportHref("security.problems", { id: String(row.finding_id), domain: String(row.domain_id ?? "") })}>{copy("open_problem")}</a> : null;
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
  const translation = getLocale() === "ru" ? adRequirementExcerptTranslations.get(excerpt) : undefined;
  const link = <a className="sli-ds-link" href={url} target="_blank" rel="noopener noreferrer">{title}</a>;
  return <div className="sli-ds-muted">
    {alternative ? <>{link}{" · "}</> : <>{link}<br/></>}
    «{excerpt}»{translation ? <> ({translation})</> : null}
  </div>;
}

function CheckPanel({ row, close }: { row: Row; close: () => void }) {
  const status = group(row);
  const requirement = expected(row);
  const name = objectName(row);
  const controller = status === "failed" && row.entity_type === "domain_controller" ? entityId(row.entity_id) : null;
  const returnUrl = new URL(window.location.href);
  returnUrl.searchParams.set("row_id", id(row));
  const sectionHeading = { margin: "0 0 var(--sli-space-1)", color: "var(--sli-text-muted)", fontSize: "var(--sli-text-sm)" };
  return <DetailDrawer open inline inlineDialog onClose={close} title={<><ResultSign row={row}/>{" "}{label(row)} · {name}</>}
    footer={controller ? <a className="sli-ds-link" href={withReturnTo(`/app/entities/${controller}`, returnUrl.pathname + returnUrl.search)}>{copy("controller_card", { name })}</a> : undefined}>
    {status === "failed" && row.severity ? <SeverityBadge severity={row.severity}/> : null}
    {status === "failed" ? ([["finding", "what_found"], ["threat", "what_risk"], ["action", "what_action"]] as const).map(([field, heading]) => {
      const value = text(row[field]);
      if (!value) return null;
      return field === "action"
        ? <section key={field} className="sli-ds-action-box"><h3 className="sli-ds-action-box__label">{copy(heading)}</h3>{value}</section>
        : <section key={field} style={{ overflowWrap: "anywhere" }}><h3 style={sectionHeading}>{copy(heading)}</h3>{value}</section>;
    }) : status !== "passed" ? <div>{valueText(row)}</div> : null}
    {requirement && status !== "policy_not_defined" ? <section style={{ overflowWrap: "anywhere" }}>
      <h3 style={sectionHeading}>{copy("expected")}</h3>
      <div>{requirement}</div>
      <RequirementSource source={row.basis}/>
      <RequirementSource source={row.alternative} alternative/>
    </section> : null}
  </DetailDrawer>;
}

function Parameters({ rows, selectedId, setSelectedId, filters, setFilters }: {
  rows: Row[]; selectedId?: string; setSelectedId: (id?: string) => void;
  filters: ParameterFilters; setFilters: (filters: ParameterFilters) => void;
}) {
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
    && (!search || [label(row), objectName(row)].some((value) => value.toLocaleLowerCase().includes(search))));
  const count = (status: string) => status === "all" ? matching.length : matching.filter((row) => group(row) === status).length;
  const visible = results.slice(1).filter((status) => result === "all" || status === result)
    .flatMap((status) => matching.filter((row) => group(row) === status)
      .sort((a, b) => objectName(a).localeCompare(objectName(b)) || label(a).localeCompare(label(b)) || id(a).localeCompare(id(b))));
  const columns: TableColumn<Row>[] = [
    { key: "label", label: copy("check"), render: (row) => <button type="button" className="sli-ds-table__disclosure" aria-description={outcome(row)} aria-expanded={selectedId === id(row)}
      onClick={(event) => { event.stopPropagation(); open(row); }}>
      <ResultSign row={row}/>{label(row)}</button> },
    { key: "object", label: copy("object"), width: "var(--sli-field-min-width)", render: (row) => <span>{objectLink(row)}</span> },
    { key: "actual", label: copy("actual"), render: (row) => <span>{valueText(row)}</span> },
    { key: "expected", label: copy("expected"), render: (row) => <>
      <span>{expected(row) ?? copy("no_requirement")}</span>
      {canEditThreshold && row.control_id === "password.maximum_age" && group(row) !== "policy_not_defined" ? <> <a
        href={adSettingsHref("ad.password_max_age_days")} onClick={(event) => event.stopPropagation()}>{copy("edit_threshold")}</a></> : null}
    </> },
  ];
  const selectedIndex = visible.findIndex((row) => id(row) === selectedId);
  const selectedRow = visible[selectedIndex];
  const page = Math.min(requestedPage ?? Math.max(0, Math.floor(selectedIndex / pageSize)), Math.max(0, Math.ceil(visible.length / pageSize) - 1));
  const close = () => { setPage(page); setSelectedId(); };
  const open = (row: Row) => { if (selectedId === id(row)) close(); else setSelectedId(id(row)); };
  const start = page * pageSize;
  const pageRows = visible.slice(start, start + pageSize);
  const all = [{ value: "", label: copy("filter.all") }];
  const totalFailed = rows.filter((row) => group(row) === "failed").length;
  const catSummary = categories
    .map((key) => {
      const items = rows.filter((row) => category(row) === key);
      return {
        key,
        total: items.length,
        fail: items.filter((r) => group(r) === "failed").length,
        ok: items.filter((r) => group(r) === "passed").length,
        info: items.filter((r) => group(r) !== "failed" && group(r) !== "passed").length,
      };
    })
    .filter((item) => item.total > 0);

  const dcMap = new Map<string, { name: string; pills: { label: string; failed: boolean }[]; failCount: number }>();
  for (const row of rows) {
    if (row.entity_type !== "domain_controller") continue;
    const dcName = objectName(row);
    if (!dcName || dcName === EMPTY_VALUE) continue;
    const entry = dcMap.get(dcName) ?? { name: dcName, pills: [], failCount: 0 };
    const st = group(row);
    const shortMap: Record<string, string> = {
      "dc.dns": "DNS SRV",
      "dc.sysvol": "SYSVOL",
      "dc.netlogon": "NETLOGON",
      "dc.services": "NTDS/KDC",
      "dc.connectivity": "LDAP/TCP",
      "dc.advertising": "AD DS",
    };
    const cid = String(row.control_id ?? "");
    const pillLabel = shortMap[cid] ?? (st === "failed" ? label(row).slice(0, 22) : "");
    if (st === "failed") entry.failCount++;
    if (pillLabel && !entry.pills.some((p) => p.label === pillLabel) && entry.pills.length < 5) {
      entry.pills.push({ label: pillLabel, failed: st === "failed" });
    }
    dcMap.set(dcName, entry);
  }
  const dcNodes = [...dcMap.values()].sort((a, b) => b.failCount - a.failCount || a.name.localeCompare(b.name));
  const dcFailed = dcNodes.reduce((sum, dc) => sum + dc.failCount, 0);
  const topDeviations = rows.filter((row) => group(row) === "failed").slice(0, 4);

  return <>
    {rows.length > 0 ? (
      <section className="sli-ds-flagship-grid" data-ad-noc-strip>
        <FlagshipCard title={t("flagship.ad.categories")} count={t("flagship.ad.deviationsShort", { count: formatNumber(totalFailed) })}>
          <div className="sli-ds-matrix">
            {catSummary.map((cs) => (
              <button key={cs.key} type="button" className="sli-ds-matrix__row sli-ds-matrix__row--stacked"
                aria-pressed={filterCategory === cs.key}
                onClick={() => updateFilters({ ...filters, category: filterCategory === cs.key ? "" : cs.key })}>
                <div className="sli-ds-matrix__row--split">
                  <span className="sli-ds-matrix__label">{copy(`category.${cs.key}`)}</span>
                  <span className="sli-ds-matrix__num" data-tone={cs.fail ? "danger" : "muted"}>
                    {cs.fail ? t("flagship.ad.deviationsShort", { count: formatNumber(cs.fail) }) : t("flagship.ad.ok")}
                    {" / "}{formatNumber(cs.total)}
                  </span>
                </div>
                <SegmentedHealthBar fail={cs.fail} ok={cs.ok} info={cs.info} />
              </button>
            ))}
          </div>
        </FlagshipCard>

        <section className="sli-ds-card">
          <header className="sli-ds-card__head">
            <h2 className="sli-ds-card__title">{t("flagship.ad.controllers")}</h2>
            <div className="sli-ds-card__meta">
              <span>{t("flagship.ad.controllersMeta", { count: formatNumber(dcNodes.length), failed: formatNumber(dcFailed) })}</span>
            </div>
          </header>
          <div className="sli-ds-topo">
            {dcNodes.length > 0 ? dcNodes.slice(0, 4).map((dc) => {
              const shortDc = dc.name.split(".")[0];
              const activeDc = query.trim().toLowerCase() === dc.name.toLowerCase();
              return (
                <button key={dc.name} type="button" className="sli-ds-topo__node" aria-pressed={activeDc} title={dc.name}
                  onClick={() => updateFilters({ ...filters, query: activeDc ? "" : dc.name })}>
                  <div className="sli-ds-topo__head">
                    <span className="sli-ds-topo__title">
                      <span className="sli-ds-dot-ok" data-online={dc.failCount === 0} />
                      {shortDc}
                    </span>
                    <span className="sli-ds-matrix__num" data-tone={dc.failCount ? "danger" : "muted"}>
                      {dc.failCount ? `${formatNumber(dc.failCount)} ✕` : t("flagship.ad.ok")}
                    </span>
                  </div>
                  <div className="sli-ds-topo__pills">
                    {dc.pills.map((pill) => (
                      <span key={pill.label} className="sli-ds-topo__pill" data-tone={pill.failed ? "danger" : undefined}>
                        {pill.label}{pill.failed ? " ✕" : " ✓"}
                      </span>
                    ))}
                  </div>
                </button>
              );
            }) : <div className="sli-ds-muted">{t("flagship.ad.noControllers")}</div>}
          </div>
          {dcNodes.length > 0 ? (
            <div className="sli-ds-topo__foot">
              <span>{t("flagship.ad.controllersHint")}</span>
            </div>
          ) : null}
        </section>

        <FlagshipCard title={t("flagship.ad.topDeviations")} count={formatNumber(totalFailed)}>
          <div className="sli-ds-matrix">
            {topDeviations.length > 0 ? topDeviations.map((row) => (
              <button key={id(row)} type="button" className="sli-ds-matrix__row sli-ds-matrix__row--split"
                aria-pressed={selectedId === id(row)}
                onClick={() => open(row)}>
                <span className="sli-ds-matrix__label">{`${label(row)} · ${objectName(row)}`}</span>
                <span className="sli-ds-matrix__num" data-tone="danger">{`✕ ${valueText(row)}`}</span>
              </button>
            )) : <div className="sli-ds-muted">{t("flagship.ad.noDeviations")}</div>}
          </div>
        </FlagshipCard>
      </section>
    ) : null}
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
    <div className={selectedRow ? "sli-ds-report__side" : undefined} data-size={selectedRow ? "standard" : undefined}>
      <div className="sli-ds-report__list">
        <DataTable caption={copy("tab.controls")} columns={columns} rows={pageRows} columnSample={visible} rowKey={id} total={visible.length}
      pageSize={{ value: pageSize, options: [25, 50, 100, 200], onChange: (size) => { setPageSize(size); setPage(0); setSelectedId(); } }}
      pagination={{ start: start + 1, onPrevious: page > 0 ? () => { setPage(page - 1); setSelectedId(); } : undefined,
        onNext: start + pageSize < visible.length ? () => { setPage(page + 1); setSelectedId(); } : undefined,
        pageLabel: t("table.range", { from: formatNumber(pageRows.length ? start + 1 : 0), to: formatNumber(start + pageRows.length), total: formatNumber(visible.length) }) }}
      emptyContent={copy("no_checks")} pageScroll wrapCells="all" selectedKey={selectedId} onRowClick={open}/>
      </div>
      {selectedRow ? <CheckPanel row={selectedRow} close={close}/> : null}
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
  const views = tabs.flatMap((key) => definition.views.filter((view) => view.key === key));
  const [selected, select] = useState(() => new URLSearchParams(initialSearch ?? window.location.search).get("tab") ?? "controls");
  const active = views.find((view) => view.key === selected) ?? views[0];
  const selectedCheck = typeof values.row_id === "string" ? values.row_id : undefined;
  const selectCheck = (row_id?: string) => setValues((current) => ({ ...current, row_id }));
  const replication = active.key === "replication_events";
  const ldapAudit = active.key === "ldap_audit";
  const ntlm = active.key === "ntlm_events";
  const dpapi = active.key === "dpapi_activity";
  const eventTab = replication || ntlm || ldapAudit || dpapi;
  const access = useEffectiveAccess();
  const history = historyTabs.includes(active.key);
  const [period, setPeriod] = useState(() => new URLSearchParams(initialSearch ?? window.location.search).get("period") ?? "24h");
  const [initialPeriod] = useState(() => new URLSearchParams(initialSearch ?? window.location.search));
  const ready = valuesReady(definition, values, active.key);
  const queryParams = (tab: string) => {
    const params = apiParams(definition, values, { timeZone, view: tab });
    params.set("tab", tab);
    if (tab === "controls") {
      for (const name of ["row_id", "qualification", "entity_type", "q"]) params.delete(name);
      params.set("view", "overview");
    } else {
      for (const name of ["row_id", "view", "qualification", "entity_type", "q"]) params.delete(name);
      if (historyTabs.includes(tab)) {
        params.set("period", period);
        if (period === "custom") for (const key of ["from", "to"]) {
          const bound = initialPeriod.get(key);
          if (bound) params.set(key, bound);
        }
      }
    }
    return params;
  };
  const queries = useQueries({ queries: views.map((view) => {
    const params = queryParams(view.key).toString();
    return { queryKey: ["report-v2", "data", definition.key, params], queryFn: () => api.reportV2Data(definition.key, new URLSearchParams(params)),
      enabled: ready && view.access?.allowed !== false && !historyTabs.includes(view.key), retry: false, staleTime: 60_000, refetchOnWindowFocus: false };
  }) });
  const byTab = Object.fromEntries(views.map((view, i) => [view.key, queries[i]]));
  const ordinary = byTab[active.key];
  const historyParams = history ? queryParams(active.key).toString() : "";
  const changeHistory = useInfiniteQuery({
    queryKey: ["report-v2", "history", definition.key, historyParams],
    queryFn: ({ pageParam, signal }) => {
      const params = new URLSearchParams(historyParams);
      if (pageParam) params.set("cursor", pageParam);
      return api.reportV2Data(definition.key, params, signal);
    },
    initialPageParam: null as string | null,
    getNextPageParam: (last, _pages, _cursor, cursors) => last.has_more && last.next_cursor && !cursors.includes(last.next_cursor) ? last.next_cursor : null,
    enabled: history && ready && active.access?.allowed !== false,
    retry: false, staleTime: 60_000, refetchOnWindowFocus: false,
  });
  const current = history ? { ...changeHistory, data: changeHistory.data?.pages[0] } : ordinary;
  const controls = (byTab.controls?.data?.items ?? []).filter((row) =>
    !(row.control_id === "domain.ldap_channel_binding" && !observed(row)));
  const spns = [...new Map((byTab.spn_collisions?.data?.collections?.spn_collisions ?? []).flatMap((row) => {
    const entity = entityId(row.entity_id);
    const name = row.normalized_spn ?? row.spn;
    return entity && entityId(row.domain_id) && row.run_id && typeof name === "string" && Number(row.owner_count) >= 2
      ? [[JSON.stringify([String(row.domain_id), row.run_id, name, entity]), row] as const] : [];
  })).values()];
  const countFor = (key: string) => {
    const data = byTab[key]?.data;
    if (!data || ["error", "denied", "unavailable", "not_collected", "processing"].includes(data.state)) return undefined;
    if (key === "controls") return controls.length;
    if (key === "spn_collisions") return spns.length || (data.state === "ok" || data.state === "empty" ? 0 : undefined);
    return data.collections?.[key]?.length;
  };
  const displayKey = active.key === "privileged_changes" ? "changes" : active.key;
  const displayViews = views.filter((view) => view.key !== "privileged_changes" && view.access?.allowed !== false
    && (view.key !== "semantic" || view.key === active.key || (countFor(view.key) ?? 0) > 0));
  const title = active.key === "privileged_changes" ? copy("mode.privileged_changes") : copy(`tab.${active.key}`);
  const denied = active.access?.allowed === false || current.data?.state === "denied" || current.error instanceof ApiResponseError && [401, 403].includes(current.error.status);
  const failed = current.isError || current.data?.state === "error";
  const exportParams = queryParams(active.key);
  const domain = String(values.domain ?? values.domain_id ?? "") || undefined;
  const domains = paramOptions(sourceDefinition, "domain");
  const domainField = domains.length ? <Select label={copy("domain")} value={domain ?? ""} options={[{ value: "", label: copy("filter.all") }, ...domains]}
    onChange={(value) => setValues((current) => ({ ...current, domain: value || undefined, domain_id: undefined,
      scope: value ? undefined : "all", row_id: undefined }))}/> : null;
  exportParams.delete("limit");
  exportParams.delete("include_previous");
  if (active.key === "controls") {
    if (filters.result !== "all") exportParams.set("qualification", filters.result);
    if (filters.query.trim()) exportParams.set("q", filters.query.trim());
    if (filters.objectType) exportParams.set("entity_type", filters.objectType);
    if (filters.category && filters.category !== "other") exportParams.set("view", filters.category);
  }
  useEffect(() => {
    const search = searchFromValues(definition, { ...values,
      view: filters.category && filters.category !== "other" ? filters.category : "overview",
      qualification: filters.result !== "all" ? filters.result : undefined,
      q: filters.query.trim() || undefined, entity_type: filters.objectType || undefined,
    });
    if (active.key !== "controls") search.set("tab", active.key);
    if (history) {
      search.set("period", period);
      if (period === "custom") for (const key of ["from", "to"]) {
        const bound = initialPeriod.get(key);
        if (bound) search.set(key, bound);
      }
    }
    const currentSearch = window.location.search;
    preserveNavigationView(search, currentSearch);
    const returnTo = safeInvestigationReturnTo(new URLSearchParams(currentSearch).get("return_to"), "");
    if (returnTo) search.set("return_to", returnTo);
    const query = search.toString();
    window.history.replaceState(window.history.state, "", `${window.location.pathname}${query ? `?${query}` : ""}${window.location.hash}`);
  }, [active.key, definition, filters, history, period, initialPeriod, values]);

  let rows = current.data?.collections?.[active.source ?? active.key] ?? current.data?.items ?? [];
  if (history) rows = changeHistory.data?.pages.flatMap((page) => page.collections?.[active.key] ?? page.items) ?? [];
  let columns = tableColumns((active.columns ?? []).filter((column) => !column.key.endsWith("_sha256")), timeZone);
  if (eventTab) columns = columns.map((column) => {
    if (dpapi && column.key === "event_id") return { ...column,
      value: (row: Row) => column.value?.({ ...row, event_id: String(row.event_id) }),
    };
    if (column.key === "event_id") return { ...column, minWidth: "7ch" };
    if (column.key === "controller") return { ...column, minWidth: "20ch" };
    return column;
  });
  if (history) columns = columns.map((column) => ["object_id", "entity_id", "group_id"].includes(column.key)
    ? { ...column, render: (row) => {
      const value = column.value?.(row);
      return entityLink(String(value ?? EMPTY_VALUE), value);
    } } : column);
  if (active.key === "spn_collisions") {
    rows = spns;
    columns = [
      { key: "spn", label: "SPN", render: (row) => String(row.spn ?? EMPTY_VALUE) },
      { key: "owner", label: copy("owners"), render: (row) => entityLink(String(row.entity_name ?? EMPTY_VALUE), row.entity_id) },
      { key: "observed_at_utc", label: copy("detected"), kind: "datetime" },
    ];
  } else if (active.key === "semantic") {
    rows = current.data?.collections?.semantic ?? [];
    columns = [
      { key: "severity", label: copy("severity"), render: (row) => <SeverityBadge severity={row.severity}/> },
      { key: "object", label: copy("object"), render: objectLink },
      { key: "title", label: copy("finding") },
      { key: "last_seen_utc", label: copy("time"), kind: "datetime" },
      { key: "action", label: copy("action"), render: problemLink },
    ];
  }
  const resultState = current.data?.state;
  const snapshotStatus = active.key === "controls" && (resultState === "partial" || resultState === "stale")
    ? { label: copy(`coverage.${resultState}`), description: copy(`coverage.${resultState}.description`) }
    : undefined;
  const observedAt = typeof current.data?.coverage.observed_at_utc === "string" ? current.data.coverage.observed_at_utc : undefined;
  const confirmed = resultState === "ok" || resultState === "empty";
  const collectionTab = active.key === "spn_collisions" || active.key === "semantic" || history;
  const hasCollection = confirmed || (resultState === "partial" || resultState === "stale") &&
    Array.isArray(current.data?.collections?.[active.key]);
  const eventScopeLimited = eventTab && current.data?.coverage.scope_limited === true;
  const emptyLine = collectionTab && rows.length === 0 && (hasCollection
    ? copy(eventScopeLimited ? "event_scope_limited" : dpapi ? "dpapi_empty"
      : ntlm ? "no_ntlm_events" : ldapAudit ? "ldap_empty" : replication ? "no_replication_events"
      : history ? resultState === "partial" ? "history_incomplete" : "no_changes" : active.key === "spn_collisions" ? "no_collisions" : "no_linked_findings")
    : history && resultState === "not_collected" ? copy("no_recorded_changes") : EMPTY_VALUE);
  const exportLabel = t("reports.renderer.export_csv");

  return <Tabs items={displayViews.map((view) => {
    const count = countFor(view.key);
    const label = copy(`tab.${view.key}`);
    return { key: view.key, label: <>{view.key === "ldap_audit" ? <span title={label}>
      <span className="sli-ds-sr-only">{label}</span><span aria-hidden="true">LDAP</span>
    </span> : label}{typeof count === "number" && count > 0 ? <> <strong>{formatNumber(count)}</strong></> : null}</> };
  })} active={displayKey} onChange={select}>
    <ReportLayout title={copy("title")} domain={domain} domainPicker={domainField} tabs={<TabList label={t("reports.views.tabs_aria")}/>} tabbed panel
      state={denied ? "denied" : failed ? "error" : current.isLoading ? "loading" : "ok"}
      stateView={denied ? <ReportDenied reportKey={definition.key} title={copy("title")}/> : failed ? <Failure subject={title} retry={() => void current.refetch()}/> : undefined}
      controls={denied ? undefined : {
        onRefresh: ready ? () => {
          if (history) void changeHistory.refetch({ cancelRefetch: false });
          else for (const query of queries) if (query.isEnabled) void query.refetch({ cancelRefetch: false });
        } : undefined,
        refreshing: current.isFetching,
        dataAsOf: !failed ? observedAt : undefined,
        snapshotStatus: failed ? undefined : snapshotStatus,
      }}
      actions={!ldapAudit && !dpapi && definition.export && ready && !denied && !failed && (active.key !== "controls" || filters.category !== "other") ? <a className="sli-ds-button" href={`/api/v2/reports/${definition.key}/export.csv?${exportParams}`}
        aria-label={exportLabel} title={exportLabel} download><Icon name="download"/>CSV</a> : null}>
      {active.key === "controls" ? <Parameters key={domain} rows={controls} filters={filters} setFilters={setFilters} selectedId={selectedCheck} setSelectedId={selectCheck}/> : <>
        {history ? <div className="sli-ds-table__toolbar">
          {!eventTab && <Select label={copy("tab.changes")} value={active.key} onChange={select} options={views
            .filter((view) => ["changes", "privileged_changes"].includes(view.key) && view.access?.allowed !== false)
            .map((view) => ({ value: view.key, label: copy("mode." + view.key) }))}/>}
          <Select label={t("period.label")} value={period} onChange={setPeriod} options={["24h", "7d", "30d", ...(period === "custom" ? ["custom"] : [])]
            .map((value) => ({ value, label: copy("period." + value) }))}/>
        </div> : null}
        {dpapi && <div>
          <p>{copy("dpapi_scope")}</p>
          <details><summary>{copy("dpapi_limits")}</summary>
            <p>{copy("dpapi_boundary")}</p>
            {!access?.preview && (access?.platform_owner || access?.capabilities.includes("access.manage")) &&
              <p>{copy("dpapi_admin")} <a href="/app/agents">{copy("ldap_open_agents")}</a></p>}
          </details>
        </div>}
        {(ntlm || ldapAudit) && current.data && <AdAuditCoverage coverage={current.data.coverage}
          ldap={ldapAudit} rows={rows} more={changeHistory.hasNextPage}
          canManage={!access?.preview && Boolean(access?.platform_owner || access?.capabilities.includes("access.manage"))}/>}
        {rows.length > 0 && eventScopeLimited && <div role="status">{copy("event_scope_limited")}</div>}
        {replication && (rows.length > 0 || current.data?.coverage.policy_incomplete === true) && <div>
          {current.data?.coverage.policy_incomplete === true && <div role="status"><Icon name="warning"/> {copy("replication_incomplete")}</div>}
          {rows.length > 0 && <div>{copy("replication_scope")}</div>}
        </div>}
        {emptyLine ? <p role="status">{emptyLine}</p> : <DataTable caption={title} columns={columns} rows={rows} rowKey={(row) => String(row.row_id ?? row.finding_id ?? row.id ?? JSON.stringify(row))}
          showFooter={history && Boolean(changeHistory.hasNextPage)} hasMore={history && changeHistory.hasNextPage}
          loadingMore={history && changeHistory.isFetchingNextPage} onLoadMore={() => void changeHistory.fetchNextPage()}
          emptyContent={EMPTY_VALUE} pageScroll={!eventTab} wrapCells={eventTab ? "words" : "all"}/>}
      </>}
    </ReportLayout>
  </Tabs>;
}

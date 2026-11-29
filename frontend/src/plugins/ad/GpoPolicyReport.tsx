import { useLayoutEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto } from "../../api/report-v2-types";
import { Button, DataTable, FilterChip, ReportLayout, TabList, TabPanel, Tabs, type TableColumn } from "../../design-system";
import { Icon } from "../../design-system/Icon";
import { useDateFormatters } from "../../design-system/useDateFormatters";
import "../../design-system/split-report.css";
import { t } from "../../i18n";
import { withReturnTo } from "../../app/report-v2/legacy";
import { ReportDenied } from "../../app/report-v2/ReportDenied";
import { FirstAdSource, isEmptyFirstAdReportResult, useFirstAdSource } from "../../app/first-ad-source";
import { GpoPolicyCard, PolicyChanges, type Change, type PolicyRow, type PolicyTab } from "./GpoPolicyCard";
import { hasMismatch } from "./GpoSnapshotComparison";
import { GpoChangePeriod, PolicyLinks, PolicyParts, periods, sides, sourceStatus, type GpoPeriod, type LinkRow } from "./GpoPolicyTables";

const caption = () => t("reports.gpo.title");
const reportPath = "/app/report/ad.gpo.v2";
const pageSizes = [25, 50, 100, 200];
const sortKeys = { display_name: "name", link_count: "links", modification_time: "modified" } as const;
type SortField = keyof typeof sortKeys;
const tabs = ["gpos", "linked_scopes", "changes"] as const;
type InventoryTab = typeof tabs[number];
const isUnlinked = (row: PolicyRow) => row.unlinked === true && row.link_count === 0;
const deviation = (row: PolicyRow) => (row.reason_count ?? Number(hasMismatch(row))) > 0;
const filterViews = ["all", "attention", "unlinked", "version_mismatch", "unlinked_version_mismatch"] as const;
const queryOptions = { staleTime: 60_000, retry: false, refetchOnWindowFocus: false };
const inventoryParams = (domain: string) => new URLSearchParams({ tab: "gpos", view: "all", ...(domain ? { domain } : {}) });
const reportAddress = (params: URLSearchParams) => params.size ? reportPath + "?" + params.toString() : reportPath;

function backAddress(params: URLSearchParams, domain: string) {
  const saved = params.get("return_to");
  if (saved?.startsWith(reportPath + "?")) {
    const address = new URL(saved, window.location.origin);
    if (address.pathname === reportPath && !["policy", "policy_id", "snapshot"].some((key) => address.searchParams.has(key))) return saved;
  }
  return reportAddress(domain ? new URLSearchParams({ domain }) : new URLSearchParams());
}

export function GpoPolicyReport({ definition, search }: { definition: ReportDefinitionDto; search?: string }) {
  const params = new URLSearchParams(search ?? window.location.search);
  const domain = params.get("domain") ?? params.get("domain_id") ?? "";
  const denied = definition.access?.allowed === false || definition.views.find((view) => view.key === "gpos")?.access?.allowed === false;
  if (denied) return <ReportDenied reportKey={definition.key} page/>;
  if (params.has("policy") || params.has("policy_id") || params.has("snapshot")) return <GpoPolicyCard
    key={[domain, params.get("policy") ?? params.get("policy_id"), params.get("snapshot")].join(":")} definition={definition} domain={domain}
    initial={params} backHref={backAddress(params, domain)}/>;
  return <PolicyInventory key={domain} definition={definition} domain={domain} initial={params}/>;
}

function PolicyInventory({ definition, domain, initial }: { definition: ReportDefinitionDto; domain: string; initial: URLSearchParams }) {
  const { formatDateTime } = useDateFormatters();
  const [tab, setTab] = useState<InventoryTab>(() => tabs.find((key) => key === initial.get("tab")) ?? "gpos");
  const [period, setPeriod] = useState<GpoPeriod>(() => periods.find((key) => key === initial.get("period")) ?? "30d");
  const [search, setSearch] = useState(initial.get("q") ?? "");
  const [view, setView] = useState(() => filterViews.find((key) => key === initial.get("view")) ?? "all");
  const [sort, setSort] = useState<SortField>(() => (Object.keys(sortKeys) as SortField[]).find((key) => key === initial.get("sort")
    || sortKeys[key] === initial.get("sort")) ?? "modification_time");
  const [direction, setDirection] = useState<"asc" | "desc">(initial.get("direction") === "asc" ? "asc" : "desc");
  const [compact, setCompact] = useState(initial.get("density") === "compact");
  const initialSize = Number(initial.get("page_size"));
  const [pageSize, setPageSize] = useState(pageSizes.includes(initialSize) ? initialSize : 50);
  const [page, setPage] = useState(() => /^\d{1,6}$/.test(initial.get("page") ?? "") ? Math.max(1, Number(initial.get("page"))) : 1);
  const focusId = initial.get("focus");
  const [previewId, setPreviewId] = useState<string | null>(null);
  const restoreLink = useRef<HTMLAnchorElement>(null);
  const detailsAction = useRef<HTMLSpanElement>(null);
  const restored = useRef(false);
  const list = useRef<HTMLDivElement>(null);
  const data = useQuery({
    ...queryOptions,
    queryKey: ["report-v2", "gpo-inventory", domain],
    queryFn: () => api.reportV2Data(definition.key, inventoryParams(domain)),
  });
  const policies = (data.data?.items ?? []) as PolicyRow[];
  const snapshotDomain = data.data?.coverage.domain_id;
  const effectiveDomain = domain || (typeof snapshotDomain === "number" ? String(snapshotDomain) : "");
  const snapshot = data.data?.coverage.snapshot_id;
  const snapshotId = typeof snapshot === "string" ? snapshot : undefined;
  const branches = useQuery({
    ...queryOptions, queryKey: ["report-v2", "gpo-inventory", tab, domain, tab === "changes" ? period : null],
    queryFn: () => api.reportV2Data(definition.key, new URLSearchParams({ tab,
      ...(domain ? { domain } : {}), ...(tab === "changes" ? { period } : {}) })),
    enabled: tab !== "gpos" && definition.views.find((view) => view.key === tab)?.access?.allowed !== false,
  });
  const active = tab === "gpos" ? data : branches;
  const activeCoverage = active.data?.coverage;
  const linkedDomain = activeCoverage?.domain_id;
  const linkedSnapshot = activeCoverage?.snapshot_id;
  const text = search.trim().toLocaleLowerCase();
  const guidText = /^\{[0-9a-f-]{36}\}$/.test(text) ? text.slice(1, -1) : text;
  const visible = policies.filter((row) => row.display_name?.toLocaleLowerCase().includes(text) || row.guid?.toLocaleLowerCase().includes(guidText));
  const counts = { all: visible.length, attention: visible.filter(deviation).length, unlinked: visible.filter(isUnlinked).length };
  const matches = { all: () => true, attention: deviation, unlinked: isUnlinked, version_mismatch: hasMismatch,
    unlinked_version_mismatch: (row: PolicyRow) => isUnlinked(row) && hasMismatch(row) };
  const sortValue = (row: PolicyRow) => {
    if (sort !== "modification_time") return row[sort];
    const time = Date.parse(row.modification_time ?? "");
    return Number.isNaN(time) ? null : time;
  };
  const rows = visible.filter((row) => matches[view](row)).sort((left, right) => {
    const a = sortValue(left), b = sortValue(right);
    if (a == null || b == null) return (Number(a == null) - Number(b == null)) || left.id.localeCompare(right.id);
    const order = typeof a === "number" && typeof b === "number" ? a - b : String(a).localeCompare(String(b));
    return (direction === "asc" ? order : -order) || left.id.localeCompare(right.id);
  });
  const currentPage = Math.min(page, Math.max(1, Math.ceil(rows.length / pageSize)));
  const start = (currentPage - 1) * pageSize;
  const scrollBox = () => list.current?.querySelector<HTMLElement>(".sli-ds-table__scroll");
  useLayoutEffect(() => {
    if (restored.current || !data.isSuccess || !focusId || tab !== "gpos") return;
    restored.current = true;
    restoreLink.current?.focus({ preventScroll: true });
    const box = scrollBox();
    if (box) box.scrollTop = Number(initial.get("table_scroll")) || 0;
    if (initial.has("scroll")) window.scrollTo(0, Number(initial.get("scroll")) || 0);
  }, [data.isSuccess, focusId, initial, tab]);

  const listAddress = () => {
    const saved = new URLSearchParams({ tab, view, sort, direction, page: String(currentPage), page_size: String(pageSize), period });
    if (domain) saved.set("domain", domain);
    if (initial.has("scope") && !domain) saved.set("scope", initial.get("scope")!);
    if (search.trim()) saved.set("q", search);
    if (compact) saved.set("density", "compact");
    return saved;
  };
  const changeTab = (key: InventoryTab, nextPeriod = period) => {
    const params = listAddress();
    params.set("tab", key);
    params.set("period", nextPeriod);
    window.history.replaceState(window.history.state, "", reportAddress(params));
    setTab(key);
    setPeriod(nextPeriod);
  };
  const detailHref = (row: PolicyRow, target: PolicyTab, captureScroll = false, exactSnapshot?: string, setting?: string | null,
    historyPeriod?: GpoPeriod, policyDomain = effectiveDomain) => {
    const back = listAddress();
    back.set("focus", row.guid!);
    if (captureScroll) {
      back.set("scroll", String(window.scrollY));
      back.set("table_scroll", String(scrollBox()?.scrollTop ?? 0));
    }
    return withReturnTo(reportAddress(new URLSearchParams({
      domain: policyDomain, policy: row.guid!, detail_tab: target,
      ...(exactSnapshot ? { snapshot: exactSnapshot } : {}),
      ...(setting ? { setting } : {}), ...(historyPeriod ? { period: historyPeriod } : {}),
    })), reportAddress(back));
  };
  const canOpen = (row: PolicyRow) => Boolean(effectiveDomain && row.guid);
  const jump = (row: PolicyRow, target: PolicyTab, count?: number | null) => {
    if (count == null) return t(target === "links" ? "reports.gpo.links_not_collected" : "reports.gpo.not_observed");
    if (count === 0 || !canOpen(row)) return count;
    return <a className="sli-ds-text-button" href={detailHref(row, target, false, snapshotId)}
      aria-label={t(target === "settings" ? "reports.gpo.open_settings" : "reports.gpo.open_links", { name: row.display_name, count })}
      onClick={(event) => { event.stopPropagation(); event.currentTarget.href = detailHref(row, target, true, snapshotId); }}>{count}</a>;
  };
  const observed = activeCoverage?.observed_at_utc;
  const observedDomain = activeCoverage?.domain_fqdn;
  const observedTime = typeof observed === "string" ? Date.parse(observed) : Number.NaN;
  const columns: TableColumn<PolicyRow>[] = [
    { key: "display_name", label: t("reports.gpo.policy"), width: "24%", wrap: true, sortable: true, render: (row) => {
      const reasons = (row.reasons ?? []).filter((reason) => reason.code !== "version_mismatch");
      const label = reasons.map((reason) => reasonTitle(reason.code)).filter(Boolean).join(" · ");
      return <><span className="sli-ds-cell-with-icon"><Icon name="report"/>
        {canOpen(row) ? <a ref={row.guid === focusId || row.id === focusId ? restoreLink : undefined} href={detailHref(row, "settings")}
          onClick={(event) => { event.stopPropagation(); event.currentTarget.href = detailHref(row, "settings", true); }}>{row.display_name ?? "—"}</a> : row.display_name ?? "—"}
      </span>{label && <div className="sli-ds-text-muted">{label}</div>}</>;
    } },
    { key: "parts", label: t("reports.gpo.parts"), width: "7%", hiddenByDefault: false, render: (row) => <PolicyParts status={row.gpo_status}/> },
    { key: "link_count", label: t("reports.gpo.links"), width: "8%", sortable: true, hiddenByDefault: false,
      render: (row) => jump(row, "links", row.link_count) },
    { key: "setting_count", label: t("reports.gpo.setting_count"), width: "8%", kind: "number", hiddenByDefault: false,
      render: (row) => row.setting_count != null && row.setting_status && row.setting_status !== "observed"
        ? <>{t("reports.gpo.observed_count")} {jump(row, "settings", row.setting_count)}</> : jump(row, "settings", row.setting_count) },
    ...sides.map((side): TableColumn<PolicyRow> => ({
      key: side, label: t(`reports.gpo.${side}_version_pair`), width: "12%", hiddenByDefault: side === "user", wrap: true,
      render: (row) => {
        const ad = row[`${side}_directory_version`], sysvol = row[`${side}_sysvol_version`];
        const mismatch = hasMismatch(row, side);
        const value = sysvol == null ? <>{ad ?? "—"} / {t("reports.gpo.sysvol_unavailable")}
          {row.sysvol_status && row.sysvol_status !== "observed" ? <> · {sourceStatus(row.sysvol_status)}</> : null}</>
          : `${ad ?? "—"} / ${sysvol}`;
        const label = <>{value}{mismatch ? <> · {t("reports.gpo.versions_differ")}</> : null}</>;
        const link = canOpen(row) && (ad != null || sysvol != null) ? <a className="sli-ds-text-button"
          href={detailHref(row, "versions", false, snapshotId)} onClick={(event) => {
            event.stopPropagation(); event.currentTarget.href = detailHref(row, "versions", true, snapshotId);
          }}>{label}</a> : label;
        return mismatch ? <strong className="sli-ds-value-mismatch">{link}</strong> : link;
      },
    })),
    { key: "owner", label: t("reports.gpo.owner"), width: "14%", hiddenByDefault: false, wrap: true, render: (row) => <>{row.owner || "—"}</> },
    { key: "modification_time", label: t("reports.gpo.modified"), width: "15%", kind: "datetime", hiddenByDefault: false, sortable: true, render: (row) => {
      const modified = row.modification_time;
      const age = observedTime - Date.parse(modified ?? "");
      if (!modified || !Number.isFinite(Date.parse(modified))) return "—";
      const date = <time dateTime={modified}>{formatDateTime(modified)}</time>;
      return age >= 0 && age < 7 * 86_400_000 ? <strong title={t("reports.gpo.modified_recently")}>{date}</strong> : date;
    } },
  ];
  const firstAdSource = useFirstAdSource(initial, initial.size === 0 && !effectiveDomain && !snapshot
    && !text && view === "all" && data.isSuccess && !data.isFetching && isEmptyFirstAdReportResult(data.data));
  const denied = data.data?.state === "denied" || data.error instanceof ApiResponseError && [401, 403].includes(data.error.status);
  if (denied) return <ReportDenied reportKey={definition.key} page/>;
  const failed = active.isError || active.data?.state === "error";
  const exportParams = inventoryParams(effectiveDomain);
  exportParams.set("view", view);
  exportParams.set("sort", sortKeys[sort]);
  exportParams.set("direction", direction);
  if (search.trim()) exportParams.set("q", search.trim());
  const refresh = () => { void active.refetch(); };
  const selected = rows.find((row) => row.guid === previewId && canOpen(row));
  const windowRows = rows.slice(start, start + pageSize);
  const previewCandidate = selected ?? windowRows.find((row) => row.guid === focusId && canOpen(row)) ?? windowRows.find(canOpen);
  const viewTabs = tabs.filter((key) => definition.views.find((view) => view.key === key)?.access?.allowed !== false);
  const items = viewTabs.map((key) => ({ key, label: t(key === "gpos" ? "reports.gpo.policies" : `reports.gpo.${key}`) }));
  const branchDenied = !viewTabs.includes(tab) || active.data?.state === "denied"
    || active.error instanceof ApiResponseError && [401, 403].includes(active.error.status);
  const searchLabel = t("reports.gpo.search_policy");

  return <Tabs active={tab} items={items} onChange={(key) => changeTab(key as InventoryTab)}>
  <ReportLayout title={caption()} domain={domain || (initial.get("scope") === "all" ? undefined : effectiveDomain || undefined)}
    meta={!domain && initial.get("scope") === "all" && typeof observedDomain === "string" ? observedDomain : undefined}
    controls={{ updatedAt: typeof observed === "string" ? observed : undefined, onRefresh: refresh, refreshing: active.isFetching }}
    tabs={<TabList label={caption()}/>}
    actions={tab === "gpos" && definition.export && data.data && !failed ? <a className="sli-ds-button" download
      href={`/api/v2/reports/${encodeURIComponent(definition.key)}/export.csv?${exportParams}`}><Icon name="download"/>{t("reports.renderer.export_csv")}</a> : undefined}>
    <TabPanel>
      {tab === "changes" && !branchDenied ? <GpoChangePeriod value={period} onChange={(next) => changeTab(tab, next)} window={active.data?.window}/> : null}
      {branchDenied ? <ReportDenied reportKey={definition.key}/> : failed ? <div role="alert">
        {t(tab === "gpos" ? "reports.gpo.load_failed" : tab === "changes" ? "reports.gpo.history_failed" : "reports.gpo.links_failed")}{" "}
        <Button onClick={refresh}>{t("state.retry")}</Button>
      </div> : active.isPending ? <span role="status">{t("state.loading")}</span> : tab === "linked_scopes" ?
        <PolicyLinks rows={(active.data?.collections?.linked_scopes ?? []) as LinkRow[]} unavailable={active.data?.state === "not_collected"
          || active.data?.state === "partial" && (active.data.coverage.links_state as { status?: string } | undefined)?.status !== "observed"}
          truncated={activeCoverage?.truncated === true} policy={(row) => {
            const id = typeof linkedDomain === "number" ? String(linkedDomain) : domain;
            return row.gpo_guid && id ? <a href={detailHref({ id: row.id, guid: row.gpo_guid, display_name: row.gpo_name ?? "" },
              "links", false, typeof linkedSnapshot === "string" ? linkedSnapshot : undefined, undefined, undefined, id)}>{row.gpo_name || "—"}</a>
              : row.gpo_name || "—";
          }}/>
        : tab === "changes" ? <PolicyChanges changes={(active.data?.collections?.changes ?? []) as Change[]}
          policyNames={new Map(policies.flatMap((row) => [row.id, ...(row.guid ? [row.guid] : [])].map((id) => [id, row.display_name])))}
          incomplete={active.data?.state === "not_collected" || active.data?.state === "partial"}/>
        : <div className={selected ? "sli-ds-split-report" : undefined} data-open={Boolean(selected) || undefined}>
          <div ref={list} className={selected ? "sli-ds-split-report__list" : undefined}>
            <DataTable columns={columns} rows={windowRows} columnSample={rows} rowKey={(row) => row.id} caption={caption()}
              toolbar={<>
                <div className="sli-ds-split-report__toolbar"><label className="sli-ds-field" data-search=""><Icon name="search"/>
                  <input type="search" aria-label={searchLabel} placeholder={searchLabel} maxLength={256}
                    value={search} onChange={(event) => { setSearch(event.target.value); setPage(1); }}/></label></div>
                {(["all", "attention", "unlinked"] as const).map((filter) =>
                  <FilterChip key={filter} aria-pressed={view === filter} count={counts[filter] || undefined}
                    onClick={() => { setView(filter); setPage(1); }}>{t(`reports.gpo.${filter}`)}</FilterChip>)}
              </>}
              toolbarEnd={<>
                <Button aria-pressed={compact} onClick={() => setCompact(!compact)}>{t("reports.gpo.compact")}</Button>
                <span ref={detailsAction}><Button icon="eye" aria-pressed={Boolean(selected)} disabled={!previewCandidate}
                  onClick={() => setPreviewId(selected ? null : previewCandidate?.guid ?? null)}>{t("reports.gpo.details")}</Button></span>
              </>}
              density={compact ? "compact" : "standard"} canActivateRow={canOpen}
              onRowClick={(row) => setPreviewId(row.guid ?? null)}
              selectedKey={selected?.id ?? rows.find((row) => row.guid === focusId)?.id ?? focusId}
              emptyContent={firstAdSource ? <FirstAdSource/> : t(active.data?.state === "not_collected" ? "reports.gpo.not_observed" : "reports.gpo.policies_empty")}
              sort={{ field: sort, direction }} onSort={(field) => {
                setDirection(sort === field && direction === "asc" || field === "modification_time" && sort !== field ? "desc" : "asc");
                setSort(field as SortField);
                setPage(1);
              }}
              total={rows.length} pageSize={{ value: pageSize, options: pageSizes, onChange: (size) => { setPageSize(size); setPage(1); } }}
              pagination={{ start: start + 1, pageLabel: t("table.range", { from: windowRows.length ? start + 1 : 0, to: start + windowRows.length, total: rows.length }),
                onPrevious: currentPage > 1 ? () => setPage(currentPage - 1) : undefined,
                onNext: start + pageSize < rows.length ? () => setPage(currentPage + 1) : undefined }}/>
          </div>
          {selected ? <div className="sli-ds-split-report__body"><GpoPolicyCard key={`${selected.id}:${snapshotId ?? ""}`} definition={definition} domain={effectiveDomain} backHref=""
            initial={new URLSearchParams({ policy: selected.guid!, ...(snapshotId ? { snapshot: snapshotId } : {}) })}
            preview={{ onClose: () => { setPreviewId(null); detailsAction.current?.querySelector("button")?.focus(); },
              fullPage: (target, item, historyPeriod, capture) => detailHref(selected, target, capture, snapshotId, item, historyPeriod) }}/></div> : null}
        </div>}
    </TabPanel>
  </ReportLayout></Tabs>;
}

function reasonTitle(code: string) {
  const reasons = ["source_failed", "source_unverified", "gpt_unavailable", "unresolved_link", "unresolved_wmi", "all_settings_disabled",
    "unlinked", "empty_enabled_side"] as const;
  const reason = reasons.find((value) => value === code);
  return reason ? t(`reports.v2.ad.gpo.v2.reasons.${reason}.title`) : undefined;
}

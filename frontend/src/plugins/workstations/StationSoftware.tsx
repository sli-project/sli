import { useEffect, useMemo, type Dispatch, type ReactNode, type SetStateAction } from "react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Radio, RadioGroup } from "react-aria-components";
import { api, ApiResponseError } from "../../api/client";
import { Button, DataTable, FactList, FilterBar, FilterChips, Icon, StateView, type TableColumn } from "../../design-system";
import { t } from "../../i18n";
import { formatDate, formatDateTime } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";
import { PAGE_SIZES } from "./model";
import { softwareFilters, softwareParams, softwareRow, stationSoftwareKey, type SoftwareRow, type SoftwareView } from "./software-model";

const dash = "—";
const changeMark = { appeared: "+", version_changed: "↗", not_found: "−" };

function softwareArea(row: SoftwareRow) {
  if (row.area === "computer") return t("workstations.software.computer");
  if (row.area === "profile") return row.profile ? t("workstations.software.named_profile", { name: row.profile }) : t("workstations.software.profile");
  const store = t("workstations.software.store");
  return row.profile ? `${store} · ${row.profile}` : store;
}

function checkValue(entry: SoftwareRow["current"], missing: boolean) {
  if (missing) return t("workstations.software.entry_absent");
  return entry?.version ?? t("workstations.software.value_unknown");
}

function sourceDateLabel(value: string) {
  const iso = value.replace(/^(\d{4})(\d{2})(\d{2})$/, "$1-$2-$3");
  return /^\d{4}-\d{2}-\d{2}$/.test(iso) && !Number.isNaN(Date.parse(iso)) && new Date(iso).toISOString().startsWith(iso)
    ? formatDate(iso, "UTC") : value;
}

function SoftwareDetails({ row, timeZone, action }: {
  row: SoftwareRow; timeZone: string; action: ReactNode;
}) {
  const format = (value: string | null) => formatDateTime(value, timeZone);
  const registry = row.registryView ? t("workstations.software.registry_view", { bits: row.registryView }) : t("workstations.software.registry");
  const source = row.area === "store" ? softwareArea(row) : `${registry} · ${softwareArea(row)}`;
  const path = row.entry.path;
  const sourceDate = row.entry.sourceDate;
  return <div className="sli-ds-table__detail">
    <FactList columns={2} facts={[
      { label: t("workstations.software.previous_value"), value: checkValue(row.previous, row.kind === "appeared") },
      { label: t("workstations.software.current_value"), value: checkValue(row.current, row.kind === "not_found") },
      { label: t("workstations.software.source"), value: source },
      { label: t("workstations.software.interval"), value: row.previousAt ? `${format(row.previousAt)} → ${format(row.checkedAt)}` : format(row.checkedAt) },
      ...(sourceDate ? [{ label: t("workstations.software.source_date"), value: sourceDateLabel(sourceDate) }] : []),
      ...(path ? [{ label: t("workstations.software.path"), value: <span className="sli-workstations__path">{path}</span> }] : []),
    ]}/>
    {action}
  </div>;
}

export function StationSoftware({ station, name, session, timeZone, view, setView }: {
  station: string; name: string; session: string; timeZone: string;
  view: SoftwareView; setView: Dispatch<SetStateAction<SoftwareView>>;
}) {
  const key = stationSoftwareKey(session, station);
  const params = softwareParams(view);
  const client = useQueryClient();
  const query = useQuery({ queryKey: [...key, params.toString()],
    queryFn: ({ signal }) => api.workstationSoftware(station, params, signal), placeholderData: keepPreviousData,
    retry: false, refetchOnWindowFocus: false, staleTime: 30_000 });
  const review = useMutation({ mutationFn: ({ id, reviewed }: { id: string; reviewed: boolean }) =>
    api.reviewWorkstationSoftware(station, id, reviewed), onSuccess: () => client.invalidateQueries({ queryKey: key }) });
  const metadata = query.isError ? undefined : query.data;
  const result = query.isPlaceholderData ? undefined : metadata;
  const maxPage = result ? Math.max(1, Math.ceil(result.total / view.limit)) : null;
  useEffect(() => {
    if (maxPage !== null && view.page > maxPage) setView(current => ({ ...current, page: maxPage, expanded: null }));
  }, [maxPage, view.page, setView]);

  const changes = view.mode === "changes";
  const filters = softwareFilters(view.mode);
  const format = (value: string | null | undefined) => formatDateTime(value, timeZone);
  const changeView = (patch: Partial<SoftwareView>) => setView(current => ({ ...current, page: 1, expanded: null, ...patch }));
  const values = useMemo(() => ({ search: view.search, scope: view.scope || undefined }), [view.search, view.scope]);
  const scopes = [
    { value: "", label: t("workstations.software.all_areas") },
    { value: "machine", label: t("workstations.software.computer") },
    ...(metadata?.scopes ?? []).filter(scope => scope.scope.startsWith("user:")).map(scope => ({
      value: scope.scope, label: t("workstations.software.named_profile", { name: scope.profile_name ?? scope.scope.slice(5) }),
    })),
    { value: "appx", label: t("workstations.software.store") },
  ];
  const toggleRow = (row: SoftwareRow) => setView(current => ({ ...current, expanded: current.expanded === row.key ? null : row.key }));
  const app: TableColumn<SoftwareRow> = { key: "app", label: t("workstations.software.app"), width: changes ? "27%" : "34%",
    render: row => <button type="button" className="sli-ds-table__disclosure" aria-expanded={view.expanded === row.key}
      onClick={event => { event.stopPropagation(); toggleRow(row); }}>
      <Icon name="chevron-right"/><span className="sli-workstations__cell"><span>{row.entry.name ?? dash}</span>
        {row.entry.publisher ? <small>{row.entry.publisher}</small> : null}</span>
    </button> };
  const area: TableColumn<SoftwareRow> = { key: "area", label: t("workstations.software.area"), width: changes ? "17%" : "19%",
    render: row => <span className="sli-workstations__cell">{softwareArea(row)}
      {row.area !== "store" ? <small>{t(row.area === "computer" ? "workstations.software.all_users" : "workstations.software.only_profile")}</small> : null}
    </span> };
  const change: TableColumn<SoftwareRow> = { key: "change", label: t("workstations.software.change"), width: "17%",
    render: row => row.kind ? <span data-change={row.kind}>
      <span aria-hidden="true">{changeMark[row.kind]} </span>{t(`workstations.software.kind_${row.kind}`)}
    </span> : dash };
  const reviewColumn: TableColumn<SoftwareRow> = { key: "review", label: t("workstations.software.review"), width: "15%",
    render: row => row.review ? t(`workstations.software.filter_${row.review}`) : dash };
  const version = (value: string | null | undefined, absent = false) => absent ? dash : value ?? t("workstations.software.value_unknown");
  const columns: TableColumn<SoftwareRow>[] = changes ? [app, change,
    { key: "before", label: t("workstations.software.before"), width: "12%", render: row => version(row.previous?.version, row.kind === "appeared") },
    { key: "after", label: t("workstations.software.after"), width: "12%", render: row => version(row.current?.version, row.kind === "not_found") },
    area, reviewColumn] : [app,
    { key: "version", label: t("workstations.software.version"), width: "15%", render: row => version(row.entry.version) },
    area, change, reviewColumn];

  const denied = query.error instanceof ApiResponseError && [401, 403].includes(query.error.status);
  const inventory = result && result.state !== "not_collected" && view.page <= (maxPage ?? 1);
  return <div className="sli-ds-report__views" data-workstation-software>
    <div className="sli-workstations__context">
      <div className="sli-workstations__status">
        <span>{t("workstations.software.last_check", { time: format(metadata?.last_check_utc) })}</span>
        <span>{t("workstations.software.previous_check", { time: format(metadata?.previous_comparable_check_utc) })}</span>
        <span>{t("workstations.software.agent_contact", { time: format(metadata?.agent_last_contact_utc) })}</span>
      </div>
      <RadioGroup className="sli-ds-segments" orientation="horizontal" aria-label={t("workstations.software.mode")} value={view.mode}
        onChange={value => changeView({ mode: value === "changes" ? "changes" : "all", filter: "all" })}>
        <Radio className="sli-ds-segment" value="all">{t("workstations.software.all_apps")}</Radio>
        <Radio className="sli-ds-segment" value="changes">{t("workstations.software.changes")}</Radio>
      </RadioGroup>
    </div>
    <div className="sli-workstations__context">
      <FilterChips label={t("filters.title")} value={view.filter} onChange={value => changeView({ filter: filters.find(filter => filter === value) ?? "all" })}
        items={filters.map(filter => ({ key: filter, label: filter === "all"
          ? t(changes ? "workstations.software.all_changes" : "workstations.software.all_apps") : t(`workstations.software.filter_${filter}`),
          count: result && result.state !== "not_collected" ? formatNumber(result.counts[filter]) : undefined }))}/>
      {changes ? <RadioGroup className="sli-ds-segments" orientation="horizontal" aria-label={t("workstations.software.comparison")} value={view.window}
        onChange={value => changeView({ window: value === "unreviewed" ? "unreviewed" : "latest" })}>
        <Radio className="sli-ds-segment" value="latest">{t("workstations.software.latest")}</Radio>
        <Radio className="sli-ds-segment" value="unreviewed">{t("workstations.software.unreviewed")}</Radio>
      </RadioGroup> : null}
    </div>
    <FilterBar align="start" layout="inline" compact applyInline primaryKeys={["search", "scope"]}
      fields={[
        { key: "search", kind: "text", label: t("workstations.software.search"), placeholder: t("workstations.software.search"), immediate: true },
        { key: "scope", kind: "select", label: t("workstations.software.area"), options: scopes, hideLabel: true },
      ]} values={values} onApply={next => {
        const search = String(next.search ?? "");
        const scope = String(next.scope ?? "");
        if (search !== view.search || scope !== view.scope) changeView({ search, scope });
      }}/>
    {query.isError ? <div role="alert" className="sli-ds-header__actions">
      <span>{t(denied ? "workstations.software.denied" : "workstations.software.load_error", { name })}</span>
      {denied ? null : <Button onClick={() => void query.refetch()}>{t("state.retry")}</Button>}
    </div> : !result ? <StateView state="loading" skeleton="table"/> :
      <DataTable caption={t("workstations.software.tab")} rows={inventory ? result.items.map(softwareRow) : []}
        columns={columns} rowKey={row => row.key} selectedKey={view.expanded} onRowClick={toggleRow} compact density="compact" showEmptyColumns
        showFooter={Boolean(inventory)} total={result.total}
        emptyContent={view.page <= (maxPage ?? 1) ? <p role="status">{t(result.state === "not_collected"
          ? "workstations.software.not_collected" : "workstations.software.empty")}</p> : null}
        pageSize={{ value: view.limit, options: PAGE_SIZES, onChange: limit => changeView({ limit }) }}
        pagination={{ start: (view.page - 1) * view.limit + 1, busy: query.isFetching || review.isPending,
          onPrevious: view.page > 1 ? () => changeView({ page: view.page - 1 }) : undefined,
          onNext: view.page < (maxPage ?? 1) ? () => changeView({ page: view.page + 1 }) : undefined }}
        renderExpandedRow={row => <SoftwareDetails row={row} timeZone={timeZone} action={result.can_review && row.changeId && row.review ?
          <div className="sli-ds-header__actions">
            <Button disabled={review.isPending || query.isFetching} onClick={() => review.mutate({ id: row.changeId!, reviewed: row.review !== "reviewed" })}>
              {t(row.review === "reviewed" ? "workstations.software.unmark" : "workstations.software.mark")}
            </Button>
            {review.isError && review.variables?.id === row.changeId ? <span role="alert">{t("workstations.software.review_error")}</span> : null}
          </div> : null}/>}/>}
  </div>;
}

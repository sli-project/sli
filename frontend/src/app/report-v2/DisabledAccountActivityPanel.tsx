import { useState } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import type { ReportColumnDto, ReportResultDto } from "../../api/report-v2-types";
import { DataTable, DetailDrawer, formatCell, type TableColumn } from "../../design-system";
import { t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";
import { tableColumns } from "./DetailSection";
import { ReportState } from "./ReportState";

type Row = Record<string, unknown>;
const key = "reports.v2.ad.users.v2.views.disabled_active";
const pageSize = 25;

export function disabledAccountColumns(columns: ReportColumnDto[], timeZone: string): TableColumn<Row>[] {
  return tableColumns(columns, timeZone).map((column) => {
    if (column.key === "name") return { ...column, render: (row) => <>
      {formatCell(row.account_label)}
      {typeof row.display_name === "string" && row.display_name !== row.sam
        ? <> <small className="sli-ds-muted">{row.display_name}</small></> : null}
    </> };
    if (column.key === "disabled_at") return { ...column, render: (row) => <>
      {formatCell(row.disabled_at, "datetime", timeZone)}
      {typeof row.disabled_by === "string" ? <> <small className="sli-ds-muted">{row.disabled_by}</small></> : null}
    </> };
    if (column.key === "successful_count" || column.key === "refused_count") return {
      ...column, align: "end", render: (row) => typeof row[column.key] === "number"
        ? formatNumber(row[column.key] as number) : t(`${key}.unknown_count`),
    };
    return column;
  });
}

export function DisabledAccountActivityPanel({ row, window, timeZone, onClose }: {
  row: Row;
  window: ReportResultDto["window"];
  timeZone: string;
  onClose: () => void;
}) {
  const id = String(row.id);
  const [page, setPage] = useState(0);
  const { from_utc: from, to_utc_exclusive: to } = window;
  const query = useInfiniteQuery({
    queryKey: ["report-v2", "ad.users.v2", "disabled_active", id, from, to, timeZone],
    queryFn: ({ pageParam, signal }) => {
      const params = new URLSearchParams({ tab: "disabled_active", domain: String(row.domain_id), tz: timeZone,
        period: "custom", from: from!, to: to!, limit: String(pageSize) });
      if (pageParam) params.set("cursor", pageParam);
      return api.reportV2Detail("ad.users.v2", id, params, signal);
    },
    enabled: Boolean(from && to),
    initialPageParam: null as string | null,
    getNextPageParam: (result) => result.has_more ? result.next_cursor : null,
    retry: false,
    refetchOnWindowFocus: false,
  });
  const result = query.data?.pages[page];
  const subject = t(`${key}.attempts`);
  const cols: TableColumn<Row>[] = [
    { key: "observed_at", label: t(`${key}.time`), render: (attempt) =>
      formatDateTime(typeof attempt.observed_at === "string" ? attempt.observed_at : null, timeZone, { seconds: true, withYear: false }) },
    { key: "outcome", label: t(`${key}.result`), render: (attempt) => attempt.outcome === "successful"
      ? t(`${key}.successful`) : t(`${key}.refused`) },
    { key: "event", label: t(`${key}.event`), render: (attempt) => <>
      {formatCell(attempt.event)}
      {typeof attempt.event_count === "number" && attempt.event_count > 1 ? ` × ${formatNumber(attempt.event_count)}` : null}
      {attempt.event_count === null ? <> <small className="sli-ds-muted">{t(`${key}.unknown_count`)}</small></> : null}
    </> },
    { key: "address", label: t(`${key}.address`) },
    { key: "logon_type", label: t(`${key}.logon_type`) },
  ];
  const next = async () => {
    const pages = query.data?.pages.length ?? 0;
    if (page + 1 < pages || (await query.fetchNextPage()).data?.pages[page + 1]) setPage(page + 1);
  };
  return <DetailDrawer open inline inlineDialog title={formatCell(row.account_label)} onClose={onClose}>
    {query.isError || result?.state === "error" || result?.state === "denied"
      ? <ReportState state={result?.state === "denied" ? "denied" : "error"} subject={subject} onRetry={() => void query.refetch()}/>
      : !result ? <ReportState state="loading" subject={subject}/>
      : result.items.length ? <DataTable caption={subject} columns={cols} rows={result.items}
        rowKey={(attempt) => `${attempt.id}:${attempt.observed_at}`} compact wrapCells="all" showEmptyColumns
        pagination={{ start: page * pageSize + 1, busy: query.isFetching,
          onPrevious: page > 0 ? () => setPage(page - 1) : undefined,
          onNext: result.has_more ? () => void next() : undefined }}/>
      : <p>{t(`${key}.no_attempts`)}</p>}
  </DetailDrawer>;
}

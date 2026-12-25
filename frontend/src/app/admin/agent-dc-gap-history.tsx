import { useEffect, useId, useState } from "react";
import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import { api, type AgentDcGapItem } from "../../api/client";
import { Button, DataTable, type TableColumn } from "../../design-system";
import { t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { EMPTY_VALUE } from "../../shared/format";

type Props = { agentId: string; sessionKey: string; timeZone: string };
type Days = 7 | 30;
type PageParam = { to: string | null; cursor: string | null };

function gapReasons(item: AgentDcGapItem): string {
  const parts: string[] = [];
  if (item.bookmark_recovered) parts.push(t("agents.dcGaps.reason.recovered"));
  if (item.oversized_records > 0) parts.push(t("agents.dcGaps.reason.oversized"));
  if (item.read_error) parts.push(t("agents.dcGaps.reason.readError"));
  if (item.channel_reset) parts.push(t("agents.dcGaps.reason.reset"));
  if (item.transport_gap) parts.push(t("agents.dcGaps.reason.transport"));
  return parts.length ? parts.join(", ") : EMPTY_VALUE;
}

function gapTime(item: AgentDcGapItem, timeZone: string) {
  const observedShort = formatDateTime(item.observed_at_utc, timeZone, { withYear: false });
  if (observedShort !== EMPTY_VALUE) {
    return <span title={formatDateTime(item.observed_at_utc, timeZone, { seconds: true })}>{observedShort}</span>;
  }
  const receivedShort = formatDateTime(item.received_at_utc, timeZone, { withYear: false });
  if (receivedShort !== EMPTY_VALUE) {
    return <span title={formatDateTime(item.received_at_utc, timeZone, { seconds: true })}>{receivedShort}</span>;
  }
  return EMPTY_VALUE;
}

export function AgentDcGapHistory({ agentId, sessionKey, timeZone }: Props) {
  const [days, setDays] = useState<Days>(7);
  const headingId = useId();
  const queryClient = useQueryClient();
  const queryKey = ["agent-dc-gaps", sessionKey, agentId, days] as const;

  const query = useInfiniteQuery({
    queryKey,
    initialPageParam: { to: null, cursor: null } as PageParam,
    queryFn: ({ pageParam, signal }) => api.agentDcGapHistory(agentId, days, pageParam, signal),
    getNextPageParam: (lastPage) =>
      lastPage.has_more && lastPage.next_cursor
        ? { to: lastPage.to_utc, cursor: lastPage.next_cursor }
        : undefined,
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });

  useEffect(() => () => {
    void queryClient.cancelQueries({ queryKey: ["agent-dc-gaps", sessionKey, agentId, days], exact: true });
  }, [queryClient, sessionKey, agentId, days]);

  const pages = query.data?.pages ?? [];
  const rows: AgentDcGapItem[] = [];
  const seen = new Set<string>();
  for (const page of pages) {
    for (const item of page.items) {
      if (seen.has(item.packet_id)) continue;
      seen.add(item.packet_id);
      rows.push(item);
    }
  }
  const hasMore = Boolean(query.hasNextPage);
  const initialError = query.isError && pages.length === 0;
  const nextPageError = query.isFetchNextPageError;

  const columns: TableColumn<AgentDcGapItem>[] = [
    { key: "time", label: t("agents.dcGaps.col.time"), kind: "datetime", render: (row) => gapTime(row, timeZone) },
    { key: "channel", label: t("agents.dcGaps.col.channel"), wrap: true, render: (row) => row.channel?.trim() || EMPTY_VALUE },
    { key: "events", label: t("agents.dcGaps.col.events"), render: () => EMPTY_VALUE },
    { key: "reason", label: t("agents.dcGaps.col.reason"), wrap: true, render: (row) => gapReasons(row) },
  ];

  return <section className="sli-agent-dc-gaps" aria-labelledby={headingId}>
    <div className="sli-agent-dc-gaps__header">
      <h3 id={headingId} className="sli-agent-dc-gaps__title">{t("agents.dcGaps.title")}</h3>
      <div className="sli-agent-dc-gaps__periods" role="group" aria-label={t("agents.dcGaps.title")}>
        <Button variant={days === 7 ? "primary" : "ghost"} aria-pressed={days === 7} onClick={() => setDays(7)}>
          {t("agents.dcGaps.period.7d")}
        </Button>
        <Button variant={days === 30 ? "primary" : "ghost"} aria-pressed={days === 30} onClick={() => setDays(30)}>
          {t("agents.dcGaps.period.30d")}
        </Button>
      </div>
    </div>
    {query.isPending ? <p role="status">{t("state.loading")}</p>
      : initialError ? <div className="sli-agent-dc-gaps__error">
        <p role="alert">{t("agents.dcGaps.loadError")}</p>
        <Button onClick={() => void query.refetch()}>{t("state.retry")}</Button>
      </div>
      : rows.length === 0 && hasMore ? (
        nextPageError ? <div className="sli-agent-dc-gaps__error">
          <p role="alert">{t("agents.dcGaps.loadError")}</p>
          <Button onClick={() => void query.fetchNextPage()}>{t("state.retry")}</Button>
        </div>
        : <div className="sli-agent-dc-gaps__actions">
          <p role="status">{t("agents.dcGaps.partial")}</p>
          <Button disabled={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>
            {t(query.isFetchingNextPage ? "table.loadingMore" : "table.loadMore")}
          </Button>
        </div>
      )
      : <>
        <DataTable
          rows={rows}
          columns={columns}
          rowKey={(row) => row.packet_id}
          labelledBy={headingId}
          showFooter={false}
          stickyHeader={false}
          showEmptyColumns
          emptyContent={t("agents.dcGaps.empty")}
        />
        {nextPageError ? <div className="sli-agent-dc-gaps__error">
          <p role="alert">{t("agents.dcGaps.loadError")}</p>
          <Button onClick={() => void query.fetchNextPage()}>{t("state.retry")}</Button>
        </div>
          : hasMore ? <div className="sli-agent-dc-gaps__actions">
            <Button disabled={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>
              {t(query.isFetchingNextPage ? "table.loadingMore" : "table.loadMore")}
            </Button>
          </div> : null}
      </>}
  </section>;
}

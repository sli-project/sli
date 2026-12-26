import { useEffect, useId, useState } from "react";
import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import { api, type AgentDcGapHistoryPage, type AgentDcGapItem } from "../../api/client";
import { Button, DataTable, type TableColumn } from "../../design-system";
import { t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { EMPTY_VALUE } from "../../shared/format";

type Props = { agentId: string; sessionKey: string; timeZone: string };
type Days = 7 | 30;
type PageParam = { to: string | null; cursor: string | null; previous?: PageParam };

class GapHistoryUnavailable extends Error {}

// Keep the fractional part separate. Date.parse alone drops server microseconds.
function utcBound(value: string) {
  const parts = typeof value === "string" && /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(?:Z|\+00:00)$/.exec(value);
  if (!parts || parts[1].startsWith("0000-")) return null;
  const ms = Date.parse(parts[1] + "Z");
  if (!Number.isFinite(ms) || new Date(ms).toISOString().slice(0, 19) !== parts[1]) return null;
  return { ms, fraction: (parts[2] ?? "").padEnd(9, "0") };
}

function matchesWindow(page: AgentDcGapHistoryPage, days: Days, requestedTo: string | null) {
  const start = utcBound(page.from_utc);
  const end = utcBound(page.to_utc);
  if (!start || !end || end.ms - start.ms !== days * 86_400_000 || start.fraction !== end.fraction) return false;
  if (requestedTo === null) return true;
  const requested = utcBound(requestedTo);
  return requested?.ms === end.ms && requested.fraction === end.fraction;
}

function validContinuation(page: AgentDcGapHistoryPage, param: PageParam) {
  const cursor = page.next_cursor;
  if (page.has_more === false) return cursor === null;
  if (page.has_more !== true || typeof cursor !== "string" || !cursor.trim()) return false;
  // Only accepted pages extend this chain. A rejected page can be retried at the same cursor.
  for (let step: PageParam | undefined = param; step; step = step.previous) {
    if (step.cursor === cursor) return false;
  }
  return true;
}

function gapReasons(item: AgentDcGapItem): string {
  const parts: string[] = [];
  if (item.bookmark_recovered === true) parts.push(t("agents.dcGaps.reason.recovered"));
  if (Number.isSafeInteger(item.oversized_records) && item.oversized_records > 0) {
    parts.push(t("agents.dcGaps.reason.oversized"));
  }
  if (item.read_error === true) parts.push(t("agents.dcGaps.reason.readError"));
  if (item.channel_reset === true) parts.push(t("agents.dcGaps.reason.reset"));
  if (item.transport_gap === true) parts.push(t("agents.dcGaps.reason.transport"));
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
    queryFn: async ({ pageParam, signal }) => {
      const { to, cursor } = pageParam;
      const page = await api.agentDcGapHistory(agentId, days, { to, cursor }, signal);
      // A failed next fetch keeps the accepted pages and their retry cursor.
      if (page?.supported !== true || page.days !== days || !matchesWindow(page, days, to)
        || !validContinuation(page, pageParam)
        || !Array.isArray(page.items)
        || page.items.some(item => typeof item?.packet_id !== "string" || !item.packet_id.trim()
          || (item.channel != null && typeof item.channel !== "string"))) {
        throw new GapHistoryUnavailable();
      }
      return page;
    },
    getNextPageParam: (page, _pages, param) => page.has_more
      ? { to: param.to ?? page.to_utc, cursor: page.next_cursor, previous: param }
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
  const last = pages.at(-1);
  const complete = last?.has_more === false && last.next_cursor === null;
  const unavailable = query.isError && query.error instanceof GapHistoryUnavailable;
  const message = unavailable
    ? t(rows.length ? "agents.dcGaps.partial" : "agents.dcGaps.unavailable")
    : query.isError ? t("agents.dcGaps.loadError") : null;
  const showEmpty = query.isSuccess && !query.isFetching && complete;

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
    {query.isPending ? <p role="status">{t("state.loading")}</p> : <>
      {rows.length > 0 || showEmpty ? <DataTable
        rows={rows}
        columns={columns}
        rowKey={(row) => row.packet_id}
        labelledBy={headingId}
        showFooter={false}
        stickyHeader={false}
        showEmptyColumns
        wrapCells
        emptyContent={t("agents.dcGaps.empty")}
      /> : null}
      {message ? <div className="sli-agent-dc-gaps__error">
        <p role="alert">{message}</p>
        <Button disabled={query.isFetching} onClick={() => void (query.isFetchNextPageError ? query.fetchNextPage() : query.refetch())}>
          {t(query.isFetching ? "table.loadingMore" : "state.retry")}
        </Button>
      </div> : query.hasNextPage ? <div className="sli-agent-dc-gaps__actions">
        <Button disabled={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>
          {t(query.isFetchingNextPage ? "table.loadingMore" : "table.loadMore")}
        </Button>
      </div> : null}
    </>}
  </section>;
}

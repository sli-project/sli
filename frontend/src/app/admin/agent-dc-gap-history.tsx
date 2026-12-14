import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type AgentDcGapSummary } from "../../api/client";
import { Button, Select } from "../../design-system";
import { t } from "../../i18n";
import { formatDateTime, localDateTimeToUtc, utcToLocalDateTimeInput } from "../../shared/date-time";

type Props = { agentId: string; sessionKey: string; timeZone: string };
type Minutes = 5 | 20;

export function AgentDcGapHistory(props: Props) {
  const [open, setOpen] = useState(false);
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>{t("agents.dcGaps.title")}</summary>
    {open ? <GapHistory {...props}/> : null}
  </details>;
}

function GapHistory({ agentId, sessionKey, timeZone }: Props) {
  const [range, setRange] = useState<{ minutes: Minutes; before: string | null }>({ minutes: 20, before: null });
  const [minutes, setMinutes] = useState<Minutes>(20);
  const [before, setBefore] = useState("");
  const [invalid, setInvalid] = useState(false);
  const query = useQuery({
    queryKey: ["agent-dc-gaps", sessionKey, agentId, range],
    queryFn: ({ signal }) => api.agentDcGaps(agentId, range.minutes, range.before, signal),
    retry: false, gcTime: 0, refetchOnWindowFocus: false, refetchOnReconnect: false,
  });
  const load = (end: string | null, duration: Minutes) => {
    setInvalid(false);
    setMinutes(duration);
    try { setBefore(utcToLocalDateTimeInput(end, timeZone)); }
    catch { setBefore(""); }
    if (range.before === end && range.minutes === duration) void query.refetch();
    else setRange({ minutes: duration, before: end });
  };
  const data = query.data;
  const date = (value: string) => formatDateTime(value, timeZone, { seconds: true });
  return <>
    <p>{t("agents.dcGaps.explain")}</p>
    <form onSubmit={(event) => {
      event.preventDefault();
      try {
        const end = before ? localDateTimeToUtc(before, timeZone) : null;
        if (before && !end) setInvalid(true);
        else load(end, minutes);
      } catch { setInvalid(true); }
    }}>
      <label className="sli-ds-field">{t("agents.dcGaps.before", { zone: timeZone })}
        <input type="datetime-local" value={before} onChange={(event) => setBefore(event.target.value)}/>
      </label>
      <Select id="agent-dc-gap-minutes" label={t("agents.dcGaps.duration")} value={String(minutes)}
        options={[{ value: "20", label: t("agents.dcGaps.twenty") }, { value: "5", label: t("agents.dcGaps.five") }]}
        onChange={(value) => setMinutes(value === "5" ? 5 : 20)}/>
      <Button type="submit" disabled={query.isFetching}>{t("filters.apply")}</Button>
      <Button type="button" disabled={query.isFetching} onClick={() => load(null, 20)}>{t("agents.dcGaps.now")}</Button>
    </form>
    {invalid || query.isError ? <p role="alert">{t("agents.dcGaps.failed")}</p>
      : !data || query.isFetching ? <p role="status">{t("state.loading")}</p>
      : <>
        {data.last_gap_observed_utc && data.suggested_end_utc ? <p>
          <Button onClick={() => load(data.suggested_end_utc, 20)}>
            {t("agents.dcGaps.jump", { date: date(data.last_gap_observed_utc) })}</Button>{" "}
          {t("agents.dcGaps.clock")}
        </p> : null}
        <p>{date(data.from_utc)} – {date(data.to_utc)} · {t("agents.dcGaps.checked", { count: data.checked_packets })}</p>
        {!data.supported ? <p role="status">{t("agents.dcGaps.unsupported")}</p> : null}
        {data.capped ? <p role="status">{t("agents.dcGaps.partial")}</p> : null}
        {data.items.length ? <GapReasons data={data} date={date}/> : !data.capped
          ? <p>{t(data.checked_packets ? "agents.dcGaps.clear" : "agents.dcGaps.empty")}</p> : null}
        {data.can_read_earlier ? <Button onClick={() => load(data.from_utc, range.minutes)}>
          {t("agents.dcGaps.previous")}</Button> : null}
      </>}
  </>;
}

function GapReasons({ data, date }: { data: AgentDcGapSummary; date: (value: string) => string }) {
  return <><ul>{data.items.map((item) => <li key={item.channel ?? "unknown"}>
    <strong>{item.channel ?? t("agents.dcGaps.unknownChannel")}</strong>{" · "}
    {t("agents.dcGaps.packet", { count: item.packets, date: date(item.last_received_utc) })}
    <ul>
      {item.unknown > 0 && <li>{t("agents.dcGaps.unknown", { count: item.unknown })}</li>}
      {item.read_errors > 0 && <li>{t("agents.dcGaps.read", { count: item.read_errors })}</li>}
      {item.channel_resets > 0 && <li>{t("agents.dcGaps.reset", { count: item.channel_resets })}</li>}
      {item.bookmark_recoveries > 0 && <li>{t("agents.dcGaps.recovered", { count: item.bookmark_recoveries })}</li>}
      {item.transport_gaps > 0 && <li>{t("agents.dcGaps.transport", { count: item.transport_gaps })}</li>}
      {item.oversized_packets > 0 && <li>{t("agents.dcGaps.oversized", {
        count: item.oversized_packets, markers: item.oversized_records,
      })}</li>}
    </ul>
  </li>)}</ul><p>{t("agents.dcGaps.combined")}</p></>;
}

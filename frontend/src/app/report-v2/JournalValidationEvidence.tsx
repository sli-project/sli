import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import { Button } from "../../design-system";
import { plural, t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { EMPTY_VALUE, formatNumber } from "../../shared/format";
import { useEffectiveAccess } from "../App";

export function JournalValidationEvidence({ domain, from, to }: { domain: string; from: string; to: string }) {
  const [open, setOpen] = useState(false);
  const access = useEffectiveAccess();
  const query = useQuery({
    queryKey: ["journal-validation-evidence", access, domain, from, to],
    queryFn: ({ signal }) => api.journalValidationEvidence(new URLSearchParams({ domain, period: "custom", from, to }), signal),
    enabled: open && Boolean(domain), retry: false, staleTime: 30_000,
  });
  const data = query.data;
  const denied = query.error instanceof ApiResponseError && query.error.status === 403;
  const count = (value: string) => formatNumber(BigInt(value));
  const stamp = (value: string) => formatDateTime(value, "UTC");
  return <details className="sli-ds-panel" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>{t("journal.validation.title")}</summary>
    {open && <div className="sli-ds-report__views">
      {!domain ? <p>{t("journal.validation.choose_domain")}</p>
        : denied ? <p>{t("journal.validation.denied")}</p>
        : query.isError ? <p role="status">{t("journal.validation.unavailable")} <Button variant="ghost" onClick={() => void query.refetch()}>{t("state.retry")}</Button></p>
        : !data ? <p role="status">{t("journal.validation.loading")}</p>
        : data.state !== "available" ? <p>{t(`journal.validation.${data.state}`)}</p>
        : <>
          <p>{t("journal.validation.period", { from: stamp(data.from_utc), to: stamp(data.to_utc), asOf: stamp(data.as_of_utc) })}</p>
          {data.readable_recorders === 0 ? <p>{t("journal.validation.sources.none")}</p> : <p>{plural(data.readable_recorders, {
            one: t("journal.validation.sources.one", { count: formatNumber(data.readable_recorders) }),
            other: t("journal.validation.sources.other", { count: formatNumber(data.readable_recorders) }),
          })} {t("journal.validation.coverage")}</p>}
          <p>{t("journal.validation.limits")}</p>
          <p>{t(`journal.validation.counted.${data.counted_state}`)}</p>
          {data.buckets.length ? <table className="sli-ds-dc-table">
            <thead><tr>{(["hour", "wrong_password", "exact_unknown", "counted_unknown"] as const)
              .map(key => <th key={key} scope="col">{t(`journal.validation.${key}`)}</th>)}</tr></thead>
            <tbody>{data.buckets.map(row => <tr key={row.at}>
              <th scope="row">{stamp(row.at)}</th>
              <td>{count(row.wrong_password)}</td><td>{count(row.exact_unknown)}</td>
              <td>{row.counted_unknown === null ? EMPTY_VALUE : count(row.counted_unknown)}</td>
            </tr>)}</tbody>
          </table> : <p>{t("journal.validation.no_observations")}</p>}
        </>}
    </div>}
  </details>;
}

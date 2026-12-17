import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import type { DomainScore, DomainScoreCheck } from "../../api/home-period";
import { Button, Chart } from "../../design-system";
import { t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";
import { useEffectiveAccess } from "../App";

function checkLabel({ key }: DomainScoreCheck) {
  return t(`reports.v2.ad.infrastructure.controls.${key}.label`);
}

function checkResult(check: DomainScoreCheck & { reason?: string }) {
  if (check.key === "domain.ldap_channel_binding" && check.state === "unknown") {
    switch (check.reason) {
      case "ldap_channel_binding_absent": return t("home.score.binding.absent");
      case "ldap_channel_binding_unreadable": return t("home.score.binding.unreadable");
      case "ldap_channel_binding_invalid_type": return t("home.score.binding.invalidType");
      case "ldap_channel_binding_out_of_range": return t("home.score.binding.outOfRange");
      case "not_received": return t("home.score.binding.notReceived");
    }
  }
  return t(`home.score.check.${check.state}`);
}

function hasDomain(score: DomainScore): score is Extract<DomainScore, { domain_id: number }> {
  return "domain_id" in score;
}

export function HomeDomainScore({ domain, zone }: { domain: string; zone: string }) {
  const access = useEffectiveAccess();
  const [open, setOpen] = useState(false);
  const score = useQuery({ queryKey: ["home", "score", access, domain],
    queryFn: ({ signal }) => api.homeDomainScore(domain, signal), retry: false, staleTime: 60_000 });
  const data = score.data;
  const summary = data && hasDomain(data) ? data : null;
  const history = useQuery({ queryKey: ["home", "score-history", access, summary?.domain_id],
    queryFn: ({ signal }) => api.homeDomainScoreHistory(summary!.domain_id, signal),
    enabled: open && summary !== null, retry: false, staleTime: 60_000 });
  if (data?.state === "denied" || !data && !score.isError) return null;
  if (score.isError) return <div className="sli-domain-score__status" role="status">{t("home.score.error")} <Button variant="ghost" onClick={() => void score.refetch()}>{t("state.retry")}</Button></div>;
  if (!summary) return <p className="sli-domain-score__status">{t("home.score.select")}</p>;

  const points = history.data?.state === "available" ? history.data.points : [];
  const series = points.flatMap((point, index) => {
    const current = { x: point.at, y: point.score };
    if (index === 0 || point.connected || points[index - 1].score === null || point.score === null) return [current];
    const midpoint = (Date.parse(points[index - 1].at) + Date.parse(point.at)) / 2;
    return [{ x: new Date(midpoint).toISOString(), y: null }, current];
  });
  const changes = points.filter(point => point.changed_checks?.length).reverse();

  return <details className="sli-domain-score" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>
      <span>{t("home.score.title")}</span>
      <span className="sli-domain-score__value">{summary.score === null
        ? t("home.score.coverage", { checked: summary.checked_count, total: summary.expected_count })
        : `${formatNumber(summary.score)} / ${formatNumber(100)}`}</span>
      <span className="sli-domain-score__domain">{summary.domain_name}</span>
    </summary>
    {open && <div className="sli-domain-score__details">
      <div>
        <p>{t("home.score.method")}</p>
        {summary.observed_at && <p>{t("home.score.observed", { at: formatDateTime(summary.observed_at, zone) })}</p>}
        {summary.ldap_controller ? <p>{t("home.score.ldap", { controller: summary.ldap_controller })}</p> : <p>{t("home.score.ldapMissing")}</p>}
        {summary.sources.some(source => source.state !== "available") && <ul>{summary.sources.map(source => source.state === "available" ? null : <li key={source.section}>
          {t(`home.score.source.${source.section}`)} · {t(`home.score.sourceState.${source.state}`)}
        </li>)}</ul>}
        {summary.controller_count === 0 && summary.sources.find(source => source.section === "domain_health")?.state === "available"
          && <p>{t("home.score.controllersMissing")}</p>}
        <ul className="sli-domain-score__checks">{summary.checks.map(check => <li key={check.key}>
          <span>{checkLabel(check)}</span><strong data-score-state={check.state}>{checkResult(check)}</strong>
        </li>)}</ul>
        <a href={`/app/report/ad.infrastructure?domain=${summary.domain_id}`}>{t("reports.v2.ad.infrastructure.title")}</a>
      </div>
      <div>
        {history.isPending ? <p role="status">{t("home.score.historyLoading")}</p>
          : history.isError ? <p role="status">{t("home.score.historyError")} <Button variant="ghost" onClick={() => void history.refetch()}>{t("state.retry")}</Button></p>
          : points.some(point => point.score !== null) ? <>
            <Chart title={t("home.score.history")} spec={{ kind: "timeseries", bucket: "day", valueRange: [0, 100], showPoints: true,
              series: [{ name: t("home.score.title"), points: series, style: "line" }] }} height={176}/>
            <p>{t("home.score.gaps")}</p>
            <ul className="sli-domain-score__changes">{changes.map(point => <li key={point.at}>
              <span><time dateTime={point.at}>{formatDateTime(point.at, zone, { withYear: false })}</time>
                {point.score !== null && ` · ${formatNumber(point.score)} / ${formatNumber(100)}`}</span>
              <span>{point.changed_checks?.map(check => `${checkLabel(check)} · ${t(`home.score.check.${check.state}`)}`).join(", ")}</span>
            </li>)}</ul>
          </> : <p>{t("home.score.noHistory")}</p>}
      </div>
    </div>}
  </details>;
}

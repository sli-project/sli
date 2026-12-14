import { useEffect, useRef, useState } from "react";
import { createPortal, flushSync } from "react-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import type { HomeWeeklyReview as WeeklyReview } from "../../api/home-period";
import { Button, DetailDrawer } from "../../design-system";
import { t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";
import { useEffectiveAccess } from "../App";

type Review = Extract<WeeklyReview, { state: "available" }>;

function SectionUnavailable({ state }: { state: "denied" | "unavailable" }) {
  return <p>{t(state === "denied" ? "state.denied.title" : "home.weekly.unavailable")}</p>;
}

function WeeklyContent({ review }: { review: Review }) {
  const { score, decisions, risks } = review;
  const at = (stamp: string) => formatDateTime(stamp, review.time_zone);
  return <div className="sli-weekly-review__content">
    <p><strong>{review.domain_name}</strong></p>
    <p>{t("home.weekly.period", { from: at(review.period.from_utc), to: at(review.period.to_utc), zone: review.time_zone })}</p>
    <p>{t("home.weekly.generated", { at: at(review.generated_at) })}</p>
    <section>
      <h2>{t("home.weekly.score")}</h2>
      {"changes" in score ? <>
        <p>{t("home.score.method")}</p>
        {score.first && <p>{t("home.weekly.first", { score: formatNumber(score.first.score), at: at(score.first.at) })}</p>}
        {score.last && score.first?.at !== score.last.at && <p>{t("home.weekly.last", { score: formatNumber(score.last.score), at: at(score.last.at) })}</p>}
        <p>{score.delta === null ? t(score.state === "missing" ? "home.weekly.score.missing" : "home.weekly.score.partial")
          : t("home.weekly.delta", { delta: `${score.delta > 0 ? "+" : ""}${formatNumber(score.delta)}` })}</p>
        {score.issues.length > 0 && score.state !== "missing" && <ul>{score.issues.map(issue => <li key={issue}>{t(`home.weekly.issue.${issue}`)}</li>)}</ul>}
        {score.changes.length > 0 && <ul>{score.changes.map(change => <li key={change.at}>
          <time dateTime={change.at}>{at(change.at)}</time> · {change.checks.map(check =>
            `${t(`reports.v2.ad.infrastructure.controls.${check.key}.label`)} (${t(`home.weekly.check.${check.state}`)})`).join(", ")}
        </li>)}</ul>}
      </> : <SectionUnavailable state={score.state}/>}
    </section>
    <section>
      <h2>{t("home.weekly.decisions")}</h2>
      {"marked_fixed" in decisions ? decisions.state === "empty" ? <p>{t("home.weekly.noDecisions")}</p> : <>
        <ul>{(["marked_fixed", "expected", "false_positive"] as const).map(key => <li key={key}>
          {t(`home.weekly.decision.${key}`, { count: formatNumber(decisions[key]) })}
        </li>)}</ul>
        <p>{t("home.weekly.decisionScope")}</p>
      </> : <SectionUnavailable state={decisions.state}/>}
    </section>
    <section>
      <h2>{t("home.weekly.risks")}</h2>
      {"observed_at" in risks ? <>
        <p>{t("home.weekly.riskScope", { at: at(risks.observed_at) })}</p>
        {(risks.state === "partial" || risks.state === "stale") && <p>{t("home.weekly.riskPartial")}</p>}
        {"counts" in risks ? <ul>{(["critical", "high"] as const).map(severity => <li key={severity}>
          {t(`home.severity.${severity}`)} · {formatNumber(risks.counts[severity])}
        </li>)}</ul> : risks.items.length > 0 ? <ol>{risks.items.map(risk => <li key={risk.id}>
          <a href={`/app/report/security.problems?domain=${review.domain_id}&problem=${risk.id}`}>
            {risk.label?.text || risk.rule || t("home.weekly.genericRisk")} · №{risk.id}
          </a> · {t(`home.severity.${risk.severity}`)}
          {risk.last_seen && <> · <time dateTime={risk.last_seen}>{at(risk.last_seen)}</time></>}
        </li>)}</ol> : risks.state !== "partial" && risks.state !== "stale" ? <p>{t("home.weekly.noRisks")}</p> : null}
      </> : <SectionUnavailable state={risks.state}/>}
    </section>
  </div>;
}

export function HomeWeeklyReview({ domain, zone }: { domain: string; zone: string }) {
  const access = useEffectiveAccess();
  const [open, setOpen] = useState(false);
  const [printing, setPrinting] = useState(false);
  const [printError, setPrintError] = useState(false);
  const [sheet, setSheet] = useState<Review | null>(null);
  const pendingPrint = useRef<AbortController | null>(null);
  useEffect(() => () => pendingPrint.current?.abort(), [access, domain, zone, open]);
  const review = useQuery({ queryKey: ["home", "weekly-review", access, domain, zone],
    queryFn: ({ signal }) => api.homeWeeklyReview(domain, zone, signal), enabled: open, retry: false,
    staleTime: 0, gcTime: 0 });
  const data = !review.isFetching && !review.isError && review.data && "domain_id" in review.data ? review.data : null;
  async function print() {
    if (!data?.can_print || pendingPrint.current) return;
    const request = new AbortController();
    pendingPrint.current = request;
    setPrinting(true);
    setPrintError(false);
    try {
      const printable = await api.homeWeeklyReview(String(data.domain_id), zone, request.signal, true);
      if (request.signal.aborted) return;
      if (printable.state !== "available" || printable.domain_id !== data.domain_id || !printable.can_print ||
        printable.period.from_utc !== data.period.from_utc || printable.period.to_utc !== data.period.to_utc ||
        [printable.score, printable.decisions, printable.risks].every(section => section.state === "denied" || section.state === "unavailable")) {
        setPrintError(true);
        return;
      }
      flushSync(() => setSheet(printable));
      window.print();
    } catch {
      if (!request.signal.aborted) setPrintError(true);
    } finally {
      pendingPrint.current = null;
      setSheet(null);
      setPrinting(false);
    }
  }
  return <div className="sli-weekly-review">
    <Button variant="ghost" onClick={() => { setPrintError(false); setOpen(true); }}>{t("home.weekly.title")}</Button>
    <DetailDrawer open={open} onClose={() => setOpen(false)} title={t("home.weekly.title")}
      footer={data?.can_print && <Button disabled={printing} onClick={() => void print()}>{t("home.weekly.print")}</Button>}>
      {review.isFetching ? <p role="status">{t("home.weekly.loading")}</p>
        : review.isError ? <p role="status">{t("home.weekly.unavailable")} <Button variant="ghost" onClick={() => void review.refetch()}>{t("state.retry")}</Button></p>
        : data ? <><WeeklyContent review={data}/>{!data.can_print && <p>{t("home.weekly.denied")}</p>}
          {printError && <p role="status">{t("home.weekly.printUnavailable")}</p>}</>
        : review.data ? <p>{t(review.data.state === "denied" ? "state.denied.title" : "home.weekly.select_domain")}</p> : null}
    </DetailDrawer>
    {open && sheet && createPortal(<section className="sli-ds-print-sheet sli-weekly-review__print" aria-hidden="true">
      <h1>{t("home.weekly.title")}</h1>
      <WeeklyContent review={sheet}/>
    </section>, document.body)}
  </div>;
}

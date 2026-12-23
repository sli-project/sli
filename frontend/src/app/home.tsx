import { replicationFact } from "./report-v2/replicationFact";
import { templateValue } from "../plugins/ad/gpo-settings";
import { useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import type { HomeChange, HomeCheckReport, HomePeriod, HomeWeakSpot } from "../api/home-period";
import { Button, DataTable, Panel, type TableColumn } from "../design-system";
import { en } from "../i18n/en";
import { getLocale, plural, t, type MessageKey } from "../i18n";
import { formatDateTime } from "../shared/date-time";
import { EMPTY_VALUE, formatNumber } from "../shared/format";
import { directoryField, directoryOperation } from "./directory-change";
import { useEffectiveAccess } from "./App";
import { useAccessRequest } from "./access-request-state";
import { firstAdAgentHref } from "./first-ad-source";
import { adStateSearch, type AdCounts } from "./sidebar-counts";
import { reportHref } from "./report-v2/state";
import "./home.css";

function link(href: string | null | undefined, label: ReactNode) {
  return href ? <a href={href} onClick={(event) => event.stopPropagation()}>{label}</a> : label;
}

function LoadError({ message, retry, fetching }: { message: string; retry: () => void; fetching: boolean }) {
  return <div>
    <p className="sli-ds-home-load-error" role="alert">{message}</p>
    <Button disabled={fetching} onClick={retry}>{t("state.retry")}</Button>
  </div>;
}

function eventFact(id: number) {
  switch (id) {
    case 4624: return t("home.event.4624");
    case 4625: return t("home.event.4625");
    default: {
      const key = `reports.v2.security.events.chains.actions.${id}` as MessageKey;
      return Object.hasOwn(en, key) ? t(key) : t("home.event.source", { id });
    }
  }
}

function adQuantity(unit: "characters" | "passwords" | "attempts" | "days" | "minutes", count: number) {
  const form = plural(count, { one: "one", few: "few", many: "many", other: "many" });
  return t(`reports.ad.state.${unit}.${form}` as MessageKey, { count: formatNumber(count) });
}

function formatDuration(raw: string, field?: string): string | null {
  const match = /^(?:(\d+)\.)?(\d{2}):(\d{2}):(\d{2})$/.exec(raw.trim());
  if (!match) return null;
  const minutes = Number(match[1] ?? 0) * 1440 + Number(match[2]) * 60 + Number(match[3]) + Number(match[4]) / 60;
  if (minutes === 0 && (field === "password.maximum_age" || field === "password_max_age")) return t("reports.ad.state.never_expires");
  if (minutes === 0 && (field === "password.lockout_duration" || field === "lockout_duration")) return t("reports.ad.state.manual_unlock");
  if (minutes === 0) return t("reports.ad.state.disabled");
  return minutes % 1440 === 0 ? adQuantity("days", minutes / 1440) : adQuantity("minutes", minutes);
}

function formatPolicyValue(raw: string | null | undefined, field?: string): string | null {
  if (raw == null) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const duration = formatDuration(trimmed, field);
  if (duration) return duration;
  if (/^\d+$/.test(trimmed)) {
    const count = Number(trimmed);
    switch (field) {
      case "password.minimum_length": case "password_min_length": return adQuantity("characters", count);
      case "password.history_length": case "password_history_length": return count === 0 ? t("reports.ad.state.disabled") : adQuantity("passwords", count);
      case "password.lockout_threshold": case "lockout_threshold": return count === 0 ? t("reports.ad.state.disabled") : adQuantity("attempts", count);
      case "password.properties": return t(count % 2 === 1 ? "reports.ad.state.enabled" : "reports.ad.state.disabled");
    }
  }
  return trimmed;
}

function diagnosticResult(item: Pick<HomeWeakSpot, "id" | "actual" | "report">, zone: string) {
  const actual = item.actual?.trim();
  if (!actual) return item.actual;
  switch (actual.toLowerCase()) {
    case "failed": return t("reports.values.failed");
    case "passed": return t("reports.values.passed");
  }
  const control = item.id.split(":").at(-1);
  if (item.report === "ad.infrastructure" && control === "replication.pair") {
    // Only failed pairs reach Home. A timestamp here is their last success.
    return replicationFact(/^\d{4}-\d{2}-\d{2}T/.test(actual) ? "since" : actual, actual, actual, zone);
  }
  const formatted = formatPolicyValue(actual, control);
  if (formatted !== actual) return formatted;
  if (actual === "0" && item.report === "ad.infrastructure") return t("reports.ad.state.disabled");
  return actual;
}

function WeakSpots({ data, zone, fetching, retry }: {
  data: NonNullable<HomePeriod["weak_spots"]>; zone: string; fetching: boolean; retry: () => void;
}) {
  const [expanded, setExpanded] = useState(true);
  if (!data.items.length && !data.failed.length) return null;
  const title = t("home.weakSpots");
  const shown = Math.min(5, data.items.length);
  const total = data.failed.length === 0 && typeof data.total === "number" && Number.isSafeInteger(data.total) && data.total >= data.items.length
    ? data.total : null;
  const sources = new Map<HomeCheckReport, string>();
  for (const { report, href } of data.items) {
    const path = `/app/report/${report}`;
    if (report === "ad.infrastructure" || sources.has(report) || !href?.startsWith(`${path}?`)) continue;
    const params = new URLSearchParams(href.slice(path.length));
    const domain = params.get("domain_id") ?? params.get("domain");
    if (domain) sources.set(report, `${path}?${new URLSearchParams({ domain })}`);
  }
  const columns: TableColumn<HomeWeakSpot>[] = [
    { key: "name", width: "27%", label: t("home.object"), wrap: true, render: ({ name, href }) => name ? link(href, name) : EMPTY_VALUE },
    { key: "label", width: "34%", label: t("home.fact"), wrap: true, render: (item) => {
      const name = item.label_key ? t(item.label_key) : item.label;
      return <><span data-check-fail aria-hidden="true">✕</span>{[name, diagnosticResult(item, zone)].filter(Boolean).join(": ") || EMPTY_VALUE}</>;
    } },
    { key: "expected", width: "24%", label: t("home.expected"), wrap: true },
    { key: "actual", width: "15%", label: t("home.observed"), render: (item) => formatDateTime(item.at, zone, { withYear: false }) },

  ];
  return <div data-home-block="weakSpots"><Panel title={title} action={<>
    <Button variant="ghost" aria-expanded={expanded} aria-label={t(expanded ? "home.collapsePanel" : "home.expandPanel", { title })}
      icon={expanded ? "chevron-down" : "chevron-right"} onClick={() => setExpanded(!expanded)}/>
    <span data-context-count>{total !== null && total > shown
      ? t("home.context.previewCount", { shown: formatNumber(shown), total: formatNumber(total) }) : formatNumber(shown)}</span>
    {data.href && link(data.href, t("home.adState"))}
  </>}>
    {expanded && sources.size > 0 && <p className="sli-home-context__description">
      {[...sources].map(([report, href]) => <span key={report} className="sli-home-context__source">
        {link(href, t(`home.checkScreen.${report}`))}
      </span>)}
    </p>}
    {expanded && data.items.length > 0 && <DataTable caption={title} columns={columns} showEmptyColumns rows={data.items.slice(0, 5)} rowKey={({ id }) => id}
      density="compact" stickyHeader={false} showFooter={false}/>}
    {data.failed.length > 0 && <LoadError message={t("home.loadFailed.checkScreens", {
      screens: data.failed.map((report) => t(`home.checkScreen.${report}`)).join(", "),
    })} fetching={fetching} retry={retry}/>}
  </Panel></div>;
}

const passwordLabels: Record<string, MessageKey> = {
  password_min_length: "home.password.length", password_history_length: "home.password.history",
  password_min_age: "home.password.minAge", password_max_age: "home.password.maxAge",
  lockout_threshold: "home.password.lockout", lockout_duration: "home.password.lockoutDuration",
  lockout_observation_window: "home.password.lockoutWindow",
};

function changeFact(row: HomeChange) {
  const diff = (before?: string | null, after?: string | null) => <>
    <span data-before>{before ?? EMPTY_VALUE}</span> → <span data-after>{after ?? EMPTY_VALUE}</span>
  </>;
  if ("event_id" in row) {
    const values = row.before && row.after ? diff(row.before, row.after) : row.value ?? row.after ?? row.before;
    const field = directoryField(row.attribute ?? "", row.attribute_key ?? "");
    const operation = directoryOperation(row.operation ?? "", row.permissions);
    return <>{eventFact(row.event_id)}{field && <> · {field}</>}{operation && <> · {operation}</>}{values && <> · {values}</>}</>;
  }
  if (row.kind === "password") {
    const label = passwordLabels[row.field];
    return <>{label && <>{t(label)} · </>}{diff(formatPolicyValue(row.before, row.field), formatPolicyValue(row.after, row.field))}</>;
  }
  const operation = row.operation === "object_added" ? t("home.gpo.added") : row.operation === "object_removed" ? t("home.gpo.removed") : t("home.gpo.changed");
  return <>{row.label && <>{row.label} · </>}{row.before !== null || row.after !== null ? diff(row.before && templateValue(row.before), row.after && templateValue(row.after)) : operation}</>;
}

function Changes({ data, zone, pending, fetching, retry }: {
  data: HomePeriod["changes"]; zone: string; pending: boolean; fetching: boolean; retry: () => void;
}) {
  const [expanded, setExpanded] = useState(true);
  const title = t("home.changes");
  const items = data?.items ?? [];
  const shown = Math.min(6, items.length);
  const total = data?.total ?? (data && (items.length > 0 || !data.state || data.state === "available") ? items.length : null);
  const count = total !== null && total >= items.length && total > shown
    ? t("home.context.previewCount", { shown: formatNumber(shown), total: formatNumber(total) })
    : total === null ? EMPTY_VALUE : formatNumber(shown);
  const empty = pending ? "state.loading" : data?.state === "not_collected" ? "home.state.not_collected"
    : data?.state === "unavailable" ? "home.changes.unavailable" : "home.changes.empty";
  const status = !data && !pending
    ? <LoadError message={t("home.loadFailed.changes")} fetching={fetching} retry={retry}/>
    : <span role="status">{t(empty)}</span>;
  return <div data-home-block="changes"><Panel title={title}
    action={<>
      <Button variant="ghost" aria-expanded={expanded} aria-label={t(expanded ? "home.collapsePanel" : "home.expandPanel", { title })}
        icon={expanded ? "chevron-down" : "chevron-right"} onClick={() => setExpanded(!expanded)}/>
      <span data-context-count>{count}</span>
      {data?.href && link(data.href, t("home.domainChanges"))}
    </>}>
    {expanded && <DataTable caption={title} showEmptyColumns rows={items.slice(0, 6)} rowKey={(row) => String(items.indexOf(row))}
      emptyContent={<div data-context-empty>{status}</div>}
      density="compact" stickyHeader={false} showFooter={false} columns={[
        { key: "at", label: t("home.time"), width: "17%", render: (row) => formatDateTime(row.at, zone, { withYear: false }) },
        { key: "change", label: t("home.change"), width: "60%", wrap: true, render: (row) => {
          const name = row.name ?? ("kind" in row && row.kind === "password" ? t("home.password") : null);
          return <>{name && <><strong>{link(row.href, name)}</strong> · </>}{changeFact(row)}</>;
        } },
        { key: "initiator", label: t("home.initiator"), width: "23%", wrap: true, render: (row) => "event_id" in row
          ? row.initiator ?? EMPTY_VALUE
          : EMPTY_VALUE },
      ]}/>}
  </Panel></div>;
}

export function useHomeContext(params: URLSearchParams | null, enabled: boolean) {
  const access = useEffectiveAccess();
  // The queue definition can arrive before the shell resolves the initial access key.
  const waitingForAccess = useAccessRequest()?.isFetching && !access;
  const context = useQuery({
    queryKey: ["home", "context", getLocale(), access, params?.toString()],
    queryFn: () => api.homePeriod(params!),
    staleTime: 30_000, retry: false, enabled: enabled && params !== null && !waitingForAccess,
  });
  const canRegister = enabled && !access?.preview
    && (access?.platform_owner || access?.capabilities.includes("access.manage"));
  const setup = useQuery({
    queryKey: ["setup-status"], queryFn: api.setupStatus, retry: false, enabled: Boolean(canRegister),
    refetchInterval: (query) => query.state.data?.agent_collection?.has_domain_controller_agent === true ? false : 30_000,
  });
  const needsController = canRegister && setup.data?.agent_collection?.has_domain_controller_agent === false;
  return {
    context,
    onboarding: needsController && <p>{t("systemStatus.step.agent")} → <a href={firstAdAgentHref}>{t("agents.addComputer")}</a></p>,
    refresh: () => {
      if (params !== null && !waitingForAccess) void context.refetch();
      if (canRegister) void setup.refetch();
    },
  };
}

export function SinceLastLogin({ delta, ad }: { delta: HomePeriod["since_previous_login"]; ad?: AdCounts }) {
  if (!delta && !ad) return null;
  return <>
    <span aria-hidden="true" className="sli-ds-header-divider"/>
    <span className="sli-ds-since-login">
      {delta && <>
        {t("home.sincePreviousLogin")} {link(delta.new_href, t("home.sincePreviousLogin.new", { count: formatNumber(delta.new_count) }))}
        {link(delta.closed_href, t("home.sincePreviousLogin.closed", { count: formatNumber(delta.closed_count) }))}
      </>}
      {ad && <>
        <span>{t("home.adSettings")}</span>
        {link(reportHref("ad.infrastructure", adStateSearch(String(ad.domain), ad.failed)),
          t("home.adFailed", { failed: formatNumber(ad.failed), total: formatNumber(ad.total) }))}
      </>}
    </span>
  </>;
}

export function HomeContextTables({ data, zone, pending, fetching, retry }: {
  data: Pick<HomePeriod, "weak_spots" | "changes">; zone: string; pending: boolean; fetching: boolean; retry: () => void;
}) {
  return <div data-problems-context>
    {data.weak_spots ? <WeakSpots data={data.weak_spots} zone={zone} fetching={fetching} retry={retry}/>
      : !pending && <LoadError message={t("home.loadFailed.weakSpots")} fetching={fetching} retry={retry}/>}
    <Changes data={data.changes} zone={zone} pending={pending} fetching={fetching} retry={retry}/>
  </div>;
}

import { useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import type { HomeChange, HomePeriod, HomeWeakSpot } from "../api/home-period";
import { Button, DataTable, Panel, type TableColumn } from "../design-system";
import { en } from "../i18n/en";
import { getLocale, plural, t, type MessageKey } from "../i18n";
import { formatDateTime } from "../shared/date-time";
import { EMPTY_VALUE, formatNumber } from "../shared/format";
import { useEffectiveAccess } from "./App";
import { firstAdAgentHref } from "./first-ad-source";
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

function MoreRows({ items, total, href }: { items: number; total?: number; href?: string | null }) {
  const more = (total ?? items) - 8;
  return more > 0 && href ? <div data-context-more>{link(href, t("home.more", { count: formatNumber(more) }))}</div> : null;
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

function diagnosticResult(item: Pick<HomeWeakSpot, "id" | "actual" | "report">) {
  const actual = item.actual?.trim();
  if (!actual) return item.actual;
  switch (actual.toLowerCase()) {
    case "failed": return t("reports.values.failed");
    case "passed": return t("reports.values.passed");
  }
  const control = item.id.split(":").at(-1);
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
  const columns: TableColumn<HomeWeakSpot>[] = [
    { key: "name", label: t("home.object"), wrap: true, render: ({ name, href }) => name ? link(href, name) : EMPTY_VALUE },
    { key: "label", label: t("home.fact"), wrap: true, render: ({ label, label_key }) => label_key ? t(label_key) : label },
    { key: "expected", label: t("home.expected"), wrap: true },
    { key: "actual", label: t("home.observed"), wrap: true, render: (item) =>
      [diagnosticResult(item), item.at ? formatDateTime(item.at, zone, { withYear: false }) : null].filter(Boolean).join(" · ") || EMPTY_VALUE },

  ];
  return <div data-home-block="weakSpots"><Panel title={title} action={<>
    <Button variant="ghost" aria-expanded={expanded} aria-label={t(expanded ? "home.collapsePanel" : "home.expandPanel", { title })}
      icon={expanded ? "chevron-down" : "chevron-right"} onClick={() => setExpanded(!expanded)}/>
    {data.href && link(data.href, t("home.adState"))}
  </>}>
    {expanded && data.items.length > 0 && <DataTable caption={title} columns={columns} rows={data.items.slice(0, 8)} rowKey={({ id }) => id}
      density="compact" stickyHeader={false} showFooter={false}/>}
    {expanded && <MoreRows items={data.items.length} total={data.total} href={data.href}/>}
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
  if ("event_id" in row) {
    const values = row.before && row.after ? `${row.before} → ${row.after}` : row.value ?? row.after ?? row.before;
    return [eventFact(row.event_id), values].filter(Boolean).join(" · ");
  }
  if (row.kind === "password") {
    const label = passwordLabels[row.field] ? t(passwordLabels[row.field]) : null;
    const before = formatPolicyValue(row.before, row.field) ?? EMPTY_VALUE;
    const after = formatPolicyValue(row.after, row.field) ?? EMPTY_VALUE;
    return [label, `${before} → ${after}`].filter(Boolean).join(" · ");
  }
  const operation = row.operation === "object_added" ? t("home.gpo.added") : row.operation === "object_removed" ? t("home.gpo.removed") : t("home.gpo.changed");
  return [row.label, row.before !== null || row.after !== null ? `${row.before ?? EMPTY_VALUE} → ${row.after ?? EMPTY_VALUE}` : operation].filter(Boolean).join(" · ");
}

function Changes({ data, zone }: { data: NonNullable<HomePeriod["changes"]>; zone: string }) {
  const [expanded, setExpanded] = useState(true);
  if (!data.items.length) return null;
  const title = t("home.changes");
  return <div data-home-block="changes"><Panel title={title}
    action={<>
      <Button variant="ghost" aria-expanded={expanded} aria-label={t(expanded ? "home.collapsePanel" : "home.expandPanel", { title })}
        icon={expanded ? "chevron-down" : "chevron-right"} onClick={() => setExpanded(!expanded)}/>
      {data.href && link(data.href, t("home.domainChanges"))}
    </>}>
    {expanded && <DataTable caption={title} rows={data.items.slice(0, 8)} rowKey={(row) => String(data.items.indexOf(row))}
      density="compact" stickyHeader={false} showFooter={false} columns={[
        { key: "at", label: t("home.time"), width: "9rem", render: (row) => formatDateTime(row.at, zone, { withYear: false }) },
        { key: "change", label: t("home.change"), wrap: true, render: (row) => {
          const name = row.name ?? ("kind" in row && row.kind === "password" ? t("home.password") : null);
          return <>{name && <>{link(row.href, name)} · </>}{changeFact(row)}</>;
        } },
        { key: "initiator", label: t("home.initiator"), width: "14rem", wrap: true, render: (row) => "event_id" in row
          ? row.initiator ?? EMPTY_VALUE
          : EMPTY_VALUE },
      ]}/>}
    {expanded && <MoreRows items={data.items.length} total={data.total} href={data.href}/>}
  </Panel></div>;
}

export function useHomeContext(params: URLSearchParams | null, enabled: boolean) {
  const access = useEffectiveAccess();
  const context = useQuery({
    queryKey: ["home", "context", getLocale(), access, params?.toString()],
    queryFn: () => api.homePeriod(params!),
    staleTime: 30_000, retry: false, enabled: enabled && params !== null,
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
      if (params !== null) void context.refetch();
      if (canRegister) void setup.refetch();
    },
  };
}

export function SinceLastLogin({ delta }: { delta: HomePeriod["since_previous_login"] }) {
  if (!delta) return null;
  return <span className="sli-ds-since-login">
    {t("home.sincePreviousLogin")} {link(delta.new_href, t("home.sincePreviousLogin.new", { count: formatNumber(delta.new_count) }))}
    {link(delta.closed_href, t("home.sincePreviousLogin.closed", { count: formatNumber(delta.closed_count) }))}
  </span>;
}

export function HomeContextTables({ data, zone, fetching, retry }: {
  data: Pick<HomePeriod, "weak_spots" | "changes">; zone: string; fetching: boolean; retry: () => void;
}) {
  return <div data-problems-context>
    {data.weak_spots ? <WeakSpots data={data.weak_spots} zone={zone} fetching={fetching} retry={retry}/>
      : <LoadError message={t("home.loadFailed.weakSpots")} fetching={fetching} retry={retry}/>}
    {data.changes ? <Changes data={data.changes} zone={zone}/>
      : <LoadError message={t("home.loadFailed.changes")} fetching={fetching} retry={retry}/>}
  </div>;
}

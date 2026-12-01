import { useEffect, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { useLocation, useNavigate } from "@tanstack/react-router";
import { api } from "../api/client";
import type { HomeChange, HomePeriod, HomeProblem, HomeWeakSpot } from "../api/home-period";
import { Button, DataTable, FilterChips, PageHeader, Pager, Panel, Select, SeverityBadge, StateView, type PeriodValue, type TableColumn } from "../design-system";
import { en } from "../i18n/en";
import { getLocale, t, type MessageKey } from "../i18n";
import { browserTimeZone, formatDateTime } from "../shared/date-time";
import { EMPTY_VALUE, formatNumber } from "../shared/format";
import { useAccessStatus, useEffectiveAccess, useTimeZone } from "./App";
import { firstAdAgentHref } from "./first-ad-source";
import { homeOccurrences } from "./home-view";
import { passwordAttackDetails } from "./password-attack-facts";
import { defaultWorkspacePeriod, useWorkspacePeriod, workspacePeriodPresets } from "./workspace-period";
import "./home.css";


function clock(value: string | null, zone: string) {
  return formatDateTime(value, zone, { timeOnly: true });
}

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

const queueViews = ["all", "unassigned", "in_work"] as const;
type QueueView = typeof queueViews[number];
const sizes = [25, 50, 100, 200];

function problemFact(row: HomeProblem) {
  const details = row.attack && passwordAttackDetails(row.attack, row.first_at, row.at, {
    omitUnknown: true, showSignInPresence: true,
  });
  const repeatIsAttemptCount = row.repeats_href && row.attack?.event_count != null && row.occurrence_count === row.attack.event_count;
  const facts = [
    row.attack?.addresses?.slice(0, 2).join(", "),
    details?.addressCount,
    repeatIsAttemptCount ? link(row.repeats_href, details?.attemptCount) : details?.attemptCount,
    details?.duration,
    details?.signIns,
    row.repeats_href && !repeatIsAttemptCount ? link(row.repeats_href, homeOccurrences(row.occurrence_count)) : undefined,
  ];
  return <>
    {row.fact ? link(row.href, row.fact) : EMPTY_VALUE}
    {facts.filter(Boolean).map((fact, index) => <span key={index}> · {fact}</span>)}
  </>;
}

function Problems({ data, zone, showAssignment, queue, limit, page, fetching, changeQueue }: {
  data: NonNullable<HomePeriod["problems"]>;
  zone: string;
  showAssignment: boolean;
  queue: QueueView;
  limit: number;
  page: number;
  fetching: boolean;
  changeQueue: (queue: QueueView, limit: number, page: number) => void;
}) {
  const [expanded, setExpanded] = useState<string | null>(null);
  const title = t("home.problems");
  const columns: TableColumn<HomeProblem>[] = [
    { key: "severity", label: t("home.severity"), width: "9rem", render: ({ severity }) =>
      <SeverityBadge severity={severity} label={t(`home.severity.${severity}`)}/> },
    { key: "name", label: t("home.object"), width: "16%", wrap: true,
      render: (row) => row.name ? link(row.object_href ?? row.href, row.name) : EMPTY_VALUE },
    { key: "fact", label: t("home.fact"), wrap: true, render: problemFact },
    { key: "at", label: t("home.lastSeen"), width: "10rem",
      render: ({ at }) => at ? <time dateTime={at}>{formatDateTime(at, zone, { withYear: false, seconds: true })}</time> : EMPTY_VALUE },
    { key: "status", label: t("problems.queue.status"), width: "calc(var(--sli-space-10) * 3)", render: ({ status }) =>
      t(status === "active" || status === "review" ? "problems.queue.state.active" : "problems.queue.state.new") },
  ];
  if (showAssignment && data.unassigned_count !== null) columns.push({
    key: "assignee", label: t("home.assignee"), width: "9rem", wrap: true,
    render: (row) => row.assignee_state === "mixed" ? t("home.assignee.mixed") : row.assignee ?? EMPTY_VALUE,
  });
  if (!data.href) return <div data-home-block="problems"><Panel title={title}>
    <p className="sli-ds-home-load-error" role="status">{t("state.denied.title")}</p>
  </Panel></div>;
  const counts = { all: data.open_count, unassigned: data.unassigned_count, in_work: data.in_work_count };
  const selectedCount = counts[queue];
  return <div data-home-block="problems">
    <Panel title={title} action={<>
      <FilterChips label={title} value={queue}
        items={queueViews.filter((key) => key !== "unassigned" || (showAssignment && counts.unassigned !== null)).map((key) => ({
          key, label: t(`home.queueView.${key}`), count: counts[key] == null ? undefined : formatNumber(counts[key]),
        }))}
        onChange={(key) => changeQueue(queueViews.find((view) => view === key) ?? "all", limit, 1)}/>
      <span>{t("problems.queue.groupUnit")}</span>
      <span data-home-panel-action>{link(data.href, t("home.openQueue"))}</span>
    </>}>
      <DataTable caption={title} columns={columns} rows={data.items} rowKey={(row) => String(row.id)}
        density="compact" showFooter={false} selectedKey={expanded}
        emptyContent={t("home.queue.empty")}
        canActivateRow={(row) => row.observations.length > 0}
        onRowClick={(row) => setExpanded((current) => current === String(row.id) ? null : String(row.id))}
        renderExpandedRow={(row) => <div className="sli-ds-home-observations">
          {row.observations.length > 0 && <DataTable caption={row.observations_are_sample
            ? t("home.observations.sample", { count: formatNumber(row.observations.length) }) : t("home.observations")} columns={[
            { key: "at", label: t("home.time"), render: (item) => formatDateTime(item.at, zone, { withYear: false }) },
            { key: "event_id", label: t("home.fact"), wrap: true, render: (item) => link(item.href, eventFact(item.event_id)) },
            { key: "source", label: t("home.source"), wrap: true },
          ]} rows={row.observations} rowKey={(item) => `${item.at}:${item.event_id}:${item.href ?? item.source}`}
            stickyHeader={false} showFooter={false}/>}
          <div className="sli-ds-home-links">
            {row.object_href && link(row.object_href, t("home.openObject"))}
            {link(row.href, t("home.openProblem"))}
          </div>
        </div>}/>
      <Pager pageSize={{ value: limit, options: sizes, onChange: (size) => changeQueue(queue, size, 1) }}
        label={t("table.page", { page, total: selectedCount == null ? EMPTY_VALUE : Math.max(1, Math.ceil(selectedCount / limit)) })}
        busy={fetching}
        onPrevious={page > 1 ? () => changeQueue(queue, limit, page - 1) : undefined}
        onNext={data.has_more ?? (selectedCount != null && page * limit < selectedCount) ? () => changeQueue(queue, limit, page + 1) : undefined}/>
    </Panel>
  </div>;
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
    { key: "actual", label: t("home.observed"), wrap: true },
    { key: "at", label: t("home.snapshotTime"), render: ({ at }) => formatDateTime(at, zone, { withYear: false }) },
  ];
  return <div data-home-block="weakSpots"><Panel title={title} action={<Button variant="ghost" aria-expanded={expanded}
    aria-label={t(expanded ? "home.collapsePanel" : "home.expandPanel", { title })}
    onClick={() => setExpanded(!expanded)}>{expanded ? "−" : "+"}</Button>}>
    {expanded && data.items.length > 0 && <DataTable caption={title} columns={columns} rows={data.items} rowKey={({ id }) => id}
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
  if ("event_id" in row) {
    const values = row.before && row.after ? `${row.before} → ${row.after}` : row.value ?? row.after ?? row.before;
    return [eventFact(row.event_id), values].filter(Boolean).join(" · ");
  }
  if (row.kind === "password") {
    const label = passwordLabels[row.field] ? t(passwordLabels[row.field]) : null;
    return [label, `${row.before ?? EMPTY_VALUE} → ${row.after ?? EMPTY_VALUE}`].filter(Boolean).join(" · ");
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
      {data.href && <span data-home-panel-action>{link(data.href, t("home.domainChanges"))}</span>}
      <Button variant="ghost" aria-expanded={expanded} aria-label={t(expanded ? "home.collapsePanel" : "home.expandPanel", { title })}
        onClick={() => setExpanded(!expanded)}>{expanded ? "−" : "+"}</Button>
    </>}>
    {expanded && <DataTable caption={title} rows={data.items} rowKey={(row) => String(data.items.indexOf(row))}
      density="compact" stickyHeader={false} showFooter={false} columns={[
        { key: "at", label: t("home.time"), width: "9rem", render: (row) => formatDateTime(row.at, zone, { withYear: false }) },
        { key: "change", label: t("home.change"), wrap: true, render: (row) => {
          const name = row.name ?? ("kind" in row && row.kind === "password" ? t("home.password") : null);
          return <>{name && <>{link(row.href, name)} · </>}{changeFact(row)}</>;
        } },
        { key: "initiator", label: t("home.initiator"), width: "14rem", wrap: true, render: (row) => "event_id" in row
          ? row.initiator ?? EMPTY_VALUE
          : row.before_at ? `${formatDateTime(row.before_at, zone, { withYear: false })} → ${formatDateTime(row.at, zone, { withYear: false })}`
          : t("home.snapshotComparison") },
      ]}/>}
  </Panel></div>;
}

function HomeComposition({ data, context, zone, fetching, retry, contextRetry, queue, limit, page, changeQueue }: {
  data: HomePeriod; zone: string; fetching: boolean; retry: () => void;
  context: Pick<HomePeriod, "weak_spots" | "changes"> | null; contextRetry: () => void;
  queue: QueueView; limit: number; page: number; changeQueue: (queue: QueueView, limit: number, page: number) => void;
}) {
  const failure = (block: "problems" | "weakSpots" | "changes") => <div data-home-block={block}>
    <Panel title={t(`home.${block}`)}>
      <LoadError message={t(`home.loadFailed.${block}`)} fetching={fetching} retry={block === "problems" ? retry : contextRetry}/>
    </Panel>
  </div>;
  return <div className="sli-ds-report__views sli-ds-home-main" aria-busy={fetching}>
    {data.problems ? <Problems data={data.problems} zone={zone} queue={queue} limit={limit} page={page} fetching={fetching} changeQueue={changeQueue}
      showAssignment={(data.active_operator_count ?? 0) >= 2}/> : failure("problems")}
    {context && (context.weak_spots ? <WeakSpots data={context.weak_spots} zone={zone} fetching={fetching} retry={contextRetry}/> : failure("weakSpots"))}
    {context && (context.changes ? <Changes data={context.changes} zone={zone}/> : failure("changes"))}
  </div>;
}

export function HomePage() {
  const { timeZone } = useTimeZone();
  const access = useEffectiveAccess();
  const accessStatus = useAccessStatus();
  const { searchStr } = useLocation();
  const navigate = useNavigate();
  const workspace = useWorkspacePeriod();
  const [localPeriod, setLocalPeriod] = useState<PeriodValue>(defaultWorkspacePeriod);
  const period = workspace?.period ?? localPeriod;
  const setPeriod = workspace?.setPeriod ?? setLocalPeriod;
  const [priorSelection, setPriorSelection] = useState<PeriodValue | null>(null);
  const params = new URLSearchParams();
  const search = new URLSearchParams(searchStr);
  const domain = search.get("domain_id") ?? search.get("domain");
  const queue = queueViews.find((view) => view === search.get("queue")) ?? "all";
  const limit = sizes.find((size) => String(size) === search.get("limit")) ?? 50;
  const rawPage = Number(search.get("page"));
  const page = Number.isSafeInteger(rawPage) && rawPage > 0 ? rawPage : 1;
  const changeQueue = (queue: QueueView, limit: number, page: number) => {
    void navigate({ search: ((old: Record<string, unknown>) => ({ ...old, queue, limit, page })) as never });
  };
  if (domain) params.set("domain_id", domain);
  const actualZone = timeZone === "browser" ? browserTimeZone() : timeZone;
  params.set("tz", actualZone);
  params.set("period", period.preset);
  if (period.from && period.to) { params.set("from", period.from); params.set("to", period.to); }
  if (queue !== "all") params.set("queue", queue);
  params.set("limit", String(limit));
  if (page > 1) params.set("page", String(page));
  params.set("section", "queue");
  const scope = ["home", "v5", domain, period.preset, period.from, period.to, getLocale(), actualZone, access];
  const summary = useQuery({
    queryKey: [...scope, params.toString()],
    queryFn: () => api.homePeriod(params),
    placeholderData: (prior, query) => query?.queryKey.slice(0, -1).every((key, index) =>
      Object.is(key, scope[index])) ? prior : undefined,
    staleTime: 30_000, retry: false, enabled: accessStatus === "получены",
  });
  const data = summary.data;
  const contextParams = new URLSearchParams({ section: "context", tz: actualZone, period: "custom" });
  if (data) {
    contextParams.set("from", data.from);
    contextParams.set("to", data.to);
    if (data.domain_id != null) contextParams.set("domain_id", String(data.domain_id));
  }
  const contextual = useQuery({
    queryKey: ["home", "context", getLocale(), access, contextParams.toString()],
    queryFn: () => api.homePeriod(contextParams),
    staleTime: 30_000, retry: false,
    enabled: accessStatus === "получены" && data?.section === "queue" && !summary.isPlaceholderData,
  });
  const context = data?.section === "queue" ? contextual.data ?? (contextual.isError ? { weak_spots: null, changes: null } : null) : data ?? null;
  const contextRetry = data?.section === "queue" ? () => { void contextual.refetch(); } : () => { void summary.refetch(); };
  useEffect(() => {
    if (workspace && !domain && !search.has("scope") && data?.domain_id)
      void navigate({ replace: true, search: ((old: Record<string, unknown>) => ({ ...old, domain: data.domain_id })) as never });
  }, [workspace, domain, search, data?.domain_id, navigate]);
  const canRegister = accessStatus === "получены" && !access?.preview
    && (access?.platform_owner || access?.capabilities.includes("access.manage"));
  const setup = useQuery({ queryKey: ["setup-status"], queryFn: api.setupStatus, retry: false, enabled: Boolean(canRegister),
    refetchInterval: (query) => query.state.data?.agent_collection?.has_domain_controller_agent === true ? false : 30_000 });
  const needsController = canRegister && setup.isSuccess && setup.data.agent_collection?.has_domain_controller_agent === false;
  const onboarding = needsController && <p>{t("systemStatus.step.agent")} → <a href={firstAdAgentHref}>{t("agents.addComputer")}</a></p>;
  const retry = () => {
    void summary.refetch();
    if (data?.section === "queue" && period.preset === "custom") contextRetry();
    if (canRegister) void setup.refetch();
  };
  const togglePrevious = () => {
    if (priorSelection) {
      setPeriod(priorSelection);
      setPriorSelection(null);
    } else if (data) {
      const start = Date.parse(data.from);
      setPriorSelection(period);
      setPeriod({ preset: "custom", from: new Date(start - (Date.parse(data.to) - start)).toISOString(), to: new Date(start).toISOString() });
    }
  };
  const actions = <>
    {data?.domains.length ? <Select label={t("home.domain")} value={data.domain_id ?? undefined}
      options={data.domains.map(({ id, name }) => ({ value: id, label: name }))} onChange={(value) => {
        if (!value) return;
        void navigate({ search: ((old: Record<string, unknown>) => ({ ...old, domain: Number(value), domain_id: undefined, scope: undefined, page: undefined })) as never });
      }}/> : null}
    <Button aria-pressed={priorSelection !== null} disabled={!data && !priorSelection} onClick={togglePrevious}>{t("home.period.previous")}</Button>
    {data ? <span>{formatDateTime(data.from, actualZone, { withYear: false })} → {formatDateTime(data.to, actualZone, { withYear: false })}</span> : null}
    {data ? <span data-home-updated>{t("home.updated", { time: clock(data.updated_at, actualZone) })}</span> : null}
    <Button disabled={accessStatus !== "получены" || summary.isFetching} onClick={retry}>{t("home.refresh")}</Button>
  </>;
  if (needsController && data?.domains.length === 0 && !data.problems && !data.weak_spots && !data.changes) return <section className="sli-ds-report sli-ds-home">
    <PageHeader title={t("home.title")}/>
    {onboarding}
  </section>;
  const delta = data?.section === "queue" ? contextual.data?.since_previous_login : data?.since_previous_login;
  return <section className="sli-ds-report sli-ds-home">
    <PageHeader title={t("home.title")} actions={actions} controls={{ period: {
      value: period, presets: workspacePeriodPresets, precision: "datetime-local", showPrevious: false,
      onChange: (next) => {
        if (next.preset === "custom" && (!next.from || !next.to)) return;
        setPeriod(next); setPriorSelection(null);
      },
    } }} meta={delta && <>
      {t("home.sincePreviousLogin")} {link(delta.new_href, t("home.sincePreviousLogin.new", { count: formatNumber(delta.new_count) }))}
      {" · "}{link(delta.closed_href, t("home.sincePreviousLogin.closed", { count: formatNumber(delta.closed_count) }))}
    </>}/>
    {onboarding}
    {accessStatus === "загружается" || summary.isLoading ? <StateView state="loading" compact skeleton="table"/> : null}
    {accessStatus === "отказ" ? <p role="alert">{t("home.loadFailed")}</p> : null}
    {accessStatus === "получены" && <>
      {summary.isError ? <LoadError message={t("home.loadFailed")} fetching={summary.isFetching} retry={retry}/> : null}
      {data ? <HomeComposition data={data} context={context} zone={actualZone} fetching={summary.isFetching} retry={retry} contextRetry={contextRetry}
        queue={queue} limit={limit} page={page} changeQueue={changeQueue}/> : null}
    </>}
  </section>;
}

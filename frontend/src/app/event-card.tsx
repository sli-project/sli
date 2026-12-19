import { EMPTY_VALUE } from "../shared/format";
import { useId, useMemo, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { useLocation, useParams } from "@tanstack/react-router";
import { api, type EventDetail, type EventItem, type EventRelations, type SemanticAction } from "../api/client";
import { Button, DataTable, FactList, PageHeader, StateView, TabList, TabPanel, Tabs, type TableColumn } from "../design-system";
import { eventClassificationLabel } from "../components/badges/Badges";
import { DateTime } from "../components/date-time/DateTime";
import { formatDateTime } from "../shared/date-time";
import { useTimeZone } from "./App";
import { logonFailureReason, eventEvidenceHref, отказЗапроса } from "./event-presentation";
import { investigationContext, investigationDisplayTimeZoneFromSearch, investigationRouterSearch, investigationSearch, navigationHrefWithReturnTo, safeInvestigationReturnTo, type InvestigationNavigationContext } from "./investigation-context";
import { statusLabel } from "./status-labels";
import { t } from "../i18n";
import { eventFacts, eventSemanticText } from "../i18n/event-metadata";
import { useLogonCards, earlierEventParams, EarlierJournalEvents } from "./report-v2/journal";

type Row = Record<string, unknown>;
type RelationItem = EventRelations["items"][number];

export function exactEventInvestigationSearch(item: Pick<EventItem, "event_db_id" | "time_created_utc">, query: string, timeZone: string, search = window.location.search): Record<string, string | number> {
  const sourceParameters = new URLSearchParams(search);
  let inherited: InvestigationNavigationContext = {};
  try { inherited = investigationContext(sourceParameters); } catch { /* the destination validates independently */ }
  const context = investigationSearch("", {
    ...inherited,
    q: query || undefined,
    scope: inherited.scope ?? "important",
    event_db_id: String(item.event_db_id),
    time_from: inherited.time_from,
    time_to: inherited.time_to,
    timezone: inherited.timezone ?? timeZone,
  });
  const routed = investigationRouterSearch(investigationContext(new URLSearchParams(context)));
  const returnValues = sourceParameters.getAll("return_to");
  const returnTo = returnValues.length === 1
    ? safeInvestigationReturnTo(returnValues[0], "")
    : "";
  if (returnTo) routed.return_to = returnTo;
  return routed;
}

/** Evidence membership alone does not establish a directed causal relation. */
type EventSemanticLookupState = "available" | "empty" | "schema_unavailable" | "unavailable" | "error";

export function eventSemanticLookupRequest(eventDbId: number, href: string): { error: string | null; queryKey: string; parameters: string | null } {
  try {
    const context = investigationContext(new URLSearchParams(new URL(href, "http://localhost").search));
    const parameters = new URLSearchParams({ event_db_id: String(eventDbId) });
    for (const key of ["time_from", "time_to", "timezone"] as const) {
      const value = context[key];
      if (value) parameters.set(key, value);
    }
    const serialized = parameters.toString();
    return { error: null, queryKey: serialized, parameters: serialized };
  } catch (error) {
    return {
      error: error instanceof Error ? error.message : "invalid_context",
      queryKey: "invalid-context",
      parameters: null,
    };
  }
}

export function eventSemanticLookupPresentation(states: { actions: EventSemanticLookupState; scenarios: EventSemanticLookupState }): "schema_unavailable" | "unavailable" | "error" | "no_results" | "available" {
  if (states.actions === "schema_unavailable" || states.scenarios === "schema_unavailable") return "schema_unavailable";
  if (states.actions === "unavailable" || states.scenarios === "unavailable") return "unavailable";
  if (states.actions === "error" || states.scenarios === "error") return "error";
  if (states.actions === "empty" && states.scenarios === "empty") return "no_results";
  return "available";
}

function actionStatusLabel(value: SemanticAction["status"]) {
  const labels: Record<SemanticAction["status"], string> = {
    observed: t("events.card.statusObserved"), partially_confirmed: t("events.card.statusPartiallyConfirmed"),
    state_confirmed: t("events.card.statusStateConfirmed"), multi_source_confirmed: t("events.card.statusMultiSourceConfirmed"),
    contradicted: t("events.card.statusContradicted"), superseded: t("events.card.statusSuperseded"), quarantined: t("events.card.statusQuarantined"),
  };
  return labels[value];
}

function Section({ id, title, children }: { id?: string; title: string; children: ReactNode }) {
  return <section id={id} className="sli-ds-report__views" aria-label={title}>
    <h2>{title}</h2>
    {children}
  </section>;
}

function EventSemanticLookup({ eventDbId, href }: { eventDbId: number; href: string }) {
  const [requested, setRequested] = useState(false);
  if (!requested) return <button type="button" className="sli-ds-button" onClick={() => setRequested(true)}>{t("events.card.semanticLoad")}</button>;
  return <EventSemanticLookupResult eventDbId={eventDbId} href={href}/>;
}

function EventSemanticLookupResult({ eventDbId, href }: { eventDbId: number; href: string }) {
  const request = useMemo(() => eventSemanticLookupRequest(eventDbId, href), [eventDbId, href]);
  const parameters = useMemo(() => new URLSearchParams(request.parameters ?? ""), [request.parameters]);
  const actions = useQuery({ queryKey: ["semantic-event-actions", request.queryKey], queryFn: () => api.semanticActions(parameters), enabled: !request.error });
  const scenarios = useQuery({ queryKey: ["semantic-event-scenarios", request.queryKey], queryFn: () => api.semanticScenarios(parameters), enabled: !request.error });
  const title = t("events.card.semanticTitle");
  if (!request.error && (actions.isLoading || scenarios.isLoading)) return <Section title={title}><StateView state="loading"/></Section>;
  const presentation = eventSemanticLookupPresentation({
    actions: actions.isError ? "error" : actions.data?.state ?? "error",
    scenarios: scenarios.isError ? "error" : scenarios.data?.state ?? "error",
  });
  if (request.error || presentation === "schema_unavailable" || presentation === "error") {
    return <Section title={title}><p role="status">{t("events.card.semanticError")}</p></Section>;
  }
  if (presentation === "unavailable") return <Section title={title}><p role="status">{t("events.card.semanticDenied")}</p></Section>;
  if (presentation === "no_results") return <p role="status">{t("events.card.semanticEmpty")}</p>;
  const rows: Row[] = [
    ...(actions.data?.items ?? []).map((action) => ({ key: `action:${action.canonical_action_id}`, kind: t("events.card.semanticActionKind"), status: actionStatusLabel(action.status) })),
    ...(scenarios.data?.items ?? []).map((scenario) => ({ key: `scenario:${scenario.scenario_id}`, kind: t("events.card.semanticScenarioKind"), status: statusLabel(scenario.status) })),
  ];
  return <Section title={title}>
    <DataTable<Row> caption={title} rows={rows} rowKey={(row) => String(row.key)}
      columns={[{ key: "kind", label: t("events.card.semanticColKind") }, { key: "status", label: t("events.card.semanticColStatus") }]}/>
  </Section>;
}

function RelationsSection({ query, search, format }: {
  query: { isLoading: boolean; isError: boolean; data?: EventRelations }; search: string; format: (value: string | null | undefined) => string;
}) {
  const relations = query.data?.items ?? [];
  const columns: TableColumn<RelationItem>[] = [
    { key: "relation_type", label: t("events.card.relationsColType"), render: (row) => (row.relation_origin === "stored" || row.relation_type === "explicit_event_link" ? t("events.card.relationsExplicitLink") : t("events.card.relationsComputedCorr")) },
    { key: "related_event_db_id", label: t("events.card.relationsColEvent"), render: (row) => {
      const href = eventEvidenceHref(row.related_event_db_id, search);
      return href ? <a href={href}>{t("reports.v2.events.journal.event_id")} {row.related_event_id || ""}</a> : EMPTY_VALUE;
    } },
    { key: "related_time_utc", label: t("events.card.relationsColTime"), render: (row) => format(row.related_time_utc) },
  ];
  let body: ReactNode;
  if (query.isLoading) body = <StateView state="loading"/>;
  else if (query.isError) body = <p role="status">{t("events.card.relationsUnavailable")}</p>;
  else if (!relations.length) body = <p role="status">{t("events.card.relationsEmpty")}</p>;
  else body = <DataTable<RelationItem> caption={t("events.card.relationsCaption")} columns={columns} rows={relations} rowKey={(row) => `${row.relation_type}-${row.related_event_db_id}`}/>;
  return <Section title={t("events.card.relationsTitle")}>{body}</Section>;
}

export function RawSections({ item, timeZone }: { item: EventDetail; timeZone: string }) {
  const expired = item.source_payload_state === "expired";
  const fieldsId = useId();
  const fieldsTitle = t(expired ? "events.card.retainedFactsTitle" : "events.card.rawFieldsTitle");
  const eventData = Object.entries((expired ? item.retained_facts : item.event_data) ?? {})
    .filter(([, value]) => value != null && (item.event_id === 4648 || item.event_id === 4104 || !["", "-", EMPTY_VALUE].includes(String(value).trim())))
    .map(([key, value]) => ({ key: key.slice(0, 256), value: (typeof value === "object" ? JSON.stringify(value) : String(value)).slice(0, item.event_id === 4104 && key === "ScriptBlockText" ? 1024 : 4096) }));
  const message = expired ? "" : item.message_text?.trim();
  return <>
    {message ? <Section title={t("events.card.rawMessageTitle")}>
      <pre className="sli-ds-pre">{message.slice(0, 16_384)}</pre>
    </Section> : null}
    {eventData.length ? <section className="sli-ds-report__views">
      <h2 id={fieldsId}>{fieldsTitle}</h2>
      <DataTable labelledBy={fieldsId} wrapCells="all" showFooter={false} rows={eventData} rowKey={(row) => row.key}
        columns={[{ key: "key", label: t("events.card.rawColField") }, { key: "value", label: t("events.card.rawColValue"),
          render: (row) => item.event_id === 4104 && row.key === "ScriptBlockText"
            ? <pre className="sli-ds-pre">{row.value}</pre> : row.value }]}/>
    </section> : null}
    {item.event_record_id != null || item.time_created_utc ? <Section title={t("events.card.rawTechTitle")}>
      <FactList facts={[
        ...(item.event_record_id != null ? [{ label: t("reports.v2.events.journal.record"), value: item.event_record_id }] : []),
        ...(item.time_created_utc ? [
          { label: t("events.card.rawTimeLocal"), value: <DateTime value={item.time_created_utc} timeZone={timeZone} showZone/> },
        ] : []),
      ]}/>
    </Section> : null}
  </>;
}

function displayFact(value: string | undefined | null) {
  return value && !/(?:^S-1-|^(?:CN|OU|DC)=|%%\d{4}|\\[uU][0-9a-f]{4}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|\d{4}-\d{2}-\d{2}T\d{2}:)/i.test(value)
    ? value.slice(0, 256) : "";
}

export function EventCardPage() {
  const { timeZone: globalTimeZone } = useTimeZone();
  const timeZone = investigationDisplayTimeZoneFromSearch(window.location.search, globalTimeZone).timeZone;
  const { eventId } = useParams({ from: "/events/$eventId" });
  const location = useLocation();
  const routeSearch = new URL(location.href, "http://localhost").search;
  const returnValues = new URLSearchParams(routeSearch).getAll("return_to");
  const rawReturnTo = returnValues.length === 1 ? returnValues[0] : "";
  const contextualReturnTo = safeInvestigationReturnTo(rawReturnTo, "");
  const returnTo = contextualReturnTo || "/app/report/events.journal";
  const journalSource = new URL(returnTo, "http://localhost");
  const fromJournal = Boolean(contextualReturnTo) && journalSource.pathname === "/app/report/events.journal";
  const event = useQuery({ queryKey: fromJournal ? ["event", eventId, "journal"] : ["event", eventId],
    queryFn: ({ signal }) => api.event(eventId, signal, fromJournal) });
  const cards = useLogonCards(eventId, String(event.data?.item?.event_id));
  const [view, setView] = useState("overview");
  const relations = useQuery({ queryKey: ["event-relations", eventId],
    queryFn: ({ signal }) => api.eventRelations(Number(eventId), signal),
    enabled: Boolean(event.data?.item && view === "related"), retry: false });
  const context = earlierEventParams(eventId, event.data?.item?.time_created_utc, journalSource.searchParams, timeZone);
  const earlier = useQuery({ queryKey: ["journal", "before", context?.toString()],
    queryFn: ({ signal }) => api.reportV2Data("events.journal", context!, signal), enabled: Boolean(context), retry: false });
  const format = (value: string | null | undefined) => formatDateTime(value, timeZone, { seconds: true });
  const crumbs = (label: string) => [{ label: t("events.card.crumbsEvents"), href: returnTo }, { label }];

  if (event.isLoading) {
    return <section className="sli-ds-report"><PageHeader title={t("events.card.pageTitle")} crumbs={crumbs(t("events.card.pageTitle"))}/><StateView state="loading"/></section>;
  }
  if (event.isError || !event.data) {
    const failure = отказЗапроса(event.error as { status?: number; code?: string } | null, t("events.presentation.entityRecord"));
    const denied = (event.error as { status?: number } | null)?.status === 403;
    return <section className="sli-ds-report"><PageHeader title={failure.title} crumbs={crumbs(t("events.card.pageTitle"))}/>
      <StateView state={denied ? "denied" : "unavailable"} detail={failure.detail} onRetry={failure.retry ? () => void event.refetch() : undefined}/>
      <p><a href={returnTo}>{t("events.card.backToEvents")}</a></p></section>;
  }

  const item = event.data.item;
  const semantic = item.semantics;
  const sourceFailure = item.source_payload_state === "expired" ? "events.card.recordExpired"
    : item.source_payload_state === "archive_unavailable" ? "events.card.recordUnavailable" : null;
  const fields = item.card_facts;
  const nativeAuth = item.channel === "Security" && item.provider_name === "Microsoft-Windows-Security-Auditing";
  const membership = nativeAuth && [4728, 4729, 4732, 4733, 4756, 4757].includes(item.event_id);
  const check = nativeAuth ? ({
    4624: "events.card.check4624", 4625: "events.card.check4625",
    4740: "events.card.check4740", 4776: "events.card.check4776",
  } as const)[item.event_id as 4624 | 4625 | 4740 | 4776] : undefined;
  const contextLink = context ? new URLSearchParams(context) : null;
  if (contextLink) {
    contextLink.delete("before");
    contextLink.delete("limit");
    contextLink.set("from", new Date(Date.parse(item.time_created_utc!) - 600_000).toISOString());
    contextLink.set("to", new Date(Date.parse(item.time_created_utc!) + 600_000).toISOString());
    contextLink.set("view", "all");
    contextLink.set("collapse", "off");
    contextLink.set("hide_open_problem_evidence", "off");
    contextLink.set("event_context", "1");
    if (fields?.computer) contextLink.set("computer", fields.computer);
  }
  const principal = (value?: string | null) => value === "SYSTEM" ? t("reports.v2.events.journal.service_account") : value;
  const logonType = fields?.logon_type;
  const knownLogonType = ([2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13] as const).find((type) => type === logonType);
  const typeKey = knownLogonType === undefined ? "" : t(`events.card.logon.${knownLogonType}`);
  const pairs: Array<[string, string | null | undefined]> = [
    [t("reports.v2.events.journal.account"), principal(fields?.account) || (check ? t("events.card.notRecorded") : "")],
    [t("reports.v2.events.journal.params.failure_reason.label"), nativeAuth
      ? logonFailureReason(item.event_id, item.event_data?.Status, item.event_data?.SubStatus) : ""],
    [t("reports.domain_changes.group"), displayFact(fields?.group)],
    [t("reports.v2.events.journal.initiator"), principal(fields?.initiator)],
    [t("reports.v2.events.journal.address"), fields?.address],
    [t("reports.v2.events.journal.workstation"), displayFact(fields?.workstation)],
    [t("reports.v2.events.journal.computer"), displayFact(fields?.computer ?? item.server)],
    [t("reports.v2.events.journal.logon_type"), typeKey || (logonType != null ? String(logonType) : "")],
    [t("reports.v2.events.journal.service_name"), displayFact(fields?.service)],
    ...(!check && semantic ? eventFacts(semantic).filter((_, index) => semantic.fact_label_codes?.[index] !== "facts.event").map(([label, value]): [string, string] => [label, displayFact(value)])
      .filter(([label, value]) => value && !factsLabelIsDuplicate(label)) : []),
  ];
  const facts = pairs.filter(([, value]) => Boolean(value)).map(([label, value]) => {
    const href = label === t("reports.v2.events.journal.account") && fields?.account ? cards.account
      : label === t("reports.v2.events.journal.workstation") ? cards.source : undefined;
    return { label, value: href ? <a href={href}>{value}</a> : value };
  });
  function factsLabelIsDuplicate(label: string) {
    return [t("events.presentation.factServer"), t("reports.v2.events.journal.account"),
      ...(fields?.group ? [t("reports.domain_changes.group")] : [])].includes(label);
  }
  const watchPriority = semantic?.watch_priority;
  if (watchPriority?.reason === "watch") facts.push({
    label: t("events.card.watchPriority"),
    value: `${eventClassificationLabel(watchPriority.base_severity)} → ${eventClassificationLabel(watchPriority.effective_severity)}`,
  });
  const problemId = item.journal_finding_id;
  const tabs = [{ key: "overview", label: t("events.card.tabOverview") },
    { key: "related", label: t("events.card.tabRelated") }, { key: "raw", label: t("events.card.tabRaw") }];
  const problemLink = problemId ? <a className="sli-ds-button" href={`/app/report/security.problems?id=${problemId}`}>
    {t("reports.v2.events.journal.problem_number", { id: problemId })}</a> : null;

  return <section className="sli-ds-report">
    <PageHeader
      title={item.event_id === 4104 && item.provider_name === "Microsoft-Windows-PowerShell"
        ? t("events.semantic.Microsoft-Windows-PowerShell/Operational:Microsoft-Windows-PowerShell:4104.title")
        : eventSemanticText(semantic?.title_code, semantic?.title ?? t("events.card.headerFallback"))}
      crumbs={crumbs(t("events.card.pageTitle"))}
      subtitle={`${t("reports.v2.events.journal.event_id")} ${item.event_id} · ${format(item.time_created_utc)}`}
      actions={<>
        {contextualReturnTo ? <a className="sli-ds-button" href={contextualReturnTo}>{t("investigations.case.return_to_source_report")}</a> : null}
        {problemLink}
        {contextLink ? <a className="sli-ds-button" data-variant="primary" href={`/app/report/events.journal?${contextLink}`}>
          {t("events.card.actionOpenContext")}</a> : null}
      </>}
    />
    <Tabs items={tabs} active={view} onChange={setView}>
      <TabList label={t("events.card.tabsAria")}/>
      {sourceFailure ? <p role="status">{t(sourceFailure, { id: item.event_id, time: format(item.time_created_utc) })}</p> : null}
      <TabPanel>{view === "overview" ? <>
        <Section title={t("events.card.overviewTitle")}><FactList facts={facts}/></Section>
        {check ? <Section title={t("events.card.checksTitle")}><p>{t(check)}</p></Section> : null}
        {earlier.data?.items.length ? <EarlierJournalEvents items={earlier.data.items} zone={timeZone}
          href={(id) => navigationHrefWithReturnTo(`/app/events/${id}`, returnTo)}/> : null}
        {!membership && (earlier.isError || earlier.data?.state === "error") ? <div role="alert">{t("reports.v2.events.journal.before_failed")}{" "}
          <Button onClick={() => void earlier.refetch()}>{t("state.retry")}</Button></div> : null}
      </> : view === "related" ? <>
        <RelationsSection query={relations} search={routeSearch} format={format}/>
        <EventSemanticLookup key={`${eventId}:${routeSearch}`} eventDbId={item.event_db_id} href={location.href}/>
      </> : <RawSections item={item} timeZone={timeZone}/>}</TabPanel>
    </Tabs>
  </section>;
}

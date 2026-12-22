import { LastWorkplace } from "../plugins/ad/ReportAdditions";
import { useState } from "react";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { api, ApiResponseError, type EntityWorkspaceDetail, type EntityWorkspaceEvent, type V4ObjectDetail } from "../api/client";
import { Button, DataTable, FactList, PageHeader, SeverityBadge, StateView, Tabs, TabList, TabPanel, periodBounds, type TableColumn } from "../design-system";
import { t } from "../i18n";
import { eventSemanticText } from "../i18n/event-metadata";
import { browserTimeZone, formatDateTime } from "../shared/date-time";
import { EMPTY_VALUE, formatNumber } from "../shared/format";
import { AccountWatch } from "./account-watch";
import { entityProfileValue, shortEntityProfile } from "./entity-profile";
import { groupMembershipRowsView, membershipTypeLabel } from "./entity-ad-relations";
import { eventEvidenceHref, exactNavigationId } from "./event-presentation";
import { withReturnTo } from "./report-v2/legacy";
import { objectTypeLabel } from "./report-labels";
import { ComputerFacts, computerLogonsLink } from "./report-v2/ComputersPanel";
import { EntityChangesLink, useEntityOpenProblems, useEntityReportAccess } from "../plugins/ad/EntityCardReports";
import { UserLogonActivity, useUserCardDetail, UserPrivileges, UserRawData } from "../plugins/ad/UserCard";
import { userActivitySource, userDeviations, userDisplayText, userObjects, userText } from "../plugins/ad/UserChecks";

type AttentionRow = { id: string; title: string; severity: unknown; time: string | null; href?: string; repeats?: number };
const ranks = ["critical", "high", "medium", "low"];
const rank = (value: unknown) => typeof value === "string" && ranks.includes(value) ? ranks.indexOf(value) : ranks.length;
const stamp = (value: unknown) => Date.parse(userText(value) ?? "") || 0;
const windowsCode = (row: EntityWorkspaceEvent) => row.event_id === 4624 ? t("reports.ad.users.event.success")
  : row.event_id === 4625 ? t("reports.ad.users.event.failure")
    : row.label && !row.label.startsWith("Event ID ") ? eventSemanticText(row.title_code ?? undefined, row.label) : t("entities.timeline.eventFallback");

function AttentionTable({ rows, format }: { rows: AttentionRow[]; format: (value: string | null) => string }) {
  const ordered = [...rows].sort((left, right) => rank(left.severity) - rank(right.severity) || stamp(right.time) - stamp(left.time));
  return <DataTable caption={t("entities.card.important")} rows={ordered} rowKey={(row) => row.id} showFooter={false} columns={[
    { key: "severity", label: t("entities.card.severity"), render: (row) => <SeverityBadge severity={row.severity}/> },
    { key: "title", label: t("entities.card.attentionItem"), render: (row) => <>{row.href ? <a href={row.href}>{row.title}</a> : row.title}
      {row.repeats ? <> ×{formatNumber(row.repeats)}</> : null}</> },
    { key: "time", label: t("entities.section.events.colTime"), render: (row) => format(row.time) },
  ]}/>;
}

function GroupMembers({ id, location, format }: { id: string; location: string; format: (value: string) => string }) {
  const query = useInfiniteQuery({
    queryKey: ["entity-group-members", id],
    queryFn: ({ pageParam, signal }) => api.groupMembers(id, pageParam, signal),
    initialPageParam: null as string | null,
    getNextPageParam: (page) => page.next_cursor,
    retry: false,
  });
  if (query.isPending) return <StateView state="loading"/>;
  if (query.error instanceof ApiResponseError && query.error.status === 403) return <StateView state="denied"/>;
  if (!query.data) return <StateView state="error" detail={t("entities.card.membersError")} onRetry={() => void query.refetch()}/>;
  const rows = query.data.pages.flatMap((page) => page.items).map((member, index) => ({
    key: String(index),
    id: exactNavigationId(member.entity_id, "entity_id"),
    name: member.display_name || EMPTY_VALUE,
    membershipType: member.membership_type ? membershipTypeLabel(member.membership_type) : EMPTY_VALUE,
    observedAt: format(member.last_observed_at_utc),
  }));
  if (!rows.length) return <p>{t("entities.card.noMembers")}</p>;
  return <><DataTable caption={t("entities.card.members")} rows={rows} rowKey={(row) => row.key}
    hasMore={query.hasNextPage} loadingMore={query.isFetchingNextPage} onLoadMore={() => void query.fetchNextPage()}
    columns={[
      { key: "name", label: t("entities.card.member"), render: (row) => row.id
        ? <a href={withReturnTo(`/app/entities/${row.id}`, location)}>{row.name}</a> : row.name },
      { key: "membershipType", label: t("entities.section.groups.colMembershipType") },
      { key: "observedAt", label: t("entities.section.groups.colObserved") },
    ]}/>
    {query.isError ? <div role="alert">{t("entities.card.membersError")} <Button
      onClick={() => void (query.isFetchNextPageError ? query.fetchNextPage() : query.refetch())}>{t("state.retry")}</Button></div> : null}
  </>;
}

function EntityEvents({ data, bounds, zone, returnTo }: {
  data: EntityWorkspaceDetail; bounds: { from: string; to: string }; zone: string; returnTo: string;
}) {
  const id = String(data.entity.id);
  const query = useInfiniteQuery({
    queryKey: ["entity-card-events", id, bounds, zone],
    queryFn: ({ pageParam, signal }) => {
      const params = new URLSearchParams({ time_from: bounds.from, time_to: bounds.to, timezone: zone, limit: "50", view: "events" });
      if (pageParam?.time_utc) {
        params.set("before_time_utc", pageParam.time_utc);
        params.set("before_event_db_id", String(pageParam.event_db_id));
        if (pageParam.summary_key) params.set("before_summary_key", pageParam.summary_key);
      }
      return api.entityWorkspace(id, params, signal);
    },
    initialPageParam: null as EntityWorkspaceDetail["next_cursor"],
    getNextPageParam: (page) => page.events_state === "available" && page.next_cursor?.time_utc ? page.next_cursor : undefined,
    retry: false,
    staleTime: 60_000,
  });
  const pages = query.data?.pages ?? [];
  const lastPage = pages.at(-1);
  const renderTime = (value: string | null | undefined) => formatDateTime(value, zone, { seconds: true });
  if (query.isLoading) return <StateView state="loading"/>;
  if (pages[0]?.events_state === "forbidden" || query.error instanceof ApiResponseError && query.error.status === 403)
    return <StateView state="denied"/>;
  if (query.isError && !pages.length || pages[0]?.events_state === "temporarily_unavailable")
    return <StateView state="error" detail={t("entities.card.eventsError")} onRetry={() => void query.refetch()}/>;
  const events = pages.flatMap((page) => page.events);
  if (!events.length) return <p>{t("entities.card.periodEmpty")}</p>;
  const columns: TableColumn<EntityWorkspaceEvent>[] = [
    { key: "severity", label: t("entities.card.severity"), render: (event) => <SeverityBadge severity={event.severity}
      label={rank(event.severity) < ranks.length ? undefined : t(event.severity === "info" ? "reports.computers.info" : "reports.metadata.not_assessed")}/> },
    { key: "label", label: t("entities.section.events.colEvent"), render: (event) => {
      const href = eventEvidenceHref(event.event_db_id);
      return href ? <a href={withReturnTo(href, returnTo)}>{windowsCode(event)}</a> : windowsCode(event);
    } },
    { key: "time_utc", label: t("entities.section.events.colTime"), render: (event) => renderTime(event.time_utc) },
  ];
  if (events.some((row) => row.server !== events[0].server))
    columns.push({ key: "server", label: t("entities.section.events.colSource"), render: (event) => userDisplayText(event.server) ?? EMPTY_VALUE });
  return <><DataTable caption={t("entities.tab.events")} columns={columns} rows={events}
    rowKey={(event) => String(event.event_db_id || event.summary_key)} hasMore={query.hasNextPage}
    loadingMore={query.isFetchingNextPage} onLoadMore={() => void query.fetchNextPage()}/>
    {query.isFetchNextPageError || lastPage?.events_state === "temporarily_unavailable" ? <div role="alert">
      {t("entities.card.eventsError")} <Button onClick={() => void (query.isFetchNextPageError ? query.fetchNextPage() : query.refetch())}>{t("state.retry")}</Button>
    </div> : null}
    {lastPage?.events_state === "forbidden" ? <StateView state="denied"/> : null}
  </>;
}

export function AdEntityCard({ data, object, fields, requestedTab, selectTab, returnTo, location, timeZone }: {
  data: EntityWorkspaceDetail; object?: V4ObjectDetail; fields: Parameters<typeof shortEntityProfile>[1];
  requestedTab: string; selectTab: (tab: string) => void; returnTo: string; location: string; timeZone: string;
}) {
  const { entity } = data;
  const user = entity.type === "ad_user";
  const isComputer = entity.type === "ad_computer";
  const directoryUser = user && entity.directory_account !== false && !entity.local_account;
  const id = exactNavigationId(entity.id, "entity_id");
  const domain = exactNavigationId(entity.domain_id, "entity_id");
  const scope = id && domain ? { entity_id: id, domain } : null;
  const zone = timeZone === "browser" ? browserTimeZone() : timeZone;
  const [defaultBounds] = useState(() => periodBounds({ preset: "30d" })!);
  const context = data.context;
  const bounds = context?.time_from_utc && context.time_to_utc_exclusive
    ? { from: context.time_from_utc, to: context.time_to_utc_exclusive } : defaultBounds;
  const format = (value: string | null | undefined) => formatDateTime(value, zone, { seconds: true });
  const report = user ? "ad.users.v2" : "ad.computers.v6";
  const allowInventory = useEntityReportAccess(report) && (directoryUser || isComputer);
  const allowProblems = useEntityReportAccess("security.problems");
  const allowChanges = useEntityReportAccess("security.events.chains");
  const allowComputerLogons = useEntityReportAccess("ad.computer-logons");
  const card = useUserCardDetail(id, domain, zone, user && allowInventory && Boolean(scope), bounds,
    requestedTab === "activity" ? "recent" : ["properties", "overview"].includes(requestedTab) ? "profile" : false);
  const computer = useQuery({
    queryKey: ["report-v2", "computer-entity-properties", scope],
    enabled: isComputer && allowInventory && scope !== null,
    queryFn: ({ signal }) => api.reportV2Data(report, new URLSearchParams({ ...scope, tab: "computers", limit: "1" }), signal),
    retry: false,
  });
  const checks = useQuery({
    queryKey: ["report-v2", "entity-checks", report, scope],
    enabled: allowInventory && scope !== null,
    queryFn: ({ signal }) => api.reportV2Data(report, new URLSearchParams({
      ...scope, tab: "checks", limit: "25", ...(user ? { account_rows: "yes" } : {}),
    }), signal),
    retry: false, staleTime: 60_000,
  });
  const open = useEntityOpenProblems(scope, allowProblems, 50);
  const facts = allowInventory ? computer.data?.items[0] : undefined;
  const privileges = user && (userObjects(card.data?.privilege_paths).length > 0 || userObjects(card.data?.direct_memberships).length > 0);
  const showChecks = requestedTab === "checks";
  const wanted = requestedTab === "overview" ? "properties"
    : requestedTab === "findings" || showChecks ? "important" : requestedTab;
  const login = userDisplayText(card.data?.sam) ?? userDisplayText(fields.get("sam_account_name")?.value)
    ?? userDisplayText(fields.get("login")?.value) ?? userDisplayText(fields.get("user_principal_name")?.value);
  const name = user ? userDisplayText(entity.display_name) ?? login ?? t("entities.unnamedEntity")
    : (entity.display_name || t("entities.unnamedEntity")).slice(0, 512);
  const problemsHref = withReturnTo(`/app/report/security.problems?${open.params}`, location);
  const problemRows = (allowProblems ? open.query.data?.items ?? [] : []).flatMap((row): AttentionRow[] => {
    const rowId = exactNavigationId(row.id, "entity_id");
    const title = userText(row.title_text);
    if (!rowId || !title) return [];
    const params = new URLSearchParams(open.params);
    params.set("id", rowId);
    // A folded line opens the whole group and shows its size, as in the queue.
    if (row.problem_cohort) params.set("group", "1");
    const occurrences = Number(row.occurrence_count);
    const [attack] = userObjects([row.queue_attack]);
    const repeats = row.problem_cohort && occurrences > 1 && !attack?.guess_address_group
      && occurrences !== Number(attack?.event_count) ? occurrences : undefined;
    return [{ id: `problem:${rowId}`, title, severity: row.severity, time: userText(row.last_seen_utc), repeats,
      href: withReturnTo(`/app/report/security.problems?${params}`, location) }];
  });
  const checkRows = (allowInventory ? checks.data?.items ?? [] : []).flatMap((row) => {
    if (user) return userDeviations(row).map((check) => ({
      id: `check:${check.key}`, title: check.label, severity: check.severity, time: userText(row.observed_at_utc),
    }));
    const rows = [row];
    return rows.flatMap((check): AttentionRow[] => {
      const title = userText(check.title);
      return title ? [{ id: `check:${check.key}`, title, severity: check.severity,
        time: userText(check.last_seen_utc) }] : [];
    });
  });
  const checksAvailable = allowInventory && !!checks.data && ["ok", "empty", "partial", "stale"].includes(checks.data.state);
  const hasCheckResult = checkRows.length > 0 || Number(checks.data?.coverage.population) > 0;
  const checksCount = checksAvailable && (hasCheckResult || !user && checks.data?.state === "empty") && !checks.isError ? checkRows.length : null;
  const attention = showChecks ? checkRows : [...problemRows, ...checkRows];
  const noAttention = directoryUser && allowProblems && checksAvailable && !checks.isError && !open.query.isError
    && ["ok", "empty"].includes(open.query.data?.state ?? "") && ["ok", "empty"].includes(checks.data?.state ?? "");
  const showImportant = noAttention || attention.length > 0
    || allowInventory && (checks.isLoading || checks.isError || checks.data?.state === "error" || checks.data?.state === "denied")
    || allowProblems && (open.query.isLoading || open.query.isError || open.query.data?.state === "error");
  const isGroup = entity.type === "ad_group" || entity.type === "group";
  const members = isGroup && object?.tabs.some((tab) => tab.available && (tab.id === "groups" || tab.id === "privileges"));
  const items = [
    ...(showImportant ? [{ key: "important", label: t("entities.card.important") }] : []),
    { key: "properties", label: t("entities.card.properties") },
    ...(scope && user && allowInventory ? [{ key: "activity", label: t("reports.ad.users.card.activity") }] : []),
    ...(members ? [{ key: "members", label: t("entities.card.members") }] : []),
    ...((members || privileges || object?.tabs.some((tab) => tab.id === "groups" && tab.available))
      ? [{ key: "groups", label: t("entities.card.groups") }] : []),
    { key: "events", label: t("entities.tab.events") },
  ];
  const active = items.some((item) => item.key === wanted) ? wanted : items[0].key;
  const groups = groupMembershipRowsView((object?.directory_context.items ?? []).filter((row) => row.current !== false), format);
  const groupCount = groups.length || (Array.isArray(card.data?.direct_memberships) ? card.data.direct_memberships.length : null);
  const profile = shortEntityProfile(entity.type, fields, name, object?.directory_context.members_total).selected
    .filter((field) => field.key !== "last_logon")
    .filter((field) => !user || !["display_name", "enabled", "locked", "groups_count"].includes(field.key) && (field.key !== "sam_account_name" || !login))
    .map((field) => ({ label: field.label, value: user && ["department", "title"].includes(field.key)
      ? userDisplayText(field.value) : entityProfileValue(field.key, field.value, format) }))
    .filter((fact) => !user || fact.value && fact.value !== EMPTY_VALUE);
  const enabled = card.data?.enabled ?? fields.get("enabled")?.value;
  const lastActivity = userText(card.data?.activity_at);
  const workplace = card.data?.last_workplace;
  const accountRaw = { ...checks.data?.items[0], ...card.data,
    sid: card.data?.sid ?? (/^S-/i.test(entity.natural_key) ? entity.natural_key : undefined),
    dn: card.data?.dn ?? fields.get("distinguished_name")?.value };

  return <section className="sli-ds-report">
    <PageHeader title={name} subtitle={entity.local_account ? t("entities.card.localAccount") : user && login && login !== name ? login : objectTypeLabel(entity.type)}
      actions={<a className="sli-ds-button" href={returnTo}>{t("entities.crumbs.back")}</a>}/>
    {scope ? <div className="sli-ds-list__actions">
      {allowProblems && (user || open.count !== 0) ? <a href={problemsHref}>{open.count === null ? t("reports.ad.users.card.problems")
        : t("reports.ad.users.card.open_problems", { count: formatNumber(open.count) })} →</a> : null}
      {checksCount !== null && checksCount > 0 ? <Button aria-pressed={showChecks} onClick={() => selectTab(showChecks ? "important" : "checks")}>
        {t("entities.card.failedChecksCount", { count: formatNumber(checksCount) })}</Button> : null}
      {allowChanges ? <EntityChangesLink scope={scope} bounds={bounds} timeZone={zone} returnTo={location} hideZero/> : null}
      {!user && allowComputerLogons && facts?.computer_type === "workstation"
        ? <a href={withReturnTo(computerLogonsLink(facts, new URLSearchParams({ ...bounds, period: "custom" })), location)}>
          {t("reports.computers.logons_link")} →</a> : null}
    </div> : null}
    <Tabs items={items} active={active} onChange={selectTab}><TabList label={t("entities.tabs.aria")}/><TabPanel>
      {active === "important" ? <>
        {(!showChecks && open.query.isLoading) || checks.isLoading ? <StateView state="loading"/> : null}
        {!showChecks && (open.query.isError || open.query.data?.state === "error") ? <StateView state="error" detail={t("entities.card.problemsError")}
          onRetry={() => void open.query.refetch()}/> : null}
        {checks.data?.state === "denied" || checks.error instanceof ApiResponseError && checks.error.status === 403 ? <StateView state="denied"/>
          : checks.isError || checks.data?.state === "error" ? <div role="alert">{t("entities.card.checksError")}{" "}
          <Button onClick={() => void checks.refetch()}>{t("state.retry")}</Button></div> : null}
        {attention.length ? <AttentionTable rows={attention} format={format}/>
          : !showChecks && noAttention ? <p>{t("entities.card.noAttention")}</p> : null}
      </> : null}
      {active === "properties" ? <>
        {user && (!directoryUser || card.data === null) && !profile.length ? <p>{t("reports.ad.state.not_collected")}</p> : null}
        {user && card.isLoading ? <StateView state="loading"/> : null}
        {user && card.isError || !user && (computer.isError || computer.data?.state === "error") ? <StateView state="error" detail={t("entities.card.propertiesError")}
          onRetry={() => void (user ? card : computer).refetch()}/> : null}
        {!user && computer.isLoading ? <StateView state="loading"/> : null}
        {!user && facts ? <ComputerFacts row={facts}/> : <FactList facts={[
          ...(user && typeof enabled === "boolean" ? [{ label: t("reports.ad.users.card.ad_state"),
            value: t(enabled ? "reports.ad.users.card.enabled" : "reports.ad.users.card.disabled") }] : []),
          ...profile,
          ...(user && card.data && !fields.has("department") && userDisplayText(card.data.department)
            ? [{ label: t("entities.profile.department"), value: userDisplayText(card.data.department) }] : []),
          ...(user && userDisplayText(card.data?.ou) ? [{ label: "OU", value: userDisplayText(card.data?.ou) }] : []),
          ...(user && groupCount !== null ? [{ label: t("entities.profile.groups_count"), value: formatNumber(groupCount) }] : []),
          ...(user && workplace && card.data ? [{ label: t("reports.ad.users.list.computer"), value: <LastWorkplace row={card.data} allowLogons={allowComputerLogons} returnTo={location}/> }] : []),
          ...(user && lastActivity ? [{ label: t("reports.ad.users.card.last_activity"),
            value: [format(lastActivity), userActivitySource(card.data?.activity_source)].filter(Boolean).join(" · ") }] : []),
        ]}/>}
        {user ? <UserRawData row={accountRaw}/> : null}
        {directoryUser && entity.watchable ? <AccountWatch key={entity.id} entityId={entity.id} accountName={login ?? name}/> : null}
      </> : null}
      {active === "members" ? <GroupMembers id={String(entity.id)} location={location} format={format}/> : null}
      {active === "groups" ? <>{privileges && card.data ? <UserPrivileges row={card.data} showMemberships={groups.length === 0}/> : null}{groups.length ? <DataTable caption={t("entities.card.groups")} rows={groups} showFooter={false}
        rowKey={(row) => `${row.entityId ?? row.groupName}:${row.membershipType}`} columns={[
          { key: "groupName", label: t("entities.section.groups.colGroupObject"), render: (row) => {
            if (!user && !isGroup) return row.groupName;
            const group = userDisplayText(row.groupName);
            const groupId = exactNavigationId(row.entityId, "entity_id");
            return group && groupId ? <a href={withReturnTo(`/app/entities/${groupId}`, location)}>{group}</a> : group;
          } },
          { key: "membershipType", label: t("entities.section.groups.colMembershipType") },
          ...(!user ? [{ key: "observedAt", label: t("entities.section.groups.colObserved") }] : []),
        ]}/> : !privileges ? <p>{t(object?.directory_context.items?.length ? "entities.card.noGroups" : "reports.ad.state.not_collected")}</p> : null}</> : null}
      {active === "activity" ? card.isLoading ? <StateView state="loading"/>
        : card.isError ? <StateView state="error" detail={t("entities.card.activityError")} onRetry={() => void card.refetch()}/>
          : <UserLogonActivity row={card.data ?? {}} returnTo={location} showChart={false}/> : null}
      {active === "events" ? <EntityEvents data={data} bounds={bounds} zone={zone} returnTo={location}/> : null}
    </TabPanel></Tabs>
  </section>;
}

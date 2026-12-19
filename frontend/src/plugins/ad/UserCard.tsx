import { LastWorkplace } from "./ReportAdditions";
import { useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import type { ReportColumnDto } from "../../api/report-v2-types";
import { Chart, Checkbox, DataTable, DetailDrawer, FactList, SeverityBadge, StateView, Tabs, TabList, TabPanel, periodBounds } from "../../design-system";
import { useDateFormatters } from "../../design-system/useDateFormatters";
import { eventEvidenceHref, exactNavigationId } from "../../app/event-presentation";
import { CopyFactsButton, rowFactsText } from "../../app/report-v2/DetailSection";
import { withReturnTo } from "../../app/report-v2/legacy";
import { t } from "../../i18n";
import { browserTimeZone } from "../../shared/date-time";
import { EMPTY_VALUE, formatNumber } from "../../shared/format";
import { entityProfileValue } from "../../app/entity-profile";
import { userActivitySource, userDeviations, userDisplayText, UserStateMark, userObject as object, userObjects as objects, userText as text } from "./UserChecks";
import { useEntityOpenProblems } from "./EntityCardReports";

type Row = Record<string, unknown>;
type UserLabel<Section extends "card" | "event"> =
  Extract<Parameters<typeof t>[0], `reports.ad.users.${Section}.${string}`> extends `reports.ad.users.${Section}.${infer Label}` ? Label : never;
const missing = () => t("table.noValue");
const cardText = (key: UserLabel<"card">) => t(`reports.ad.users.card.${key}`);
const groupId = (value: unknown) => exactNavigationId(text(value)?.replace(/^group:/, ""), "entity_id");
const tabs = ["important", "account", "rights", "activity"] as const;

function GroupLink({ group }: { group: Row }) {
  const id = groupId(group.id);
  const name = userDisplayText(group.name);
  return name && id ? <a href={withReturnTo(`/app/entities/${id}`, window.location.pathname + window.location.search)}>{name}</a> : name ?? missing();
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return <section className="sli-ds-fact-section"><h3>{title}</h3>{children}</section>;
}

export function UserPrivileges({ row, showMemberships = true }: { row: Row; showMemberships?: boolean }) {
  const paths = objects(row.privilege_paths).filter((path) => path.relation === "nested" && objects(path.nodes).length > 2);
  const pathGroups = new Set(paths.map((path) => objects(path.nodes)[1]?.id).filter(Boolean));
  const groups = showMemberships ? objects(row.direct_memberships).filter((group) => !pathGroups.has(group.id)) : [];
  return <>
    {paths.length ? <Section title={cardText("privilege_path")}>
      {paths.map((path) => {
        const nodes = objects(path.nodes);
        return <ol className="sli-ds-path sli-ds-chain" key={String(path.groupId ?? nodes.at(-1)?.id)}>
          <li className="sli-ds-chain__node">
            <span className="sli-ds-chain__title">{userDisplayText(row.sam) ?? userDisplayText(row.display_name) ?? missing()}</span>
          </li>
          {nodes.slice(1).map((group, index) => <li className="sli-ds-chain__node" data-tier0={index === nodes.length - 2 ? "true" : undefined} key={String(group.id)}>
            <span className="sli-ds-chain__title"><GroupLink group={group}/></span>
            <span className="sli-ds-chain__sub"> · {cardText(index > 0 ? "nested" : path.first_relation === "primary" || path.relation === "primary" ? "primary" : "direct")}</span>
          </li>)}
        </ol>;
      })}
    </Section> : null}
    {groups.length ? <Section title={cardText("direct_membership")}>
      <DataTable caption={cardText("direct_membership")} rows={groups} rowKey={(group) => String(group.id)}
        columns={[{ key: "group", label: cardText("group"), render: (group) => <GroupLink group={group}/> }]}
        wrapCells="all" stickyHeader={false} showFooter={false}/>
    </Section> : null}
  </>;
}

function logonSource(value: unknown) {
  const source = userDisplayText(value);
  if (!source?.includes(":")) return source;
  try {
    const address = new URL(`http://[${source.split("%", 1)[0]}]/`).hostname;
    if (address === "[::1]") return "127.0.0.1";
    if (address === "[::]" || /^\[fe[89ab][0-9a-f]:/i.test(address)) return null;
    const mapped = /^\[::ffff:([0-9a-f]+):([0-9a-f]+)\]$/i.exec(address);
    if (mapped) return mapped.slice(1).flatMap((word) => {
      const number = Number.parseInt(word, 16);
      return [number >> 8, number & 255];
    }).join(".");
  } catch {
    return null;
  }
  return source;
}

function Timeline({ rows, returnTo }: { rows: Row[]; returnTo: string }) {
  const [collapse, setCollapse] = useState(true);
  const { formatDateTime } = useDateFormatters();
  const label = (row: Row) => [
    t(Number(row.event_id) === 4624 ? "reports.ad.users.event.success" : "reports.ad.users.event.failure"),
    ...new Set([userDisplayText(row.target), userDisplayText(row.actor), logonSource(row.source)].filter(Boolean)),
  ].join(" · ");
  const grouped = new Map<string, Row[]>();
  if (collapse) for (const row of rows) {
    const key = label(row);
    const group = grouped.get(key);
    if (group) group.push(row);
    else grouped.set(key, [row]);
  }
  const groups = collapse ? [...grouped.values()] : rows.map((row) => [row]);
  const firstSeen = (row: Row) => text(row.first_seen_utc) ?? text(row.at_utc);
  const entry = (row: Row, index: number) => {
    const href = eventEvidenceHref(row.id);
    const time = formatDateTime(text(row.at_utc));
    const repeats = typeof row.event_count === "number" && row.event_count > 1 ? row.event_count : null;
    return <li key={`${row.id ?? row.summary_key}:${index}`}>
      {label(row)}{repeats ? ` ×${repeats}` : ""} · {repeats && firstSeen(row) !== row.at_utc ? `${formatDateTime(firstSeen(row))}–` : ""}
      {href ? <a href={withReturnTo(href, returnTo)}>{time}</a> : time}
    </li>;
  };
  if (!rows.length) return null;
  return <>
    <Checkbox checked={collapse} onChange={(event) => setCollapse(event.target.checked)}>{cardText("collapse")}</Checkbox>
    <ul className="sli-ds-path">{groups.map((group, index) => {
      const count = group.every((row) => row.event_count !== null)
        ? group.reduce((sum, row) => sum + (typeof row.event_count === "number" ? row.event_count : 1), 0) : null;
      const first = group.map(firstSeen).filter((value): value is string => !!value)
        .sort((left, right) => Date.parse(left) - Date.parse(right))[0];
      const latest = text(group[0].at_utc);
      return group.length === 1 ? entry(group[0], index) : <li key={index}><details>
        <summary>{label(group[0])}{count !== null ? ` ×${count}` : ""} · {first && first !== latest ? `${formatDateTime(first)}–` : ""}{formatDateTime(latest)}</summary>
        <ul className="sli-ds-path">{group.map(entry)}</ul>
      </details></li>;
    })}</ul>
  </>;
}

function LogonStrip({ row }: { row: Row }) {
  const days = objects(row.logon_days);
  const totals = object(row.logon_totals);
  if (!days.length) return null;
  const points = (key: string) => days.map((day) => ({ x: String(day.day), y: typeof day[key] === "number" ? day[key] : null }));
  return <Section title={cardText("period")}>
    <FactList facts={[
      { label: cardText("successes"), value: text(String(totals.successes ?? "")) },
      { label: cardText("failures"), value: text(String(totals.failures ?? "")) },
    ]}/>
    <Chart height={190} title={cardText("daily_logons")} spec={{ kind: "timeseries", unit: cardText("logons_per_day"), series: [
      { name: cardText("failures"), style: "bar", points: points("failures") },
      { name: cardText("successes"), style: "line", points: points("successes") },
    ] }}/>
  </Section>;
}

export function useUserCardDetail(id: string | null, domain: string | null, timeZone: string, enabled: boolean,
  bounds: { from: string; to: string }, includeActivity: boolean | "recent" | "profile") {
  const zone = timeZone === "browser" ? browserTimeZone() : timeZone;
  const params = new URLSearchParams({ tab: "all", tz: zone, period: "custom", ...bounds, ...(includeActivity === true ? {} : { include_activity: includeActivity || "no" }) });
  if (domain) params.set("domain", domain);
  return useQuery({ queryKey: ["ad-user-card", id, params.toString()], enabled: !!id && enabled,
    queryFn: async ({ signal }) => {
      const result = await api.reportV2Detail("ad.users.v2", id!, params, signal);
      if (result.state === "error") throw new Error(result.state);
      return result.items[0] ?? null;
    },
    retry: false, staleTime: 60_000, refetchOnWindowFocus: false });
}

export function UserLogonActivity({ row, returnTo, showChart = true }: { row: Row; returnTo: string; showChart?: boolean }) {
  const events = objects(row.timeline).filter((event) => [4624, 4625].includes(Number(event.event_id)));
  if (!events.length) return <p>{t(row.logon_totals === null || row.timeline === null ? "entities.card.periodEmpty" : "reports.ad.users.card.logons_not_collected")}</p>;
  return <>{showChart ? <LogonStrip row={row}/> : null}<Timeline rows={events} returnTo={returnTo}/></>;
}

export function UserRawData({ row }: { row: Row }) {
  const reasons = objects(row.review_reasons).length ? objects(row.review_reasons) : objects(row.reasons);
  const attributes = [...new Set(reasons.map((reason) => text(reason.attribute)).filter(Boolean))];
  const activitySource = text(row.activity_source);
  const facts = [
    { label: "SID", value: text(row.sid) },
    { label: "DN", value: text(row.dn) },
    { label: cardText("last_activity"), value: activitySource?.includes("lastLogon") ? activitySource : null },
    { label: t("reports.ad.users.list.deviation"), value: attributes.join(", ") },
  ].filter((fact) => fact.value).map((fact) => ({ ...fact, value: fact.value!.slice(0, 1024) }));
  return facts.length ? <details><summary>{t("events.card.tabRaw")}</summary><FactList facts={facts}/></details> : null;
}

export function UserCard({ selected, columns, timeZone, initialTab, historical, allowJournal, allowProblems, allowChanges, onClose }: {
  selected: Row; columns: ReportColumnDto[]; timeZone: string; initialTab: string; historical: boolean;
  allowJournal: boolean; allowProblems: boolean; allowChanges: boolean; onClose: () => void;
}) {
  const { formatDateTime, formatCell } = useDateFormatters();
  const [tab, setTab] = useState(initialTab);
  const id = exactNavigationId(selected.entity_id, "entity_id");
  const domain = exactNavigationId(selected.domain_id, "entity_id");
  const [bounds] = useState(() => periodBounds({ preset: "30d" })!);
  const query = useUserCardDetail(id, domain, timeZone, !historical && tab !== "important", bounds, tab === "activity" || tab === "account");
  const row = { ...selected, ...query.data };
  const sam = userDisplayText(row.sam);
  const domainName = userDisplayText(row.domain_name);
  const account = sam && domainName && !sam.includes("\\") ? `${domainName}\\${sam}` : sam;
  const name = userDisplayText(row.display_name) ?? account ?? cardText("account");
  const returnTo = window.location.pathname + window.location.search;
  const journalParams = new URLSearchParams({ q: text(row.sid) ?? sam ?? "", period: "30d" });
  if (domain) journalParams.set("domain", domain);
  const scope = id && domain ? { entity_id: id, domain } : null;
  const { count: openCount, params: problemsParams } = useEntityOpenProblems(scope, allowProblems);
  const canSee = (key: string) => columns.some((column) => column.key === key);
  const computers = objects(row.computers);
  const deviations = userDeviations(row);
  const values = [
    { key: "state", label: cardText("ad_state"), value: typeof row.enabled === "boolean"
      ? <><UserStateMark enabled={row.enabled}/> {cardText(row.enabled ? "enabled" : "disabled")}</> : null },
    { key: "department", label: cardText("department"), value: userDisplayText(row.department) },
    { key: "ou", label: "OU", value: text(row.ou) ? userDisplayText(entityProfileValue("ou", row.ou, String)) : null },
    { key: "password_last_set", label: cardText("password_last_set"), value: formatCell(row.password_last_set, "date") },
    { key: "activity", label: cardText("last_activity"), value: row.activity_at
      ? [formatDateTime(text(row.activity_at)), userActivitySource(row.activity_source)].filter(Boolean).join(" · ") : null },
    ...(row.last_workplace ? [{ key: "last_workplace", label: t("reports.ad.users.list.computer"), value: <LastWorkplace row={row} allowLogons={false} returnTo={returnTo}/> }] : []),
  ].filter((fact) => canSee(fact.key) && fact.value !== null && fact.value !== EMPTY_VALUE);
  const copiedColumns = columns.filter((column) => values.some((fact) => fact.key === column.key));
  const copiedRow = { ...row, ou: values.find((fact) => fact.key === "ou")?.value };
  return <DetailDrawer open inline inlineDialog title={name} subtitle={account !== name ? account : undefined} onClose={onClose}
    headerActions={id ? <a className="sli-ds-button" href={withReturnTo(`/app/entities/${id}`, returnTo)}>{cardText("open_account")}</a> : undefined} footer={<>
    {allowJournal && sam ? <a className="sli-ds-button" data-variant="primary" href={withReturnTo(`/app/report/events.journal?${journalParams}`, returnTo)}>{cardText("journal")}</a> : null}
    <CopyFactsButton text={rowFactsText(name, copiedColumns, copiedRow, timeZone)}/>
  </>}>
    <Tabs items={tabs.map((key) => ({ key, label: cardText(key) }))} active={tab} onChange={setTab}>
      <TabList label={cardText("tabs")}/>
      <TabPanel>
        {tab !== "important" && query.isLoading ? <StateView state="loading"/> : null}
        {tab !== "important" && query.isError ? <StateView state="error"
          detail={cardText(tab === "activity" ? "activity_error" : tab === "rights" ? "rights_error" : "load_error")}
          onRetry={() => void query.refetch()}/> : null}
        {tab === "important" ? <>
          {scope && (allowProblems || allowChanges) ? <ul className="sli-ds-path">
            {allowProblems ? <li><a href={withReturnTo(`/app/report/security.problems?${problemsParams}`, returnTo)}>
              {openCount === null ? cardText("problems") : t("reports.ad.users.card.open_problems", { count: formatNumber(openCount) })} →
            </a></li> : null}
            {allowChanges ? <li><a href={withReturnTo(`/app/report/security.events.chains?${new URLSearchParams(scope)}`, returnTo)}>
              {cardText("object_changes")} →
            </a></li> : null}
          </ul> : null}
          {deviations.length ? <Section title={t("reports.ad.users.list.deviation")}>
            <ul className="sli-ds-path">{deviations.map((reason) => <li key={reason.key}>
              {reason.severity ? <><SeverityBadge severity={reason.severity}/> </> : null}{reason.label}
            </li>)}</ul>
          </Section> : Array.isArray(row.reasons) ? <p>{cardText("no_deviations")}</p> : null}
          <UserRawData row={row}/>
        </> : tab === "account" ? <>
          {values.length ? <FactList facts={values}/> : null}
          {computers.length ? <Section title={cardText("computers")}>
            <DataTable caption={cardText("computers")} rows={computers} rowKey={(computer) => String(computer.computer)} columns={[
              { key: "computer", label: cardText("computer") },
              { key: "at_utc", label: cardText("last_logon"), render: (computer) => {
                const href = eventEvidenceHref(computer.id);
                const date = formatDateTime(text(computer.at_utc));
                return href ? <a href={withReturnTo(href, returnTo)}>{date}</a> : date;
              } },
            ]} wrapCells="all" stickyHeader={false} showFooter={false}/>
          </Section> : null}
          <UserRawData row={row}/>
        </> : tab === "rights" ? <UserPrivileges row={row}/>
          : !query.isFetching && !query.isError ? <UserLogonActivity row={row} returnTo={returnTo}/> : null}
      </TabPanel>
    </Tabs>
  </DetailDrawer>;
}

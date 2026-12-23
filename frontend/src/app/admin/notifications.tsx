import { Checkbox } from "../../design-system/Checkbox";
import { Select } from "../../design-system/Select";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, ApiResponseError } from "../../api/client";
import type { NotificationChannel, NotificationDelivery, NotificationKind, NotificationRuleKind, NotificationStatus, NotificationWorkspace } from "../../api/notification-types";
import { Button, DataTable, DetailDrawer, FactList, PageHeader, StateView, TabList, TabPanel, Tabs, useDateFormatters, type TableColumn } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { EMPTY_VALUE } from "../../shared/format";
import { useTimeZone } from "../../shared/time-zone";
import { useEffectiveAccess } from "../App";
import { OutboundPanel } from "./outbound-setup";
import { SmtpSetupPanel, smtpStatusValid } from "./smtp-setup";
import { TelegramSetupPanel, telegramStatusOptions, telegramStatusView, telegramDestination, useChannelSeverity } from "./telegram-setup";
import { currentSmtpFailure, resultLabel, useNotificationTime } from "./channel-test";
import { NotificationTemplates } from "./notifications-templates";
import { migratedName } from "./notifications-rule-model";
import { NotificationRules } from "./notifications-rules";
import { WeeklyTelegramPanel } from "./weekly-telegram";

const kindLabel = (kind: NotificationKind) => t(`reports.v2.notifications.channels.columns.kind.labels.${kind}`);
const known = (value: number | null | undefined) => value == null ? "—" : String(value);
const ruleLabel = (kind?: NotificationRuleKind) => t(kind === "system_status" ? "notify.systemFailures" : "notify.publishedProblems");
const stateCodes = new Set(["pending", "sending", "dry_run", "accepted", "delivery_unknown", "retry", "failed", "blocked", "cancelled"]);
export const deliveryState = (value: string) => stateCodes.has(value) ? t(`reports.v2.notifications.deliveries.columns.state.labels.${value}` as MessageKey) : "—";
const problemLabel = (row: NotificationDelivery) => row.object_kind === "test_problem" ? t("notify.testProblem")
  : row.problem_title || ruleLabel(row.object_kind === "system_status" ? "system_status" : undefined);
const errorCode = (code: string | null) => !!code && !["accepted", "simulated", "historical_replay", "history_import"].includes(code);
const deliveryLabel = (row: NotificationDelivery) => errorCode(row.result_code) || ["historical_replay", "history_import"].includes(row.result_code ?? "") ? resultLabel(row.result_code) : deliveryState(row.state);
function deliveryResult(row: NotificationDelivery, stamp: (value: string) => string) {
  const label = deliveryLabel(row);
  return row.channel === "smtp" && row.last_attempt_at && ["retry", "blocked", "failed", "delivery_unknown"].includes(row.state)
    ? `${label} · ${stamp(row.last_attempt_at)}` : label;
}
const ruleSaveError = (error: Error | null) => error instanceof ApiResponseError && error.status === 409 ? t("notify.conflict") : error instanceof ApiResponseError && error.status === 403 ? t("notify.denied") : t("notify.ruleSaveFailed");

/** The API, rather than menu visibility, enforces both report grants. */
export function NotificationsPage() {
  const { formatDateTime: stamp } = useDateFormatters();
  const initial = new URLSearchParams(window.location.search);
  const requestedTab = initial.get("nav_view") ?? initial.get("tab");
  const [tab, setTab] = useState(requestedTab === "templates" || requestedTab === "journal" || requestedTab === "channels" ? requestedTab : "rules");
  const [templateKind, setTemplateKind] = useState("default");
  const [days, setDays] = useState(7);
  const [channel, setChannel] = useState("");
  const [status, setStatus] = useState<NotificationStatus | "">("");
  const [collapse, setCollapse] = useState(true);
  const [editing, setEditing] = useState<{ kind: NotificationKind; focusTest?: boolean; connection?: boolean } | null>(null);
  const [delivery, setDelivery] = useState<NotificationDelivery | null>(null);
  const [weekly, setWeekly] = useState(false);
  const effectiveAccess = useEffectiveAccess();
  const findingId = initial.get("finding_id");
  const filters = new URLSearchParams({ days: String(days) });
  if (channel) filters.set("channel", channel);
  if (status) filters.set("status", status);
  if (findingId) filters.set("finding_id", findingId);
  const query = useInfiniteQuery({
    queryKey: ["notifications", days, channel, status, findingId, collapse], initialPageParam: "",
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams(filters);
      if (collapse) params.set("collapse", "1");
      if (pageParam) params.set("cursor", pageParam);
      return api.notificationWorkspace(params);
    },
    getNextPageParam: (last) => last.has_more ? last.next_cursor ?? undefined : undefined,
    retry: false, refetchInterval: 30_000,
  });
  const data = query.data?.pages[0];
  const bootstrap = useQuery({
    queryKey: ["bootstrap"],
    queryFn: api.bootstrap,
    staleTime: 60_000,
    retry: false,
    enabled: !!data?.can_configure && effectiveAccess?.subject.id == null,
  });
  const bootstrapUserId = (bootstrap.data?.principal as { id?: number | null } | null | undefined)?.id ?? undefined;
  const outbound = data?.channels.find((item) => item.kind === editing?.kind && (item.kind === "syslog" || item.kind === "webhook"));
  const smtpItem = data?.channels.find((item) => item.kind === "smtp");
  const smtp = useQuery({ queryKey: ["smtp-setup", smtpItem?.revision], queryFn: api.smtpSetupStatus,
    enabled: !!data?.can_configure, retry: false, refetchOnWindowFocus: false });
  const smtpData = smtp.isSuccess && !smtp.isError && smtpStatusValid(smtp.data) ? smtp.data : undefined;
  const selfUserId = effectiveAccess?.subject.id ?? bootstrapUserId ?? smtpData?.self_user_id;
  const telegram = useQuery({ ...telegramStatusOptions, enabled: !!data?.can_configure && data.channels.some((item) => item.kind === "telegram") });
  const telegramView = telegramStatusView(telegram, !!data?.can_configure);
  const items = [...new Map(query.data?.pages.flatMap((page) => page.items).map((item) => [item.id, item])).values()];
  const refresh = async () => { await query.refetch(); };
  useEffect(() => {
    if (!editing?.focusTest) return;
    const frame = requestAnimationFrame(() => {
      const dialog = document.querySelector('[role="dialog"]');
      const buttons = dialog ? [...dialog.querySelectorAll<HTMLButtonElement>("button")] : [];
      const testButton = buttons.find((button) => button.textContent === t("notify.sendTest"));
      testButton?.scrollIntoView?.({ block: "nearest" });
      testButton?.focus();
    });
    return () => cancelAnimationFrame(frame);
  }, [editing]);
  const columns: TableColumn<NotificationChannel>[] = [
    { key: "channel", label: t("notify.channel"), render: (item) => <Button variant="ghost"
      icon={item.kind === "smtp" ? "mail" : "send"} onClick={() => setEditing({ kind: item.kind })}>{kindLabel(item.kind)}</Button> },
    { key: "state", label: t("notify.state"), render: (item) => currentSmtpFailure(item) ?? t(item.state === "configured" ? "notify.configured" : "notify.disconnected") },
    { key: "attempt", label: t("notify.lastAttempt"), mobile: false, render: (item) => item.last_attempt_at ? `${stamp(item.last_attempt_at)}, ${resultLabel(item.last_result_code)}` : "—" },
    { key: "last", label: t("notify.lastDelivery"), mobile: false, render: (item) => item.last_accepted_at ? stamp(item.last_accepted_at) : EMPTY_VALUE },
    { key: "actions", label: t("notify.actions"), mobile: false, render: (item) => <div className="sli-ds-header__actions">
      <Button disabled={!data?.can_configure} onClick={(event) => { event.stopPropagation(); setEditing({ kind: item.kind }); }}>{t("notify.edit")}</Button>
      {item.state === "configured" ? <Button disabled={!data?.can_configure} onClick={(event) => { event.stopPropagation(); setEditing({ kind: item.kind, focusTest: true }); }}>{t("notify.test")}</Button> : null}
    </div> },
  ];
  return <section className="sli-ds-report">
    <PageHeader title={t("notify.title")}/>
    {query.isPending ? <StateView state="loading"/> : query.isError ? <div role="alert">
      {t(query.error instanceof ApiResponseError && query.error.status === 403 ? "notify.denied" : "notify.failed")}{" "}
      <Button disabled={query.isFetching} onClick={refresh}>{t("state.retry")}</Button>
    </div> : data ? <>
      <Tabs items={["rules", "templates", "channels", "journal"].map((key) => ({ key, label: t(`notify.${key}` as MessageKey) }))} active={tab} onChange={setTab}>
        <TabList label={t("notify.title")}/><TabPanel>
          {tab === "channels" ? <>
            <DataTable columns={columns} rows={data.channels} rowKey={(item) => item.kind}
              onRowClick={(item) => setEditing({ kind: item.kind })} caption={t("notify.channels")} showEmptyColumns/>
            {!data.channels.some((item) => item.state === "configured") ? <p role="status">{t("notify.connectChannel")}</p> : null}
            <ProblemAutoCloseSetting/>
            {data.can_configure && <Button onClick={() => setWeekly(true)}>{t("notify.weeklyTelegram.title")}</Button>}
          </>
            : tab === "templates" ? <NotificationTemplates initialKind={templateKind} canEdit={data.can_configure}/>
            : tab === "rules" ? <NotificationRules onTemplates={kind => { setTemplateKind(kind); setTab("templates"); }} data={data} smtp={smtpData} selfUserId={selfUserId}
              telegram={telegramDestination(telegramView)} onRefresh={refresh}/>
              : <NotificationJournal data={data} items={items} days={days} channel={channel} status={status} setDays={setDays} setChannel={setChannel} setStatus={setStatus}
                collapse={collapse} setCollapse={setCollapse}
                onOpen={setDelivery} hasMore={query.hasNextPage} loadingMore={query.isFetchingNextPage} loadMore={() => void query.fetchNextPage()}/>}
        </TabPanel>
      </Tabs>
      {weekly && data.can_configure && <WeeklyTelegramPanel subscriptions={data.subscriptions} onClose={() => setWeekly(false)}/>}
      {outbound && (outbound.kind === "syslog" || outbound.kind === "webhook") && data.can_configure &&
        <OutboundPanel item={outbound} kind={outbound.kind} subscriptions={data.subscriptions}
          onClose={() => setEditing(null)} onRefresh={refresh}/>}
      {editing?.kind === "telegram" && data.channels.find((item) => item.kind === "telegram") ? <TelegramSetupPanel item={data.channels.find((item) => item.kind === "telegram")!}
        canConfigure={data.can_configure} onClose={() => setEditing(null)} onRefresh={refresh}/>
        : editing?.kind === "smtp" && smtpItem?.minimum_severity && !editing.focusTest && !editing.connection
          ? <EmailChannel item={smtpItem} canConfigure={data.can_configure} onClose={() => setEditing(null)}
              onConnection={() => setEditing({ kind: "smtp", connection: true })} onRefresh={refresh}/>
        : editing?.kind === "smtp" && smtpItem ? <SmtpSetupPanel item={smtpItem} subscriptions={data.subscriptions} canConfigure={data.can_configure}
          focusTest={editing.focusTest} onClose={() => setEditing(null)} onSave={refresh} onRefresh={refresh}/> : null}
      {delivery ? <DeliveryDrawer key={delivery.id} delivery={delivery} filters={filters.toString()} onClose={() => setDelivery(null)}
        onEdit={(kind) => { setEditing({ kind }); setDelivery(null); }}/> : null}
    </> : null}
  </section>;
}

function EmailChannel({ item, canConfigure, onClose, onConnection, onRefresh }: {
  item: NotificationChannel; canConfigure: boolean; onClose: () => void; onConnection: () => void; onRefresh: () => Promise<void>;
}) {
  const severity = useChannelSeverity(item);
  const time = useNotificationTime();
  const save = useMutation({ mutationFn: severity.save, onSuccess: onRefresh });
  return <DetailDrawer open title={t("notify.smtp.title")} onClose={() => { if (!save.isPending) onClose(); }} footer={<>
    <Button disabled={save.isPending} onClick={onClose}>{t("notify.cancel")}</Button>
    <Button variant="primary" disabled={!canConfigure || !severity.changed || save.isPending}
      onClick={() => save.mutate()}>{t("notify.save")}</Button>
  </>}>
    {severity.field(!canConfigure || save.isPending)}
    {save.isError && <span role="alert" className="sli-ds-field__error">{ruleSaveError(save.error)}</span>}
    {save.isSuccess && !severity.changed && <p role="status">{t("notify.savedAt", { time: time(new Date(save.submittedAt).toISOString()) })}</p>}
    <Button disabled={!canConfigure || save.isPending || severity.changed} onClick={onConnection}>{t("notify.smtp.connection")}</Button>
  </DetailDrawer>;
}

function ProblemAutoCloseSetting() {
  const key = "security.problem_autoclose_days";
  const queryKey = ["platform-settings"];
  const query = useQuery({ queryKey, queryFn: api.platformSettings, retry: false });
  const client = useQueryClient();
  const { timeZone } = useTimeZone();
  const setting = query.data?.items.find(item => item.key === key);
  const [draft, setDraft] = useState<{ days: string; never: boolean }>();
  const [savedAt, setSavedAt] = useState<Date>();
  const days = draft?.days ?? (setting?.value === "off" ? "14" : setting?.value ?? "");
  const never = draft?.never ?? setting?.value === "off";
  const valid = /^[0-9]+$/u.test(days) && Number(days) >= 1 && Number(days) <= 365;
  const value = never ? "off" : valid ? String(Number(days)) : null;
  const save = useMutation({
    mutationFn: (next: string) => api.updatePlatformSetting(key, next),
    onSuccess: ({ item }) => {
      client.setQueryData<typeof query.data>(queryKey, current => current && {
        items: current.items.map(row => row.key === key ? item : row),
      });
      setDraft(undefined);
      setSavedAt(new Date());
    },
  });
  if (query.isError) return query.error instanceof ApiResponseError && query.error.status === 403 ? null :
    <div role="alert">{t("notify.autoclose.loadFailed")} <Button onClick={() => void query.refetch()}>{t("state.retry")}</Button></div>;
  if (!setting) return null;
  const edit = (patch: { days: string; never: boolean }) => {
    setDraft(patch);
    setSavedAt(undefined);
    save.reset();
  };
  return <form className="sli-ds-form" data-layout="aligned" noValidate onSubmit={event => {
    event.preventDefault();
    if (value !== null && value !== setting.value && !save.isPending) save.mutate(value);
  }}>
    <div className="sli-ds-form__row">
      <label htmlFor="problem-autoclose-days">{t("notify.autoclose.label")}</label>
      <div className="sli-ds-form__inline">
        <div className="sli-ds-field sli-ds-form__inline-number">
          <input id="problem-autoclose-days" type="number" min={1} max={365} step={1} value={days}
            disabled={never || save.isPending} aria-invalid={!never && !valid}
            aria-describedby="problem-autoclose-description"
            onChange={event => edit({ days: event.target.value, never })}/>
          <span>{t("operations.retention.days")}</span>
        </div>
        <Checkbox checked={never} disabled={save.isPending} onChange={event => edit({ days, never: event.target.checked })}>
          {t("notify.autoclose.never")}
        </Checkbox>
        <span id="problem-autoclose-description" className="sli-ds-muted">{t("notify.autoclose.default")}</span>
      </div>
      <Button type="submit" variant="primary" disabled={value === null || value === setting.value || save.isPending}>
        {t("operations.settings.save")}
      </Button>
      {save.isError ? <span role="alert" className="sli-ds-field__error">{t("notify.autoclose.saveFailed")}</span> : null}
      {savedAt ? <span role="status">{t("operations.settings.saved", { time: formatDateTime(savedAt, timeZone, { timeOnly: true }) })}</span> : null}
    </div>
  </form>;
}

function NotificationJournal({ data, items, days, channel, status, setDays, setChannel, setStatus, collapse, setCollapse, onOpen, hasMore, loadingMore, loadMore }: {
  data: NotificationWorkspace; items: NotificationDelivery[]; days: number; channel: string; status: NotificationStatus | "";
  setDays: (days: number) => void; setChannel: (channel: string) => void; setStatus: (status: NotificationStatus | "") => void;
  collapse: boolean; setCollapse: (value: boolean) => void;
  onOpen: (row: NotificationDelivery) => void; hasMore: boolean; loadingMore: boolean; loadMore: () => void;
}) {
  const { formatDateTime: stamp } = useDateFormatters();
  const filters = [
    { key: "", label: "notify.all" },
    { key: "accepted", label: "notify.journalDelivered" },
    { key: "errors", label: "notify.errors" },
    { key: "waiting", label: "notify.waiting" },
    { key: "other", label: "notify.journalNotSent" },
  ] as const;
  const hasRepeats = collapse && items.some((row) => (row.occurrence_count ?? 0) > 1);
  const columns: TableColumn<NotificationDelivery & { rule_name?: string | null; migrated?: boolean }>[] = [
    { key: "time", label: t(hasRepeats ? "journal.last" : "notify.time"), kind: "datetime", render: (row) => stamp(row.created_at) },
    { key: "problem", label: t("notify.problemColumn"), render: problemLabel },
    { key: "rule", label: t("notify.rule"), render: row => row.migrated && row.rule_name ? migratedName(row.rule_name) : row.rule_name || EMPTY_VALUE },
    { key: "channel", label: t("notify.channel"), render: (row) => kindLabel(row.channel) },
    { key: "result", label: t("notify.result"), render: row => deliveryResult(row, stamp) },
  ];
  if (hasRepeats) columns.push(
    { key: "count", label: t("journal.count"), kind: "number", render: (row) => <span>×{row.occurrence_count ?? 1}</span> },
    { key: "first", label: t("journal.first"), kind: "datetime", render: (row) => stamp(row.first_at ?? row.created_at) },
  );
  return <div className="sli-ds-report__views">
    <div className="sli-ds-filters__fields">
      <div className="sli-ds-field"><label htmlFor="notify-period">{t("notify.period")}</label><Select label={t("notify.period")} id="notify-period" value={days} onChange={(selectedValue) => setDays(Number(selectedValue))}
        options={[{ value: "1", label: t("notify.day") }, { value: "7", label: t("notify.week") }, { value: "30", label: t("notify.month") }]}/></div>
      <div className="sli-ds-field"><label htmlFor="notify-channel">{t("notify.channel")}</label><Select label={t("notify.channel")} id="notify-channel" value={channel} onChange={(selectedValue) => setChannel(selectedValue)}
        options={[{ value: "", label: t("notify.all") }, { value: "smtp", label: kindLabel("smtp") }, { value: "telegram", label: kindLabel("telegram") },
          { value: "syslog", label: kindLabel("syslog") }, { value: "webhook", label: kindLabel("webhook") }]}/></div>
      <Checkbox checked={collapse} onChange={(event) => setCollapse(event.target.checked)}>{t("journal.collapse")}</Checkbox>
      {filters.map(({ key, label }) => <Button key={key} className="sli-ds-chip" aria-pressed={status === key} onClick={() => setStatus(key)}>{t(label)} {known(data.counts[key || "total"])}</Button>)}
    </div>
    {items.length ? <DataTable showEmptyColumns wrapCells="all" rows={items} rowKey={(row) => row.id} caption={t("notify.journal")} onRowClick={onOpen} columns={columns}/>
      : <p role="status">{t("notify.emptyJournal")}</p>}
    {hasMore ? <Button disabled={loadingMore} onClick={loadMore}>{t(loadingMore ? "table.loadingMore" : "table.loadMore")}</Button> : null}
  </div>;
}

function DeliveryDrawer({ delivery, filters, onClose, onEdit }: {
  delivery: NotificationDelivery; filters: string; onClose: () => void; onEdit: (kind: NotificationKind) => void;
}) {
  const { formatDateTime: stamp } = useDateFormatters();
  const [original, setOriginal] = useState<NotificationDelivery | null>(null);
  const selected = original ?? delivery;
  const grouped = (delivery.occurrence_count ?? 0) > 1;
  const occurrences = useInfiniteQuery({
    queryKey: ["notifications", "occurrences", delivery.id, filters], initialPageParam: "", enabled: grouped, retry: false,
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams(filters);
      params.set("group_id", delivery.id);
      if (pageParam) params.set("cursor", pageParam);
      return api.notificationWorkspace(params);
    },
    getNextPageParam: (last) => last.has_more ? last.next_cursor ?? undefined : undefined,
  });
  const rows = occurrences.data?.pages.flatMap((page) => page.items) ?? [];
  return <DetailDrawer open title={problemLabel(delivery)} subtitle={stamp(selected.created_at)} onClose={onClose} footer={<>
    {selected.object_kind === "system_status" ? <a className="sli-ds-button" href="/app/admin/status">{t("shell.adminNav.status")}</a> : null}
    {selected.finding_id ? <a className="sli-ds-button" href={`/app/report/security.problems?id=${selected.finding_id}`}>{t("notify.openProblem")}</a> : null}
    <Button onClick={() => onEdit(selected.channel)}>{t("notify.editChannel")}</Button>
  </>}>
    <FactList facts={[
      { label: t("notify.channel"), value: kindLabel(selected.channel) }, { label: t("notify.state"), value: deliveryState(selected.state) },
      { label: t("notify.reason"), value: resultLabel(selected.result_code) },
      ...(selected.delivery_reason === "pipeline_delay" && Number.isSafeInteger(selected.delay_minutes) && (selected.delay_minutes ?? 0) >= 15
        ? [{ label: t("reports.v2.notifications.deliveries.columns.delivery_reason.label"), value: t("notifications.delivery.delayed", { minutes: selected.delay_minutes! }) }] : []),
      { label: t("notify.repeats"), value: selected.attempts == null ? "—" : Math.max(0, selected.attempts - 1) },
      ...(selected.state === "retry" ? [{ label: t("notify.when"), value: stamp(selected.available_at) }] : []),
    ]}/>
    {grouped ? occurrences.isPending ? <StateView state="loading"/>
      : occurrences.isError ? <StateView state="unavailable" detail={t("notify.occurrencesFailed")} onRetry={() => void occurrences.refetch()}/>
        : rows.length ? <DataTable rows={rows} rowKey={(row) => row.id} caption={t("journal.records")} columns={[
          { key: "time", label: t("notify.time"), render: (row) => <Button variant="ghost" aria-pressed={selected.id === row.id} onClick={() => setOriginal(row)}>{stamp(row.created_at)}</Button> },
          { key: "problem", label: t("notify.problemColumn"), render: problemLabel },
          { key: "result", label: t("notify.result"), render: row => deliveryResult(row, stamp) },
        ]}/> : <p role="status">{t("notify.emptyJournal")}</p> : null}
    {occurrences.hasNextPage ? <Button disabled={occurrences.isFetchingNextPage} onClick={() => void occurrences.fetchNextPage()}>
      {t(occurrences.isFetchingNextPage ? "table.loadingMore" : "table.loadMore")}
    </Button> : null}
  </DetailDrawer>;
}


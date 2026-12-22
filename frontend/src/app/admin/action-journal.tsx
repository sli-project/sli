import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiResponseError, type ActionItem, type ActionChange } from "../../api/client";
import { Button, DataTable, Icon, PageHeader, PeriodPicker, Select, StateView, periodBounds, type PeriodValue, type TableColumn } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { useTimeZone } from "../../shared/time-zone";
import { auditActionLabel } from "../report-labels";
import { migratedName } from "./notifications-rule-model";
import "./action-journal.css";

const smtpServerLabel: MessageKey = "notify.smtp.host";
const domainLabel: MessageKey = "actions.domain";
const connectAddressLabel: MessageKey = "actions.address";

const settingLabels: Record<string, MessageKey> = {
  assignee: "actions.assignee", classification: "actions.classification", until: "problems.queue.until",
  comment: "actions.comment", text: "actions.text", closed: "actions.closed", reviewed: "actions.reviewed",
  secret: "access.audit.settings.secret",
  role: "access.admin.users.col.role", password: "actions.password", api_key: "actions.apiKey",
  captured_at: "actions.captured", netbios_name: "actions.netbios", is_archived: "actions.archive",
  domain: domainLabel, connect_address: connectAddressLabel, dc_audit_groups: "actions.groups",
  "storage.event_retention_days": "operations.retention.events",
  "security.problem_autoclose_days": "notify.autoclose.label",
  "server.timezone": "access.audit.snapshotScheduleTimeZone",
  "reports.domain_fqdn": "platformSettings.report_domain.title",
  "ad.snapshot_history_days": "plugins.sli.ad.settings.ad.snapshot_history_days.label",
  "ad.password_max_age_days": "plugins.sli.ad.settings.ad.password_max_age_days.label",
  "ad.inactivity_days": "plugins.sli.ad.settings.ad.inactivity_days.label",
  "ad.service_account_exceptions": "platformSettings.service_exceptions.title",
  "windows_auth.distributed_window_hours": "platformSettings.spray.distributed_window_hours.title",
  "windows_auth.distributed_min_accounts": "platformSettings.spray.distributed_min_accounts.title",
  "windows_auth.distributed_min_sources": "platformSettings.spray.distributed_min_sources.title",
  "windows_auth.distributed_max_failures_per_account": "platformSettings.spray.distributed_max_failures_per_account.title",
  "security.working_time": "platformSettings.working_time.title",
  "file_audit.excluded_accounts": "plugins.sli.file-audit.settings.excluded_accounts.label",
  "workstations.evidence_retention_days": "plugins.sli.workstations.settings.workstations.evidence_retention_days.label",
  "workstations.logon_policy": "plugins.sli.workstations.settings.workstations.logon_policy.label",
  "interval_seconds": "agents.interval", "batch_size": "agents.batch", "rate_limit_per_minute": "agents.rate",
  "spool_max_bytes": "agents.spool", "state": "agents.collection", "manage_windows_audit": "agents.manageWindowsAudit",
  "manage_domain_root_sacl": "agents.auditSubcategory.domain_root_sacl", "audit_process_command_line": "agents.auditCommandLineConsent",
  "channels": "agents.channels", "initial_read_hours": "agents.initialReadHours", "allow_event_ids": "actions.codes",
  "families": "agents.familySettings", "family_filters": "agents.eventFilters", "rate_limits": "agents.eventRates",
  "rate_window_seconds": "agents.rateWindow", "schedule": "access.audit.settings.schedule",
  "enabled": "notify.enabled", "tls_mode": "notify.tls", "proxy_url": "notify.telegram.proxy",
  "chat_name": "notify.destination", "telegram_token": "notify.telegram.token", "smtp_password": "notify.smtp.password",
  "secret_ref": "access.audit.settings.secret", host: smtpServerLabel, "port": "notify.smtp.port",
  "username": "notify.smtp.username", "sender": "notify.smtp.sender", "mailbox": "notify.destination",
  "channel": "notify.channel", "recipient_user_id": "notify.destination", "minimum_severity": "notify.minimumSeverity", "object_kind": "notify.what",
};

const icons = { login: "lock", access: "users", agents: "computer", platform: "settings", storage: "database",
  sources: "entity", detections: "shield", notifications: "bell" } as const;
type Section = keyof typeof icons;
const sectionName = (key: string) => key === "problems" || key === "workstations" ? t(`actions.${key}`)
  : Object.hasOwn(icons, key) ? t(('actions.' + key) as MessageKey) : "SLI";
const resultName = (value: ActionItem["result"]) => t(('actions.' + value) as MessageKey);
const fieldName = (field: string) => t(Object.hasOwn(settingLabels, field) ? settingLabels[field] : "actions.setting");
const objectName = (item: ActionItem) => item.object_kind === "problem_autoclose" ? t("actions.problems")
  : !item.object_name && (item.object_kind === "problem"
  || item.object_kind === "notification_template" || item.object_kind === "notification_channel")
  ? t(`actions.${item.object_kind}`) : item.object_kind === "platform_setting" ? fieldName(item.object_key)
  : item.object_kind === "notification_migrated_rule" ? migratedName(item.object_name) : item.object_name;
const who = (item: ActionItem) => item.actor_kind === "telegram" ? "Telegram: " + item.actor_name : item.actor_name;
const actionName = (item: ActionItem) => {
  if (item.action === "login") return item.result === "done" ? t("actions.loginOk")
    : t("actions.failedLogin") + (item.attempts ? " ×" + item.attempts : "");
  if (["backup", "restore", "api_key_issued", "api_key_revoked", "sigma_enabled", "sigma_disabled", "audit_plan",
    "problem_decision", "problem_exclusion_added", "problem_exclusion_removed", "notification_template_saved",
    "notification_template_reset", "notification_channel_update", "notification_test", "problems_autoclosed"].includes(item.action))
    return t(("actions." + item.action) as MessageKey);
  if (item.action === "initial_admin_password_changed") return t("access.audit.actions.initial_admin_password_changed");
  const label = auditActionLabel(item.action, item.object_key);
  return item.result !== "done" ? t("access.audit.attemptFailed", { action: label }) : label;
};

function valueText(field: string, value?: string | null) {
  if (value == null) return "—";
  if (field === "state" && ["new", "active", "deferred", "closed", "false_positive"].includes(value))
    return t(("problems.queue.state." + value) as MessageKey);
  if (field === "classification" && ["fixed", "expected", "false_positive"].includes(value))
    return t(("problems.queue.reason." + value) as MessageKey);
  if (field === "role") {
    if (value === "admin") return t("access.admin.roles.admin.label");
    if (value === "operator") return t("access.people.role.operator");
    if (value === "viewer") return t("access.people.role.viewer");
  }
  return value === "true" ? t("actions.yes") : value === "false" ? t("actions.no") : value;
}

function changeText(change: ActionChange, section: string) {
  const parts: string[] = [];
  for (const key of ["added", "removed"] as const) {
    const delta = change[key];
    if (delta?.count) parts.push(t(key === "added" ? "actions.added" : "actions.removed", { count: delta.count })
      + (delta.names.length ? ": " + delta.names.join(", ") : "") + (delta.names.length < delta.count ? "…" : ""));
  }
  return {
    field: section === "problems" && change.field === "state" ? t("actions.state") : fieldName(change.field),
    before: change.redacted ? "—" : valueText(change.field, change.before),
    after: change.redacted ? t("access.audit.settings.changed") : parts.join("; ") || valueText(change.field, change.after),
  };
}

const detailColumns = (): TableColumn<ReturnType<typeof changeText>>[] => [
  { key: "field", label: t("actions.field"), wrap: true },
  { key: "before", label: t("actions.before"), wrap: true },
  { key: "after", label: t("actions.after"), wrap: true },
];

export function journalCsvCell(input: string) {
  const value = Array.from(input.replace(/[\u0000-\u001f\u007f]/g, " ")).slice(0, 1024).join("");
  const prefix = /^[\s\u200b-\u200f]*[=+\-@＝＋－＠]/u.test(value) ? "'" : "";
  return '"' + prefix + value.replaceAll('"', '""') + '"';
}

function csvRow(values: string[]) {
  return values.map(journalCsvCell).join(",") + "\r\n";
}

function details(item: ActionItem) {
  if (!item.changes.length) return t("actions.noChanges");
  const rows = item.changes.map(change => changeText(change, item.section));
  return <DataTable compact columns={detailColumns()} rows={rows} rowKey={row => String(rows.indexOf(row))}
    caption={t("actions.details")} showFooter={false} stickyHeader={false}/>;
}

export function ActionJournalPage() {
  const { timeZone } = useTimeZone();
  const [period, setPeriod] = useState<PeriodValue>({ preset: "24h" });
  const bounds = useMemo(() => periodBounds(period), [period]);
  const [page, setPage] = useState(0);
  const [actors, setActors] = useState<string[]>([]);
  const [section, setSection] = useState("");
  const [result, setResult] = useState("");
  const [search, setSearch] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [exportState, setExport] = useState<"idle" | "busy" | "error">("idle");
  const changePage = (index = 0) => { setPage(index); setExpanded(null); };
  const params = (index: number) => {
    const query = new URLSearchParams({ ...bounds, page: String(index), q: search, section, result });
    for (const actor of actors) query.append("actor", actor);
    return query;
  };
  const journal = useQuery({
    queryKey: ["action-journal", params(page).toString()], queryFn: () => api.actionJournal(params(page)),
    enabled: !!bounds, retry: false,
  });
  const toggle = (row: ActionItem) => setExpanded(expanded === String(row.id) ? null : String(row.id));
  const when = (row: ActionItem, full = false) => formatDateTime(row.occurred_at, timeZone, { withYear: full, seconds: true });
  const columns: TableColumn<ActionItem>[] = [
    { key: "occurred_at", label: t("access.center.col.time"), render: row =>
      <button className="sli-ds-table__disclosure" type="button" aria-expanded={expanded === String(row.id)}
        onClick={event => { event.stopPropagation(); toggle(row); }} title={when(row, true)}><Icon name="chevron"/>{when(row)}</button> },
    { key: "actor_name", label: t("actions.actor"), wrap: true, render: row => <>{who(row)}{row.ip && <small>{row.ip}</small>}</> },
    { key: "section", label: t("actions.section"), render: row => sectionName(row.section) },
    { key: "action", label: t("access.audit.action"), wrap: true, render: row => <>
      <span data-section-icon title={sectionName(row.section)} aria-label={sectionName(row.section)} role="img">
        <Icon name={Object.hasOwn(icons, row.section) ? icons[row.section as Section] : "events"}/></span>{actionName(row)}
      {row.action === "problems_autoclosed" && row.changes.map(change => change.field === "closed" && change.after && !change.redacted
        ? <small key={change.field}>{t("actions.closed")}: {change.after}</small> : null)}</> },
    { key: "object_name", label: t("actions.object"), wrap: true, render: row =>
      row.link && /^\/app\/[a-z0-9./?=_-]+$/i.test(row.link) && !row.link.includes("..")
        ? <a href={row.link} onClick={event => event.stopPropagation()}>{objectName(row)}</a> : objectName(row) },
    { key: "result", label: t("actions.result"), render: row => resultName(row.result) },
  ];
  async function download() {
    setExport("busy");
    try {
      const chunks = ["\uFEFF", csvRow([...columns.map(c => c.label), "IP", ...detailColumns().map(c => c.label)])];
      for (let i = 0; ; i++) {
        const batch = await api.actionJournal(params(i));
        for (const item of batch.items) {
          const cells = [when(item, true), who(item), sectionName(item.section), actionName(item), objectName(item), resultName(item.result), item.ip ?? ""];
          if (!item.changes.length) chunks.push(csvRow([...cells, "", "", ""]));
          for (const change of item.changes) chunks.push(csvRow([...cells, ...Object.values(changeText(change, item.section))]));
        }
        if (!batch.more) break;
      }
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob(chunks, { type: "text/csv;charset=utf-8" }));
      a.download = "action-journal.csv";
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(a.href), 0);
      setExport("idle");
    } catch { setExport("error"); }
  }

  const actorOptions = [...new Set([...(journal.data?.actors ?? []), ...actors, "SLI", "agent"])]
    .map(value => ({ value, label: value === "agent" ? t("actions.agent") : value }));
  return <section className="sli-ds-report" data-action-journal="">
    <PageHeader title={t("actions.title")} actions={<>
      <PeriodPicker value={period} presets={["24h", "7d", "30d", "custom"]} onChange={v => { setPeriod(v); changePage(); }}/>
      <Button disabled={!journal.data?.items.length || exportState === "busy"} onClick={() => void download()}>{t("actions.export")}</Button>
    </>}/>
    {exportState === "error" && <div role="alert">{t("actions.exportError")}</div>}
    <div className="sli-ds-list-filters" role="search">
      <input type="search" aria-label={t("actions.search")} placeholder={t("actions.search")} maxLength={160} value={search}
        onChange={e => { setSearch(e.target.value); changePage(); }}/>
      <Select label={t("actions.actor")} multiple value={actors} options={actorOptions} onChange={v => { setActors(v); changePage(); }}/>
      <Select label={t("actions.section")} value={section} onChange={v => { setSection(v); changePage(); }}
        options={[{ value: "", label: t("actions.section") }, ...Object.keys(icons).map(value => ({ value, label: sectionName(value) }))]}/>
      <Select label={t("actions.result")} value={result} onChange={v => { setResult(v); changePage(); }}
        options={[{ value: "", label: t("actions.result") }, ...(["done", "denied", "error"] as const).map(value => ({ value, label: resultName(value) }))]}/>
    </div>
    {!bounds ? null : journal.isLoading ? <StateView state="loading" skeleton="table"/>
      : journal.error instanceof ApiResponseError && journal.error.status === 403 ? <StateView state="denied"/>
      : journal.isError || !journal.data ? <StateView state="unavailable" detail={t("actions.loadError")} onRetry={() => void journal.refetch()}/>
      : !journal.data.items.length ? <div>{t(search || actors.length || section || result ? "actions.noMatch" : "actions.empty")}</div>
      : <DataTable compact columns={columns} rows={journal.data.items} rowKey={row => String(row.id)} caption={t("actions.title")}
        onRowClick={toggle} selectedKey={expanded} renderExpandedRow={details}
        pagination={{ start: page * 50 + 1, onPrevious: page ? () => changePage(page - 1) : undefined,
          onNext: journal.data.more ? () => changePage(page + 1) : undefined, pageLabel: t("actions.page", { page: page + 1 }) }}/>}
  </section>;
}

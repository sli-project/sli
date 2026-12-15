import { Select } from "../../design-system/Select";
import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiResponseError, type AuthUserInventory, type V4AccessAuditItem } from "../../api/client";
import { Button, Checkbox, DataTable, DetailDrawer, FactList, PageHeader, StateView, Tabs, TabList, TabPanel, useOverlays, type TableColumn } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { EMPTY_VALUE } from "../../shared/format";
import { useTimeZone } from "../App";
import { bootstrapEffectiveRole } from "../access-control";
import { auditActionLabel, auditReasonLabel } from "../report-labels";
import { useReportTitles } from "../report-titles";
import { filterAccounts } from "./account-filter";
import { agentModuleName } from "./agent-actions";

type User = AuthUserInventory["items"][number];
type AuditEntry = V4AccessAuditItem & { occurrences?: V4AccessAuditItem[] | null };
type Editor = { mode: "create" } | { mode: "details" | "role" | "password"; user: User };

const smtpServerLabel: MessageKey = "notify.smtp.host";

const settingLabels: Record<string, MessageKey> = {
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
  "channels": "agents.channels", "initial_read_hours": "agents.initialReadHours", "allow_event_ids": "agents.allowIds",
  "families": "agents.familySettings", "family_filters": "agents.eventFilters", "rate_limits": "agents.eventRates",
  "rate_window_seconds": "agents.rateWindow", "schedule": "access.audit.settings.schedule",
  "enabled": "notify.enabled", "tls_mode": "notify.tls", "proxy_url": "notify.telegram.proxy",
  "chat_name": "notify.destination", "telegram_token": "notify.telegram.token", "smtp_password": "notify.smtp.password",
  "secret_ref": "access.audit.settings.secret", host: smtpServerLabel, "port": "notify.smtp.port",
  "username": "notify.smtp.username", "sender": "notify.smtp.sender", "mailbox": "notify.destination",
  "channel": "notify.channel", "recipient_user_id": "notify.destination", "minimum_severity": "notify.minimumSeverity", "object_kind": "notify.what",
};

const pluginLabels: Record<string, MessageKey> = {
  "sli.ad": "plugins.sli.ad.name",
  "sli.file-audit": "plugins.sli.file-audit.name",
  "sli.workstations": "agents.moduleWorkstations",
};

const familyLabels: Record<string, MessageKey> = {
  logons: "agents.family.logons",
  processes: "agents.family.processes",
  usb: "agents.family.usb",
  local_admins: "agents.family.local_admins",
  protection: "agents.family.protection",
};

function auditOutcomeLabel(outcome?: string | null): string {
  if (outcome === "ok") return t("access.center.outcome.ok");
  if (outcome === "denied") return t("access.center.effect.denied");
  if (outcome === "failed" || outcome === "failure" || outcome === "error") return t("operations.actions.sectionStatusFailed");
  return outcome || EMPTY_VALUE;
}

function channelName(value: unknown) {
  return value === "telegram" || value === "smtp" ? t(`reports.v2.notifications.channels.columns.kind.labels.${value}`) : null;
}

function settingValue(setting: string, value: unknown, username: (id: number) => string): string {
  if (value == null || value === "") return EMPTY_VALUE;
  if (setting === "recipient_user_id") return typeof value === "number" ? username(value) : EMPTY_VALUE;
  if (setting === "channel") return channelName(value) ?? EMPTY_VALUE;
  if (setting === "object_kind" && (value === "system_status" || value === "semantic_finding"))
    return t(value === "system_status" ? "notify.systemFailures" : "notify.publishedProblems");
  if (setting === "minimum_severity" && (value === "low" || value === "medium" || value === "high" || value === "critical"))
    return t(`shell.severity.${value}`);
  if (typeof value === "boolean") return t(value ? "agents.on" : "agents.off");
  if (typeof value === "number") return String(value);
  if (typeof value === "string") return value.slice(0, 253);
  if (Array.isArray(value)) return value.filter((item) => Number.isFinite(item)).join(", ") || EMPTY_VALUE;
  if (typeof value !== "object") return EMPTY_VALUE;
  const fields = value as Record<string, unknown>;
  if (setting === "channels") {
    return Object.keys(fields).filter((key) => fields[key] === true).join(", ").slice(0, 253) || EMPTY_VALUE;
  }
  if (setting === "families") {
    return Object.keys(fields)
      .filter((key) => fields[key] === true)
      .map((key) => (Object.hasOwn(familyLabels, key) ? t(familyLabels[key]) : key))
      .join(", ")
      .slice(0, 253) || EMPTY_VALUE;
  }
  if (setting === "rate_limits") return Object.entries(fields).filter(([id, limit]) => /^\d+$/.test(id) && Number.isFinite(limit))
    .map(([id, limit]) => `${id} = ${limit}`).join(", ").slice(0, 253) || EMPTY_VALUE;
  if (setting === "schedule" || setting === "security.working_time") {
    return [fields.timezone, fields.start && fields.end ? `${fields.start}–${fields.end}` : null,
      Array.isArray(fields.hours) ? fields.hours.filter(Number.isFinite).join(", ") : null].filter(Boolean).join(" · ").slice(0, 253) || EMPTY_VALUE;
  }
  return EMPTY_VALUE;
}

function settingFacts(item: V4AccessAuditItem, username: (id: number) => string) {
  const facts: { label: string; value: string }[] = [];
  const changes = item.details_json?.changes;
  if (!Array.isArray(changes)) return facts;
  for (const change of changes) {
    if (!change || typeof change.setting !== "string" || !Object.hasOwn(settingLabels, change.setting)) continue;
    const setting: string = change.setting;
    const recipient = typeof change.recipient === "number" ? username(change.recipient) : null;
    const label = [t(settingLabels[setting]), recipient].filter(Boolean).join(" · ");
    const value = change.secret === true || change.redacted === true || ["telegram_token", "smtp_password", "secret_ref"].includes(setting)
      ? t("access.audit.settings.changed")
      : `${settingValue(setting, change.previous, username)} → ${settingValue(setting, change.value, username)}`;
    facts.push({ label, value });
  }
  return facts;
}

function userRole(role: string) {
  if (role === "admin") return t("access.admin.roles.admin.label");
  if (role === "viewer") return t("access.people.role.viewer");
  if (role === "operator") return t("access.people.role.operator");
  return role || EMPTY_VALUE;
}

/** The user endpoint requires both the admin role and access.manage. */
export function AccessUsersContent() {
  const bootstrap = useQuery({ queryKey: ["bootstrap"], queryFn: api.bootstrap, staleTime: 60_000 });
  const canManage = bootstrapEffectiveRole(bootstrap.data) === "admin";
  const inventory = useQuery({ queryKey: ["admin-users"], queryFn: api.adminUsers, enabled: canManage, refetchOnWindowFocus: false });
  const [tab, setTab] = useState("users");
  const [collapse, setCollapse] = useState(true);
  const audit = useQuery({ queryKey: ["v4", "access-audit", collapse], queryFn: () => api.v4AccessJournal(collapse), enabled: canManage && tab === "audit" });
  const client = useQueryClient();
  const { openModal, closeModal } = useOverlays();
  const { timeZone } = useTimeZone();
  const reportTitle = useReportTitles();
  const [editor, setEditor] = useState<Editor | null>(null);
  const [auditItem, setAuditItem] = useState<AuditEntry | null>(null);
  const [original, setOriginal] = useState<V4AccessAuditItem | null>(null);
  const refresh = () => {
    void client.invalidateQueries({ queryKey: ["admin-users"] });
    void client.invalidateQueries({ queryKey: ["v4", "access-audit"] });
  };
  const toggle = useMutation({
    mutationFn: (user: User) => api.updateUser(user.id, { is_active: !user.is_active }),
    onSuccess: (_result, user) => {
      client.setQueryData<AuthUserInventory>(["admin-users"], (data) => data && ({
        ...data, items: data.items.map((item) => item.id === user.id ? { ...item, is_active: !user.is_active } : item),
      }));
      refresh();
    },
  });
  const title = t("access.people.title");
  if (bootstrap.isLoading) return <section className="sli-ds-report"><PageHeader title={title}/><StateView state="loading" skeleton="table"/></section>;
  if (bootstrap.isError || !bootstrap.data) return <section className="sli-ds-report"><PageHeader title={title}/><StateView state="unavailable" detail={t("access.people.error.users")} onRetry={() => void bootstrap.refetch()}/></section>;
  if (!canManage) return <section className="sli-ds-report"><PageHeader title={title}/><StateView state="denied" detail={t("access.admin.error.denied")}/></section>;

  const openEditor = (next: Editor) => { toggle.reset(); setEditor(next); };
  const toggleUser = (user: User) => {
    const disabling = user.is_active;
    const actionLabel = t(disabling ? "access.admin.action.disable" : "access.admin.action.enable");
    openModal({
      title: actionLabel,
      body: <p>{t("access.admin.confirm.toggleUser", { action: actionLabel, username: user.username })}</p>,
      footer: <>
        <Button onClick={closeModal}>{t("access.admin.button.cancel")}</Button>
        <Button variant="primary" data-danger={disabling || undefined} onClick={() => { closeModal(); toggle.mutate(user); }}>{actionLabel}</Button>
      </>,
    });
  };
  const users = filterAccounts(inventory.data?.items ?? [], "people");
  const username = (id?: number | null) => inventory.data?.items.find(user => user.id === id)?.username ?? EMPTY_VALUE;
  const auditActor = (item: V4AccessAuditItem) => {
    if (item.actor_type === "system" || (item.actor_type === "local" && item.actor_id == null)) return "SLI";
    if (item.actor_type === "session" && typeof item.details_json?.actor_name === "string") return item.details_json.actor_name;
    return item.actor_type === "user" || item.actor_type === "session" ? username(item.actor_id) : EMPTY_VALUE;
  };
  const auditAction = (item: V4AccessAuditItem) => {
    const action = auditActionLabel(item.action, item.target_key);
    return item.outcome === "failed" && item.subject_type === "user" ? t("access.audit.attemptFailed", { action }) : action;
  };
  const auditTarget = (item: V4AccessAuditItem) => {
    const details = item.details_json;
    if (item.action === "workstation_software_review_changed") {
      const names = [details?.software_name, details?.hostname]
        .flatMap(value => typeof value === "string" && value.trim() ? [value.trim().slice(0, 253)] : []);
      return names.join(" · ") || EMPTY_VALUE;
    }
    if (item.target_type === "notification_channel") return channelName(item.target_key) ?? EMPTY_VALUE;
    if (item.target_type === "agent") {
      const name = typeof details?.object_name === "string" && details.object_name.trim() ? details.object_name.slice(0, 253) : t("agents.title");
      return typeof details?.module_id === "string" ? `${name} · ${agentModuleName(details.module_id)}` : name;
    }
    if (item.target_type === "notification" && item.action === "notification_subscription_update")
      return [t("notify.rules"), channelName(details?.channel), typeof details?.recipient === "number" ? username(details.recipient) : null].filter(Boolean).join(" · ");
    if (item.target_type === "platform_setting" && item.target_key && Object.hasOwn(settingLabels, item.target_key)) {
      const key = item.target_key;
      const plugin = details?.plugin_id;
      const moduleName = typeof plugin === "string" && Object.hasOwn(pluginLabels, plugin) ? t(pluginLabels[plugin])
        : /^(ad|windows_auth)\./.test(key) || key === "reports.domain_fqdn" ? t("plugins.sli.ad.name")
        : key.startsWith("workstations.") ? t("agents.moduleWorkstations")
        : key.startsWith("file_audit.") ? t("plugins.sli.file-audit.name") : "SLI";
      return moduleName + " · " + t(settingLabels[key]);
    }
    if (item.subject_type === "user" && !item.target_key && typeof details?.account_name === "string")
      return details.account_name;
    return item.subject_type === "user" && !item.target_key ? username(item.subject_id)
      : item.target_key ? reportTitle(item.target_key, EMPTY_VALUE) : EMPTY_VALUE;
  };
  const date = (value?: string | null) => <span title={formatDateTime(value, timeZone)}>{formatDateTime(value, timeZone, { withYear: false })}</span>;
  const userColumns: TableColumn<User>[] = [
    { key: "username", label: t("access.people.name") },
    { key: "role", label: t("access.admin.users.col.role"), render: user => userRole(user.role) },
    { key: "is_active", label: t("access.people.status"), render: user => t(user.is_active ? "access.admin.status.active" : "access.admin.status.disabled") },
    { key: "last_login_at", label: t("access.admin.users.col.lastLogin"), render: user => user.last_login_at ? date(user.last_login_at) : t("access.people.neverSignedIn") },
  ];
  const actionLines = (item: V4AccessAuditItem) => {
    const changes = settingFacts(item, username);
    return changes.length ? changes.map(({ label, value }) => label + " · " + value) : [auditAction(item)];
  };
  // Server groups can still differ by hidden IDs, addresses or metadata.
  // Rebuild from originals so interleaved groups retain their first and last times.
  const auditRows: AuditEntry[] = [];
  if (collapse) {
    const groups = new Map<string, AuditEntry>();
    const originals = (audit.data?.items ?? []).flatMap(item => item.occurrences?.length ? item.occurrences : [item]);
    originals.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
    for (const item of originals) {
      const key = JSON.stringify([auditActor(item), actionLines(item), auditTarget(item)]);
      const group = groups.get(key);
      if (group) {
        (group.occurrences ??= [{ ...group }]).push(item);
      } else {
        const row = { ...item };
        groups.set(key, row);
        auditRows.push(row);
      }
    }
  } else {
    auditRows.push(...(audit.data?.items ?? []));
  }
  const auditColumns: TableColumn<AuditEntry>[] = [
    { key: "created_at", label: t(collapse ? "journal.last" : "access.center.col.time"), render: item => date(item.created_at) },
    { key: "actor_id", label: t("access.people.audit.actor"), render: auditActor },
    { key: "action", label: t("access.audit.action"), wrap: true, render: item => actionLines(item).map((line, index) => <div key={index}>{line}</div>) },
    { key: "target_key", label: t("access.people.audit.object"), wrap: true, render: auditTarget },
  ];
  if (collapse && auditRows.some((item) => item.occurrences?.length)) auditColumns.push(
    { key: "count", label: t("journal.count"), render: (item) => item.occurrences?.length ?? 1 },
    { key: "first", label: t("journal.first"), render: (item) => date(item.occurrences?.at(-1)?.created_at ?? item.created_at) },
  );
  const selected = original ?? auditItem;
  const currentEditor = editor?.mode === "details"
    ? { ...editor, user: users.find((user) => user.id === editor.user.id) ?? editor.user }
    : editor;
  const add = <button type="button" className="sli-ds-button" data-variant="primary" onClick={() => openEditor({ mode: "create" })}>{t("access.people.add")}</button>;
  return <section className="sli-ds-report">
    <PageHeader title={title} actions={<>
      <a className="sli-ds-button" href="/app/access-requests">{t("shell.nav.access-requests")}</a>
      {add}
    </>}/>
    <Tabs items={[{ key: "users", label: t("access.people.accounts") }, { key: "audit", label: t("access.people.audit.title") }]} active={tab} onChange={setTab}>
      <TabList label={title}/>
      <TabPanel>{tab === "users" ? <>
        {inventory.isLoading ? <StateView state="loading" skeleton="table"/>
          : inventory.isError || !inventory.data ? <StateView state="unavailable" detail={t("access.people.error.users")} onRetry={() => void inventory.refetch()}/>
            : users.length ? <DataTable localPagination columns={userColumns} rows={users} rowKey={user => String(user.id)} caption={title} onRowClick={user => openEditor({ mode: "details", user })}/>
              : <div>{t("access.people.empty")}</div>}
      </> : <>
        <Checkbox checked={collapse} onChange={(event) => setCollapse(event.target.checked)}>{t("journal.collapse")}</Checkbox>
        {audit.isLoading ? <StateView state="loading" skeleton="table"/>
          : audit.isError || !audit.data ? <StateView state="unavailable" detail={t("access.people.error.audit")} onRetry={() => void audit.refetch()}/>
            : audit.data.items.length ? <DataTable localPagination columns={auditColumns} rows={auditRows} rowKey={item => String(item.id)} caption={t("access.people.audit.title")}
              onRowClick={(item) => { setOriginal(null); setAuditItem(item); }}/>
              : <div>{t("access.people.audit.empty")}</div>}
      </>}</TabPanel>
    </Tabs>
    {currentEditor ? <UserDrawer
      key={currentEditor.mode === "create" ? "create" : `${currentEditor.mode}:${currentEditor.user.id}`} editor={currentEditor}
      onClose={() => setEditor(null)} onSaved={refresh} onEdit={openEditor} onToggle={toggleUser} toggling={toggle.isPending}
      statusError={toggle.isError && currentEditor.mode !== "create" && toggle.variables?.id === currentEditor.user.id}/> : null}
    {auditItem && selected ? <DetailDrawer open title={auditAction(auditItem)} onClose={() => { setAuditItem(null); setOriginal(null); }}>
      <FactList facts={[
        { label: t("access.center.col.time"), value: formatDateTime(selected.created_at, timeZone) },
        { label: t("access.people.audit.actor"), value: auditActor(selected) },
        { label: t("access.people.audit.object"), value: auditTarget(selected) },
        ...settingFacts(selected, username),
        { label: t("access.center.audit.basis"), value: selected.reason?.trim() ? auditReasonLabel(selected.reason) : EMPTY_VALUE },
        { label: t("access.center.col.outcome"), value: auditOutcomeLabel(selected.outcome) },
      ]}/>
      {auditItem.occurrences?.length ? <DataTable localPagination rows={auditItem.occurrences} rowKey={(item) => String(item.id)}
        caption={t("journal.records")} columns={[
          { key: "created_at", label: t("access.center.col.time"), render: (item) => <Button variant="ghost" aria-pressed={selected.id === item.id} onClick={() => setOriginal(item)}>
            {formatDateTime(item.created_at, timeZone)}
          </Button> },
        ]}/> : null}
    </DetailDrawer> : null}
  </section>;
}

function UserDrawer({ editor, onClose, onSaved, onEdit, onToggle, toggling, statusError }: {
  editor: Editor; onClose: () => void; onSaved: () => void; onEdit: (editor: Editor) => void;
  onToggle: (user: User) => void; toggling: boolean; statusError: boolean;
}) {
  const { timeZone } = useTimeZone();
  const { openModal, closeModal } = useOverlays();
  const user = editor.mode === "create" ? undefined : editor.user;
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState(user?.role ?? "viewer");
  const [savedRole, setSavedRole] = useState(user?.role ?? "viewer");
  const [savedAt, setSavedAt] = useState<Date | null>(null);
  const [createdPassword, setCreatedPassword] = useState<string | null>(null);
  const [copyState, setCopyState] = useState<"copied" | "error" | null>(null);
  const create = useMutation({ mutationFn: api.createUser, onSuccess: (_result, body) => { setCreatedPassword(body.password); setPassword(""); onSaved(); } });
  const changeRole = useMutation({ mutationFn: (next: string) => api.updateUser(user!.id, { role: next }), onSuccess: (_result, next) => { setSavedRole(next); setSavedAt(new Date()); onSaved(); } });
  const reset = useMutation({ mutationFn: (next: string) => api.resetUserPassword(user!.id, next), onSuccess: () => { setPassword(""); setSavedAt(new Date()); onSaved(); } });
  const title = editor.mode === "create" ? t("access.people.add") : editor.mode === "role" ? t("access.people.changeRole") : editor.mode === "password" ? t("access.admin.action.resetPassword") : user!.username;
  const pending = create.isPending || changeRole.isPending || reset.isPending;
  const passwordRejected = create.error instanceof ApiResponseError && create.error.code === "password_must_be_at_least_12_characters";
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (pending) return;
    if (editor.mode === "create") create.mutate({ username: username.trim(), password, role });
    if (editor.mode === "role") changeRole.mutate(role);
    if (editor.mode === "password") {
      openModal({
        title: t("access.admin.action.resetPassword"),
        body: <p>{t("access.admin.confirm.resetPassword", { username: user!.username })}</p>,
        footer: <>
          <Button onClick={closeModal}>{t("access.admin.button.cancel")}</Button>
          <Button variant="primary" data-danger onClick={() => { closeModal(); reset.mutate(password); }}>{t("access.admin.button.confirmReset")}</Button>
        </>,
      });
    }
  };
  const copy = async () => {
    try { await navigator.clipboard.writeText(createdPassword!); setCopyState("copied"); }
    catch { setCopyState("error"); }
  };
  const roleOptions = [{ value: "viewer", label: userRole("viewer") }, { value: "admin", label: userRole("admin") }];
  return <DetailDrawer open title={title} subtitle={editor.mode !== "details" ? user?.username : undefined} onClose={onClose}
    footer={editor.mode === "details" ? <>
      <Button disabled={toggling} onClick={() => onEdit({ mode: "role", user: editor.user })}>{t("access.people.changeRole")}</Button>
      <Button disabled={!editor.user.is_active || toggling} onClick={() => onEdit({ mode: "password", user: editor.user })}>{t("access.admin.action.resetPassword")}</Button>
      <Button disabled={toggling} onClick={() => onToggle(editor.user)}>{t(editor.user.is_active ? "access.admin.action.disable" : "access.admin.action.enable")}</Button>
    </> : !createdPassword ? <>
      {user ? <Button onClick={() => onEdit({ mode: "details", user })}>{t("access.people.backToUser")}</Button> : null}
      <button type="submit" form="access-user-editor" className="sli-ds-button" data-variant="primary"
        disabled={pending || (editor.mode === "role" ? role === savedRole : password.length < 12 || (editor.mode === "create" && !username.trim()))}>{t("access.people.save")}</button>
    </> : undefined}>
    {editor.mode === "details" ? <FactList facts={[
      { label: t("access.admin.users.col.role"), value: userRole(user!.role) },
      { label: t("access.people.status"), value: <>{t(user!.is_active ? "access.admin.status.active" : "access.admin.status.disabled")}{statusError ? <p className="sli-ds-field__error" role="alert">{t("access.admin.error.updateUser")}</p> : null}</> },
      { label: t("access.admin.users.col.lastLogin"), value: user!.last_login_at ? formatDateTime(user!.last_login_at, timeZone) : t("access.people.neverSignedIn") },
    ]}/> : createdPassword ? <div className="sli-ds-report__views">
      <div className="sli-ds-field"><label htmlFor="created-user-password">{t("access.admin.field.password")}</label><input id="created-user-password" readOnly value={createdPassword}/></div>
      <button type="button" className="sli-ds-button" onClick={() => void copy()}>{t("access.people.copy")}</button>
      {copyState ? <span role="status">{t(copyState === "copied" ? "access.people.copied" : "access.people.copyError")}</span> : null}
    </div> : <form id="access-user-editor" aria-label={title} className="sli-ds-report__views" onSubmit={submit}>
      {editor.mode === "create" ? <div className="sli-ds-field"><label htmlFor="access-user-name">{t("access.people.name")}</label>
        <input id="access-user-name" autoComplete="username" required minLength={3} maxLength={64} pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{2,63}" value={username} disabled={pending} onChange={event => setUsername(event.target.value)}/>
        {create.isError && !passwordRejected ? <p className="sli-ds-field__error" role="alert">{t("access.people.error.create")}</p> : null}
      </div> : null}
      {editor.mode === "create" || editor.mode === "role" ? <div className="sli-ds-field" data-width="compact"><label htmlFor="access-user-role">{t("access.admin.field.role")}</label>
        <Select label={t("access.admin.field.role")} id="access-user-role" value={role} disabled={pending} onChange={(selectedValue) => setRole(selectedValue)}
          options={[...(savedRole === "operator" ? [{ value: "operator", label: userRole("operator"), disabled: true }] : []), ...(roleOptions ?? [])]}/>
        {changeRole.isError ? <p className="sli-ds-field__error" role="alert">{t("access.admin.error.updateUser")}</p> : null}
      </div> : null}
      {editor.mode === "create" || editor.mode === "password" ? <div className="sli-ds-field"><label htmlFor="access-user-password">{t(editor.mode === "password" ? "access.admin.reset.newPassword" : "access.admin.field.password")}</label>
        <input id="access-user-password" type="password" autoComplete="new-password" required minLength={12} aria-describedby="access-user-password-rule" value={password} disabled={pending} onChange={event => setPassword(event.target.value)}/>
        {passwordRejected ? <span id="access-user-password-rule" className="sli-ds-field__error" role="alert">{t("access.people.error.password")}</span>
          : <span id="access-user-password-rule" className="sli-ds-field__help">{t("access.people.passwordRule")}</span>}
        {reset.isError ? <p className="sli-ds-field__error" role="alert">{t("access.admin.error.resetPassword")}</p> : null}
      </div> : null}
      {editor.mode === "role" ? <DataTable caption={t("access.admin.section.roles")} showFooter={false} wrapCells="all"
        rows={savedRole === "operator" ? ["viewer", "operator", "admin"] as const : ["viewer", "admin"] as const}
        rowKey={(id) => id} columns={[
          { key: "role", label: t("access.admin.field.role"), render: userRole },
          { key: "description", label: t("access.admin.roles.canDo"), render: (id) => t(`access.admin.roles.${id}.description`) },
        ]}/> : null}
      {savedAt ? <span role="status">{t("access.people.saved", { time: formatDateTime(savedAt, timeZone) })}</span> : null}
    </form>}
  </DetailDrawer>;
}

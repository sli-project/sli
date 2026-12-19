import { Select } from "../../design-system/Select";
import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiResponseError, type AuthUserInventory } from "../../api/client";
import { Button, DataTable, DetailDrawer, FactList, PageHeader, StateView, useOverlays, type TableColumn } from "../../design-system";
import { t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { EMPTY_VALUE } from "../../shared/format";
import { useTimeZone } from "../App";
import { bootstrapEffectiveRole } from "../access-control";
import { filterAccounts } from "./account-filter";

type User = AuthUserInventory["items"][number];
type Editor = { mode: "create" } | { mode: "details" | "role" | "password"; user: User };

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
  const client = useQueryClient();
  const { openModal, closeModal } = useOverlays();
  const { timeZone } = useTimeZone();
  const [editor, setEditor] = useState<Editor | null>(null);
  const refresh = () => {
    void client.invalidateQueries({ queryKey: ["admin-users"] });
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
  const date = (value?: string | null) => <span title={formatDateTime(value, timeZone)}>{formatDateTime(value, timeZone, { withYear: false })}</span>;
  const userColumns: TableColumn<User>[] = [
    { key: "username", label: t("access.people.name") },
    { key: "role", label: t("access.admin.users.col.role"), render: user => userRole(user.role) },
    { key: "is_active", label: t("access.people.status"), render: user => t(user.is_active ? "access.admin.status.active" : "access.admin.status.disabled") },
    { key: "last_login_at", label: t("access.admin.users.col.lastLogin"), render: user => user.last_login_at ? date(user.last_login_at) : t("access.people.neverSignedIn") },
  ];
  const currentEditor = editor?.mode === "details"
    ? { ...editor, user: users.find((user) => user.id === editor.user.id) ?? editor.user }
    : editor;
  const add = <button type="button" className="sli-ds-button" data-variant="primary" onClick={() => openEditor({ mode: "create" })}>{t("access.people.add")}</button>;
  return <section className="sli-ds-report">
    <PageHeader title={title} actions={<>
      <a className="sli-ds-button" href="/app/access-requests">{t("shell.nav.access-requests")}</a>
      {add}
    </>}/>
    {inventory.isLoading ? <StateView state="loading" skeleton="table"/>
          : inventory.isError || !inventory.data ? <StateView state="unavailable" detail={t("access.people.error.users")} onRetry={() => void inventory.refetch()}/>
            : users.length ? <DataTable localPagination columns={userColumns} rows={users} rowKey={user => String(user.id)} caption={title} onRowClick={user => openEditor({ mode: "details", user })}/>
              : <div>{t("access.people.empty")}</div>}
    {currentEditor ? <UserDrawer
      key={currentEditor.mode === "create" ? "create" : `${currentEditor.mode}:${currentEditor.user.id}`} editor={currentEditor}
      onClose={() => setEditor(null)} onSaved={refresh} onEdit={openEditor} onToggle={toggleUser} toggling={toggle.isPending}
      statusError={toggle.isError && currentEditor.mode !== "create" && toggle.variables?.id === currentEditor.user.id}/> : null}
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

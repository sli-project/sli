import { Select } from "../../design-system/Select";
import { EMPTY_VALUE } from "../../shared/format";
import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type ApiKeyInventoryItem, type AuthUserInventory } from "../../api/client";
import { Button, DataTable, PageHeader, StateView, useOverlays, type TableColumn } from "../../design-system";
import { formatDateTime } from "../../shared/date-time";
import { useTimeZone } from "../App";
import { bootstrapEffectiveRole } from "../access-control";
import { Badge, FieldError, Note } from "./gate";
import { t, type MessageKey } from "../../i18n";
import { AccountFilterField, filterAccounts, type AccountFilter } from "./account-filter";

type UserRow = AuthUserInventory["items"][number];

// These three role IDs and descriptions are the built-in /api/auth/users contract.
// Unknown role metadata is source data, not a translation guess.
const ROLE_MESSAGES: Record<string, { label: MessageKey; description: MessageKey }> = {
  viewer: { label: "access.people.role.viewer", description: "access.admin.roles.viewer.description" },
  operator: { label: "access.people.role.operator", description: "access.admin.roles.operator.description" },
  admin: { label: "access.admin.roles.admin.label", description: "access.admin.roles.admin.description" },
};

/** Пользователи, роли и ключи API; только роль «Администратор», сервер проверяет повторно. */
export function AdminPage() {
  const { timeZone } = useTimeZone();
  const { openModal, closeModal } = useOverlays();
  const queryClient = useQueryClient();
  const bootstrap = useQuery({ queryKey: ["bootstrap"], queryFn: api.bootstrap, staleTime: 60_000 });
  const canManage = bootstrapEffectiveRole(bootstrap.data) === "admin";
  const inventory = useQuery({ queryKey: ["admin-users"], queryFn: api.adminUsers, enabled: canManage, staleTime: 30_000, refetchOnWindowFocus: false });
  const apiKeys = useQuery({ queryKey: ["admin-api-keys"], queryFn: api.apiKeys, enabled: canManage, staleTime: 30_000, refetchOnWindowFocus: false });
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("viewer");
  const [resetUser, setResetUser] = useState<{ id: number; username: string } | null>(null);
  const [resetPassword, setResetPassword] = useState("");
  const [keyLabel, setKeyLabel] = useState("");
  const [keyRole, setKeyRole] = useState("viewer");
  const [oneTimeToken, setOneTimeToken] = useState<string | null>(null);
  const [accountFilter, setAccountFilter] = useState<AccountFilter>("people");
  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ["admin-users"] });
    void queryClient.invalidateQueries({ queryKey: ["admin-api-keys"] });
  };
  const createUser = useMutation({ mutationFn: api.createUser, onSuccess: () => { setUsername(""); setPassword(""); setRole("viewer"); refresh(); } });
  const updateUser = useMutation({ mutationFn: ({ id, body }: { id: number; body: { role?: string; is_active?: boolean } }) => api.updateUser(id, body), onSuccess: refresh });
  const passwordReset = useMutation({ mutationFn: ({ id, password: next }: { id: number; password: string }) => api.resetUserPassword(id, next), onSuccess: () => { setResetPassword(""); setResetUser(null); refresh(); } });
  const createApiKey = useMutation({ mutationFn: api.createApiKey, onSuccess: (result) => { setKeyLabel(""); setKeyRole("viewer"); setOneTimeToken(result.token); refresh(); } });
  const revokeApiKey = useMutation({ mutationFn: api.revokeApiKey, onSuccess: refresh });

  const title = t("access.admin.title");
  if (bootstrap.isLoading) return <section className="sli-ds-report"><PageHeader title={title}/><StateView state="loading"/></section>;
  if (bootstrap.isError || !bootstrap.data) return <section className="sli-ds-report"><PageHeader title={title}/><StateView state="unavailable" detail={t("access.admin.error.unavailable")} onRetry={() => void bootstrap.refetch()}/></section>;
  if (!canManage) return <section className="sli-ds-report"><PageHeader title={title}/><StateView state="denied" detail={t("access.admin.error.denied")}/></section>;
  if (inventory.isLoading) return <section className="sli-ds-report"><PageHeader title={title}/><StateView state="loading"/></section>;
  if (inventory.isError || !inventory.data) return <section className="sli-ds-report"><PageHeader title={title}/><StateView state="unavailable" detail={t("access.admin.error.unavailable")} onRetry={() => void inventory.refetch()}/></section>;

  const roles = inventory.data.roles.map((role) => Object.hasOwn(ROLE_MESSAGES, role.id)
    ? { ...role, label: t(ROLE_MESSAGES[role.id].label), description: t(ROLE_MESSAGES[role.id].description) }
    : role);
  const roleLabel = (roleId: string) => roles.find((item) => item.id === roleId)?.label ?? roleId;
  const confirmAction = (modalTitle: string, message: string, confirmLabel: string, onConfirm: () => void, danger = false) => {
    openModal({
      title: modalTitle,
      body: <p>{message}</p>,
      footer: <>
        <Button onClick={closeModal}>{t("access.admin.button.cancel")}</Button>
        <Button variant="primary" data-danger={danger || undefined} onClick={() => { closeModal(); onConfirm(); }}>{confirmLabel}</Button>
      </>,
    });
  };
  const visibleUsers = filterAccounts(inventory.data.items, accountFilter);
  const roleOptions = roles.map((item) => ({ value: item.id, label: item.label }));
  const submitUser = (event: FormEvent) => {
    event.preventDefault();
    confirmAction(
      t("access.admin.section.newUser"),
      t("access.admin.confirm.createUser", { username: username.trim(), role: roleLabel(role) }),
      t("access.admin.button.create"),
      () => createUser.mutate({ username: username.trim(), password, role }),
    );
  };
  const submitReset = (event: FormEvent) => {
    event.preventDefault();
    if (!resetUser) return;
    confirmAction(
      t("access.admin.action.resetPassword"),
      t("access.admin.confirm.resetPassword", { username: resetUser.username }),
      t("access.admin.button.confirmReset"),
      () => passwordReset.mutate({ id: resetUser.id, password: resetPassword }),
      true,
    );
  };
  const submitKey = (event: FormEvent) => {
    event.preventDefault();
    confirmAction(
      t("access.admin.button.createKey"),
      t("access.admin.confirm.createKey", { label: keyLabel.trim(), role: roleLabel(keyRole) }),
      t("access.admin.button.createKey"),
      () => createApiKey.mutate({ label: keyLabel.trim(), role: keyRole }),
    );
  };
  const keyActive = (key: ApiKeyInventoryItem) => key.is_active && !key.revoked_at;

  const userColumns: TableColumn<UserRow>[] = [
    { key: "username", label: t("access.admin.users.col.username") },
    { key: "role", label: t("access.admin.users.col.role"), render: (user) => <Select label={t("access.admin.users.aria.role", { username: user.username })} value={user.role} onChange={(selectedValue) => {
      const nextRole = selectedValue;
      confirmAction(
        t("access.people.changeRole"),
        t("access.admin.confirm.changeRole", { username: user.username, role: roleLabel(nextRole) }),
        t("access.people.save"),
        () => updateUser.mutate({ id: user.id, body: { role: nextRole } }),
      );
    }}
      options={roleOptions}/> },
    { key: "is_active", label: t("access.admin.users.col.status"), render: (user) => <button type="button" className="sli-ds-button" disabled={updateUser.isPending} onClick={() => {
      const active = !user.is_active;
      const actionLabel = t(active ? "access.admin.action.enable" : "access.admin.action.disable");
      confirmAction(
        actionLabel,
        t("access.admin.confirm.toggleUser", { action: actionLabel, username: user.username }),
        actionLabel,
        () => updateUser.mutate({ id: user.id, body: { is_active: active } }),
        !active,
      );
    }}>{user.is_active ? t("access.admin.status.active") : t("access.admin.status.disabled")}</button> },
    { key: "last_login_at", label: t("access.admin.users.col.lastLogin"), render: (user) => (formatDateTime(user.last_login_at, timeZone)) },
    { key: "reset", label: t("access.admin.users.col.actions"), render: (user) => <button type="button" className="sli-ds-button" disabled={!user.is_active || passwordReset.isPending} onClick={() => { setResetPassword(""); setResetUser({ id: user.id, username: user.username }); }}>{t("access.admin.action.resetPassword")}</button> },
  ];
  const keyColumns: TableColumn<ApiKeyInventoryItem>[] = [
    { key: "label", label: t("access.admin.keys.col.label") },
    { key: "key_prefix", label: t("access.admin.keys.col.prefix"), render: (key) => <code>{key.key_prefix}…</code> },
    { key: "role", label: t("access.admin.keys.col.role"), render: (key) => roleLabel(key.role) },
    { key: "created_at", label: t("access.admin.keys.col.created"), render: (key) => (formatDateTime(key.created_at, timeZone)) },
    { key: "last_used_at", label: t("access.admin.keys.col.lastUsed"), render: (key) => (key.last_used_at ? formatDateTime(key.last_used_at, timeZone) : t("access.admin.keys.notUsed")) },
    { key: "status", label: t("access.admin.users.col.status"), render: (key) => <Badge tone={keyActive(key) ? "success" : "danger"}>{keyActive(key) ? t("access.admin.status.active") : t("access.admin.status.revoked")}</Badge> },
    { key: "revoke", label: t("access.admin.keys.col.action"), render: (key) => (keyActive(key)
      ? <button type="button" className="sli-ds-button" disabled={revokeApiKey.isPending} onClick={() => {
        confirmAction(
          t("access.admin.action.revoke"),
          t("access.admin.confirm.revokeKey", { label: key.label, prefix: key.key_prefix ?? "" }),
          t("access.admin.action.revoke"),
          () => revokeApiKey.mutate(key.id),
          true,
        );
      }}>{t("access.admin.action.revoke")}</button> : EMPTY_VALUE) },
  ];

  return <section className="sli-ds-report">
    <PageHeader title={title}/>

    <h2 className="sli-ds-section-title">{t("access.admin.section.roles")}</h2>
    <DataTable rows={roles} rowKey={(item) => item.id} caption={t("access.admin.section.roles")} showFooter={false} wrapCells="all" columns={[
      { key: "label", label: t("access.admin.field.role") },
      { key: "description", label: t("access.admin.roles.canDo") },
    ]}/>

    <form className="sli-ds-report__views" aria-label={t("access.admin.section.newUser")} onSubmit={submitUser}>
      <h2 className="sli-ds-section-title">{t("access.admin.section.newUser")}</h2>
      <div className="sli-ds-filters__fields" data-align="start">
        <div className="sli-ds-field"><label htmlFor="new-username">{t("access.admin.field.username")}</label><input id="new-username" required minLength={1} value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="username"/></div>
        <div className="sli-ds-field"><label htmlFor="new-password">{t("access.admin.field.password")}</label><input id="new-password" required minLength={12} type="password" aria-describedby="new-password-rule" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="new-password"/>
          <span id="new-password-rule" className="sli-ds-field__help">{t("access.people.passwordRule")}</span></div>
        <div className="sli-ds-field" data-width="compact"><label htmlFor="new-role">{t("access.admin.field.role")}</label><Select label={t("access.admin.field.role")} id="new-role" value={role} onChange={(selectedValue) => setRole(selectedValue)}
          options={roleOptions}/></div>
      </div>
      {createUser.isError ? <p className="sli-ds-field__error" role="alert">{t("access.admin.error.createUser")}</p> : null}
      <div className="sli-ds-filters__actions"><button type="submit" className="sli-ds-button" data-variant="primary" disabled={createUser.isPending}>{createUser.isPending ? t("access.admin.button.creating") : t("access.admin.button.create")}</button></div>
    </form>

    <h2 className="sli-ds-section-title">{t("access.admin.section.users")}</h2>
    <div className="sli-ds-filters"><div className="sli-ds-filters__fields">
      <AccountFilterField value={accountFilter} onChange={(value) => { setAccountFilter(value); setResetUser(null); setResetPassword(""); }}/>
    </div></div>
    {visibleUsers.length ? <DataTable key={accountFilter} localPagination columns={userColumns} rows={visibleUsers} rowKey={(user) => String(user.id)} caption={t("access.admin.section.users")}/> : <StateView state="empty" detail={t(accountFilter === "service" ? "access.accountFilter.emptyService" : "access.admin.users.empty")}/>}
    {updateUser.isError ? <p className="sli-ds-field__error" role="alert">{t("access.admin.error.updateUser")}</p> : null}

    {resetUser ? <form className="sli-ds-report__views" aria-label={t("access.admin.section.resetPassword", { username: resetUser.username })} onSubmit={submitReset}>
      <h2 className="sli-ds-section-title">{t("access.admin.section.resetPassword", { username: resetUser.username })}</h2>
      <Note title={t("access.admin.reset.warning.title")}>{t("access.admin.reset.warning.text")}</Note>
      <div className="sli-ds-field"><label htmlFor="reset-password">{t("access.admin.reset.newPassword")}</label><input id="reset-password" required minLength={12} type="password" value={resetPassword} onChange={(event) => setResetPassword(event.target.value)} autoComplete="new-password"/></div>
      {passwordReset.isError ? <p className="sli-ds-field__error" role="alert">{t("access.admin.error.resetPassword")}</p> : null}
      <div className="sli-ds-filters__actions">
        <button type="button" className="sli-ds-button" onClick={() => { setResetPassword(""); setResetUser(null); }}>{t("access.admin.button.cancel")}</button>
        <button type="submit" className="sli-ds-button" data-variant="primary" disabled={passwordReset.isPending}>{passwordReset.isPending ? t("access.admin.button.resetting") : t("access.admin.button.confirmReset")}</button>
      </div>
    </form> : null}

    {apiKeys.data?.items.length ? <h2 className="sli-ds-section-title">{t("access.admin.section.keys")}</h2> : null}
    <form className="sli-ds-report__views" aria-label={t("access.admin.button.createKey")} onSubmit={submitKey}>
      <div className="sli-ds-filters__fields" data-align="start">
        <div className="sli-ds-field"><label htmlFor="key-label">{t("access.admin.keys.field.label")}</label><input id="key-label" required maxLength={120} value={keyLabel} onChange={(event) => setKeyLabel(event.target.value)} placeholder={t("access.admin.keys.field.label.placeholder")} autoComplete="off"/></div>
        <div className="sli-ds-field" data-width="compact"><label htmlFor="key-role">{t("access.admin.keys.field.role")}</label><Select label={t("access.admin.keys.field.role")} id="key-role" value={keyRole} onChange={(selectedValue) => setKeyRole(selectedValue)}
          options={roleOptions}/></div>
      </div>
      {createApiKey.isError ? <p className="sli-ds-field__error" role="alert">{t("access.admin.error.createKey")}</p> : null}
      <div className="sli-ds-filters__actions"><button type="submit" className="sli-ds-button" data-variant="primary" disabled={createApiKey.isPending}>{createApiKey.isPending ? t("access.admin.button.creating") : t("access.admin.button.createKey")}</button></div>
    </form>
    {oneTimeToken ? <Note title={t("access.admin.keys.copy.title")}>
      {t("access.admin.keys.copy.text")}
      <pre className="sli-ds-pre">{oneTimeToken}</pre>
      <button type="button" className="sli-ds-button" onClick={() => setOneTimeToken(null)}>{t("access.admin.keys.copy.dismiss")}</button>
    </Note> : null}
    {apiKeys.isLoading ? <StateView state="loading"/>
      : apiKeys.isError ? <StateView state="unavailable" detail={t("access.admin.error.keysUnavailable")} onRetry={() => void apiKeys.refetch()}/>
        : <DataTable localPagination={!!apiKeys.data?.items.length} showFooter={!!apiKeys.data?.items.length} columns={keyColumns} rows={apiKeys.data?.items ?? []}
          rowKey={(key) => String(key.id)} caption={t("access.admin.section.keys")}/>}
    <FieldError error={revokeApiKey.isError ? new Error(t("access.admin.error.revokeKey")) : null}/>
  </section>;
}

import { Select } from "../../design-system/Select";
import { Checkbox } from "../../design-system/Checkbox";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useId, useRef, useState } from "react";
import { api, ApiResponseError } from "../../api/client";
import type { NotificationChannel, NotificationSeverity, TelegramSetup, TelegramSetupErrorCode } from "../../api/notification-types";
import { Button, DetailDrawer, useOverlays } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { ChannelTest, resultLabel, useNotificationTime } from "./channel-test";

const errorMessages: Record<TelegramSetupErrorCode, MessageKey> = {
  telegram_setup_invalid_proxy: "notify.telegram.error.invalidProxy",
  telegram_setup_invalid_token: "notify.telegram.error.invalidToken", telegram_setup_network: "notify.telegram.error.network",
  telegram_setup_tls: "notify.telegram.error.tls", telegram_setup_timeout: "notify.telegram.error.timeout",
  telegram_setup_unavailable: "notify.telegram.error.unavailable", telegram_setup_provider_unavailable: "notify.telegram.error.provider",
  telegram_setup_rate_limited: "notify.telegram.error.rateLimited", telegram_setup_conflict: "notify.telegram.error.conflict",
  telegram_setup_protocol: "notify.telegram.error.protocol", telegram_setup_failed: "notify.telegram.error.failed",
};
export function telegramSetupErrorKey(error: unknown): MessageKey {
  if (error instanceof ApiResponseError) {
    if (error.status === 403) return "notify.denied";
    if (error.code && Object.prototype.hasOwnProperty.call(errorMessages, error.code)) return errorMessages[error.code as TelegramSetupErrorCode];
    if (error.status === 409) return "notify.conflict";
  }
  return "notify.telegram.error.unavailable";
}
type SetupStatusView = { state: "available"; secretSet: boolean; chatBound: boolean; chatName: string | null }
  | { state: "loading" | "unavailable" | "denied" };
export function telegramStatusView(query: {
  data?: TelegramSetup; isPending: boolean; isSuccess: boolean; isError: boolean; error: unknown;
}, canConfigure: boolean): SetupStatusView {
  if (!canConfigure || (query.isError && query.error instanceof ApiResponseError && query.error.status === 403)) return { state: "denied" };
  if (query.isPending) return { state: "loading" };
  const data = query.data;
  if (query.isError || !query.isSuccess || typeof data?.secret_set !== "boolean" || typeof data.chat_bound !== "boolean"
    || (data.chat_name != null && (typeof data.chat_name !== "string" || data.chat_name.length > 128))) return { state: "unavailable" };
  return { state: "available", secretSet: data.secret_set, chatBound: data.chat_bound, chatName: data.chat_name ?? null };
}
export function telegramStatusLabel(view: SetupStatusView): string {
  return t(view.state === "loading" ? "notify.telegram.statusLoading" : view.state === "denied" ? "notify.denied" : "notify.telegram.statusUnavailable");
}
export function telegramDestination(view: SetupStatusView): string {
  return view.state === "available" && view.chatBound ? view.chatName || "—" : "—";
}

export const telegramStatusOptions = {
  queryKey: ["telegram-setup"], queryFn: () => api.telegramSetup("status"), retry: false,
};

export function useChannelSeverity(item: NotificationChannel) {
  const [edit, setEdit] = useState<{ previous?: NotificationSeverity; next: NotificationSeverity }>();
  const current = item.minimum_severity;
  const previous = edit?.previous ?? current;
  const changed = edit !== undefined && previous !== undefined && previous !== edit.next;
  const save = async (channel = item) => {
    if (!changed) return;
    const body = { enabled: channel.enabled, tls_mode: channel.tls_mode, secret_ref: channel.secret_ref, revision: channel.revision,
      minimum_severity: edit.next, previous_minimum_severity: previous };
    try {
      await api.updateNotificationChannel(item.kind, body);
    } catch (error) {
      // Both dialogs refresh the channel after a conflict. Keep only the draft choice.
      if (error instanceof ApiResponseError && error.status === 409) setEdit({ next: edit.next });
      throw error;
    }
    setEdit(undefined);
  };
  const field = (disabled: boolean) => current && <div className="sli-ds-field" data-width="compact">
    <label htmlFor="channel-minimum">{t("notify.severityFrom")}</label>
    <Select id="channel-minimum" label={t("notify.severityFrom")} disabled={disabled} value={edit?.next ?? current}
      onChange={value => setEdit({ previous: edit?.previous ?? current, next: value as NotificationSeverity })}
      options={(["low", "medium", "high", "critical"] as const).map(value => ({ value, label: t(`shell.severity.${value}`) }))}/>
  </div>;
  return { field, changed, save };
}

export function TelegramSetupPanel({ item, focusTest, canConfigure, onClose, onRefresh }: {
  item: NotificationChannel; focusTest?: boolean; canConfigure: boolean; onClose: () => void; onRefresh: () => void | Promise<void>;
}) {
  const overlays = useOverlays();
  const time = useNotificationTime();
  const [token, setToken] = useState("");
  const [proxy, setProxy] = useState<string | null>(null);
  const [enabled, setEnabled] = useState<boolean>();
  const [changing, setChanging] = useState(false);
  const [choice, setChoice] = useState("");
  const [actionError, setActionError] = useState<MessageKey | null>(null);
  const [saving, setSaving] = useState(false);
  const [savedAt, setSavedAt] = useState<string>();
  const [botName, setBotName] = useState<string>();
  const submitting = useRef(false);
  const prerequisiteId = useId();
  const actionOptions = { onMutate: () => setActionError(null), onError: (error: Error) => setActionError(telegramSetupErrorKey(error)) };
  const status = useQuery({ ...telegramStatusOptions, enabled: canConfigure });
  const chats = useMutation({ ...actionOptions, mutationFn: () => api.telegramSetup("chats"), onSuccess: () => setChoice("") });
  const busy = chats.isPending || saving;
  const view = telegramStatusView(status, canConfigure);
  const available = view.state === "available";
  const saved = available && view.secretSet;
  const bound = available && view.chatBound;
  const canChooseChat = canConfigure && available && saved && !changing && !busy;
  const currentProxy = status.data?.proxy_url ?? "";
  const draftProxy = proxy ?? currentProxy;
  const draftEnabled = enabled ?? item.enabled;
  const proxyChanged = draftProxy !== currentProxy;
  const enabledChanged = draftEnabled !== item.enabled;
  const severity = useChannelSeverity(item);
  const dirty = severity.changed || !!token.trim() || proxyChanged || enabledChanged || !!choice;
  const canSave = canConfigure && available && !busy && dirty
    && (changing || !saved ? !!token.trim() || (!changing && severity.changed && !proxyChanged) : !(enabledChanged || choice) || (bound || !!choice));
  const save = async () => {
    if (!canSave || submitting.current) return;
    submitting.current = true;
    setSaving(true); setSavedAt(undefined); setActionError(null);
    let proxyApplied = false;
    let switchApplied = false;
    try {
      if (severity.changed) await severity.save();
      if (token.trim()) {
        const pending = api.telegramSetup("token", { token, proxy_url: draftProxy });
        setToken("");
        const result = await pending;
        setBotName(result.bot_name);
        proxyApplied = switchApplied = true;
        setChanging(false); setChoice(""); chats.reset();
      } else {
        if (proxyChanged) {
          await api.telegramSetup("proxy", { proxy_url: draftProxy });
          proxyApplied = true;
        }
        if (choice) {
          const body: Record<string, string | boolean> = { choice };
          if (bound) body.enabled = draftEnabled;
          await api.telegramSetup("bind", body);
          switchApplied = true;
          setChoice(""); chats.reset();
        } else if (enabledChanged) {
          await api.updateNotificationChannel("telegram", { enabled: draftEnabled, tls_mode: "tls",
            secret_ref: item.secret_ref, revision: item.revision });
          switchApplied = true;
        }
      }
      setSavedAt(new Date().toISOString());
    } catch (error) {
      setActionError(telegramSetupErrorKey(error));
    } finally {
      try {
        await Promise.all([status.refetch(), onRefresh()]);
        if (proxyApplied) setProxy(null);
        if (switchApplied) setEnabled(undefined);
      }
      finally { submitting.current = false; setSaving(false); }
    }
  };
  const prerequisite = view.state === "loading" ? telegramStatusLabel(view)
    : available ? !saved ? t("notify.telegram.needToken") : !bound ? t("notify.telegram.needChat") : !item.enabled ? t("notify.telegram.enable")
      : item.state !== "configured" && item.last_result_code ? resultLabel(item.last_result_code) : null : null;
  return <DetailDrawer open title="Telegram" onClose={() => { if (!saving) onClose(); }} footer={<>
    <Button disabled={saving} onClick={onClose}>{t("notify.cancel")}</Button>
    <Button variant="primary" disabled={!canSave} onClick={() => {
      if (item.enabled && !draftEnabled) overlays.openModal({ title: t("notify.confirmDisable", { name: "Telegram" }),
        body: null,
        footer: <>
          <Button onClick={overlays.closeModal}>{t("notify.cancel")}</Button>
          <Button variant="primary" data-danger="true" onClick={() => { overlays.closeModal(); void save(); }}>{t("notify.confirm")}</Button>
        </>,
      });
      else void save();
    }}>{t("notify.save")}</Button>
  </>}>
    <Checkbox role="switch" checked={draftEnabled} aria-describedby={prerequisite ? prerequisiteId : undefined}
      disabled={!canConfigure || busy || changing || !saved || !bound} onChange={(event) => setEnabled(event.target.checked)}> {t("notify.enabled")}</Checkbox>
    {severity.field(!canConfigure || !available || busy)}
    {prerequisite ? <span id={prerequisiteId} className="sli-ds-muted">{prerequisite}</span> : null}
    {canConfigure && !available ? <Button disabled={status.isFetching} onClick={() => void status.refetch()}>{t("notify.telegram.retryStatus")}</Button> : null}
    {available ? <>
      {saved && !changing ? <div className="sli-ds-header__actions"><span>{t("notify.telegram.secretSet")}</span><Button disabled={!canConfigure || busy} onClick={() => { setChanging(true); setChoice(""); setEnabled(undefined); chats.reset(); }}>{t("notify.telegram.change")}</Button></div> :
        <div className="sli-ds-field"><label htmlFor="telegram-token">{t("notify.telegram.token")}</label>
          <input id="telegram-token" type="password" autoComplete="new-password" value={token} disabled={!canConfigure || busy} onChange={(event) => setToken(event.target.value)}/></div>}
      <div className="sli-ds-field"><label htmlFor="telegram-proxy">{t("notify.telegram.proxy")}</label>
        <input id="telegram-proxy" type="text" autoComplete="off" maxLength={1024} value={draftProxy}
          disabled={!canConfigure || !available || busy} aria-invalid={actionError === "notify.telegram.error.invalidProxy" || undefined}
          aria-describedby={actionError === "notify.telegram.error.invalidProxy" ? "telegram-proxy-error" : undefined}
          onChange={(event) => { setProxy(event.target.value); if (actionError === "notify.telegram.error.invalidProxy") setActionError(null); }}/>
        {actionError === "notify.telegram.error.invalidProxy"
          ? <span id="telegram-proxy-error" className="sli-ds-field__error" role="alert">{t(actionError)}</span> : null}
      </div>
      {botName ? <span>{t("notify.telegram.bot", { name: botName })}</span> : null}
    </> : null}
    <div className="sli-ds-header__actions">
      {bound ? <span>{t("notify.destination")}: {telegramDestination(view)}</span> : null}
      <Button disabled={!canChooseChat} onClick={() => chats.mutate()}>{t("notify.telegram.find")}</Button>
    </div>
    {chats.data?.chats?.length ? <div className="sli-ds-field"><label htmlFor="telegram-chat">{t("notify.telegram.choose")}</label>
      <div className="sli-ds-field__control">
        <Select label={t("notify.telegram.choose")} id="telegram-chat" value={choice} disabled={!canChooseChat} onChange={(selectedValue) => { if (canChooseChat) setChoice(selectedValue); }}
          options={[{ value: "", label: t("notify.telegram.choose") }, ...chats.data.chats.map((chat) => ({ value: chat.choice, label: chat.name }))]}/>
      </div>
    </div> : chats.isSuccess ? <span role="status">{t("notify.telegram.noChats")}</span> : null}
    {savedAt && !dirty ? <p role="status">{t("notify.savedAt", { time: time(savedAt) })}</p> : null}
    <ChannelTest key={item.revision} channel="telegram" focusTest={focusTest} enabled={canConfigure && !busy && !dirty && !changing && item.enabled && saved && bound} onRefresh={onRefresh}/>
    {view.state === "unavailable" || view.state === "denied" ? <p role="alert">{t(status.isError ? telegramSetupErrorKey(status.error) : view.state === "denied" ? "notify.denied" : "notify.telegram.error.unavailable")}</p> : null}
    {actionError && actionError !== "notify.telegram.error.invalidProxy" ? <p role="alert">{t(actionError)}</p> : null}
  </DetailDrawer>;
}

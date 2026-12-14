import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { NotificationSubscription, WeeklyTelegramPreferences } from "../../api/notification-types";
import { Button, Checkbox, DetailDrawer, Select, StateView } from "../../design-system";
import { getLocale, t } from "../../i18n";
import { browserTimeZone } from "../../shared/date-time";
import { useTimeZone } from "../../shared/time-zone";

const weekdays = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"] as const;

export function WeeklyTelegramPanel({ onClose, subscriptions }: {
  onClose: () => void;
  subscriptions: NotificationSubscription[];
}) {
  const zone = useTimeZone().timeZone;
  const status = useQuery({ queryKey: ["weekly-telegram-admin"], queryFn: api.weeklyTelegram, retry: false, staleTime: 0 });
  const [changes, edit] = useState<Partial<WeeklyTelegramPreferences>>({});
  const [consent, setConsent] = useState(false);
  const [awaitingCode, setAwaitingCode] = useState(false);
  const [code, setCode] = useState("");
  const mutation = useMutation({
    mutationFn: ({ action, body }: { action: Parameters<typeof api.weeklyTelegramAction>[0]; body: Record<string, unknown> }) =>
      api.weeklyTelegramAction(action, body),
    onSuccess: async ({ state }) => {
      if (state === "challenge_sent") setAwaitingCode(true);
      if (state === "confirmed" || state === "revoked") { setAwaitingCode(false); setCode(""); }
      setConsent(false);
      await status.refetch();
    },
  });
  const data = status.data;
  const defaults = data?.settings;
  const draft: WeeklyTelegramPreferences = {
    domain_id: changes.domain_id ?? defaults?.domain_id ?? (data?.domains.length === 1 ? data.domains[0].id : 0),
    subscription_id: changes.subscription_id ?? defaults?.subscription_id ?? (data?.subscriptions.length === 1 ? data.subscriptions[0] : ""),
    timezone: changes.timezone ?? defaults?.timezone ?? (zone === "browser" ? browserTimeZone() : zone) ?? "UTC",
    local_time: changes.local_time ?? defaults?.local_time ?? "09:00",
    weekday: changes.weekday ?? defaults?.weekday ?? 0,
    language: changes.language ?? defaults?.language ?? getLocale(),
  };
  const change = (values: Partial<WeeklyTelegramPreferences>) => { edit(previous => ({ ...previous, ...values })); setConsent(false); };
  const ready = data?.domains.some(domain => domain.id === draft.domain_id) && data.subscriptions.includes(draft.subscription_id);
  const busy = mutation.isPending || status.isFetching;
  const failure = mutation.error instanceof ApiResponseError && mutation.error.status === 403 ? "notify.denied"
    : mutation.error instanceof ApiResponseError && mutation.error.code === "notification_schedule_conflict" ? "notify.conflict"
    : "notify.weeklyTelegram.failed";
  return <DetailDrawer open title={t("notify.weeklyTelegram.title")} onClose={onClose}>
    {status.isPending ? <StateView state="loading"/> : status.isError ? <>
      <p role="alert">{t(status.error instanceof ApiResponseError && status.error.status === 403 ? "notify.denied" : "notify.weeklyTelegram.unavailable")}</p>
      <Button disabled={busy} onClick={() => void status.refetch()}>{t("state.retry")}</Button>
    </> : data && <>
      <p role="status">{t(`notify.weeklyTelegram.state.${data.state}`)}</p>
      <p>{t("notify.weeklyTelegram.scope")}</p>
      {!data.domains.length && <p>{t("notify.weeklyTelegram.noDomains")}</p>}
      {!data.subscriptions.length && <p>{t("notify.weeklyTelegram.noSubscription")}</p>}
      {data.domains.length > 0 && data.subscriptions.length > 0 && <>
        <Select label={t("problems.queue.domain")} options={data.domains.map(domain => ({ value: domain.id, label: domain.name }))}
          value={draft.domain_id} onChange={value => change({ domain_id: Number(value) })} disabled={busy}/>
        <Select label={t("notify.weeklyTelegram.subscription")} options={data.subscriptions.map((id, index) => {
          const item = subscriptions.find(subscription => subscription.id === id);
          const label = item?.object_kind === "system_status" ? t("notify.systemFailures") : t("notify.publishedProblems");
          return { value: id, label: `${label} · ${index + 1}` };
        })} value={draft.subscription_id} onChange={subscription_id => change({ subscription_id })} disabled={busy}/>
        <Select label={t("notify.weeklyTelegram.weekday")} options={weekdays.map((day, index) => ({ value: index, label: t(`notify.weeklyTelegram.${day}`) }))}
          value={draft.weekday} onChange={value => change({ weekday: Number(value) })} disabled={busy}/>
        <label className="sli-ds-field">{t("notify.weeklyTelegram.time")}
          <input className="sli-ds-input" type="time" value={draft.local_time} disabled={busy}
            onChange={event => change({ local_time: event.currentTarget.value })}/>
        </label>
        <label className="sli-ds-field">{t("notify.weeklyTelegram.zone")}
          <input className="sli-ds-input" maxLength={100} value={draft.timezone} disabled={busy}
            onChange={event => change({ timezone: event.currentTarget.value })}/>
        </label>
        <Select label={t("notify.weeklyTelegram.language")} options={[{ value: "ru", label: "Русский" }, { value: "en", label: "English" }]}
          value={draft.language} onChange={value => change({ language: value === "ru" ? "ru" : "en" })} disabled={busy}/>
        {data.chat_confirmed ? <p>{t("notify.weeklyTelegram.confirmed")}</p> : <>
          <p>{t("notify.weeklyTelegram.unconfirmed")}</p>
          <Button disabled={busy || !ready} onClick={() => mutation.mutate({ action: "begin", body: { domain_id: draft.domain_id } })}>
            {t("notify.weeklyTelegram.begin")}
          </Button>
        </>}
        {awaitingCode && <div className="sli-ds-field">
          <label>{t("notify.weeklyTelegram.code")}
            <input className="sli-ds-input" value={code} maxLength={12} autoComplete="one-time-code" spellCheck={false} disabled={busy}
              onChange={event => setCode(event.currentTarget.value)}/>
          </label>
          <Button disabled={busy || !ready || !/^[0-9a-f]{12}$/i.test(code)}
            onClick={() => mutation.mutate({ action: "confirm", body: { domain_id: draft.domain_id, code } })}>
            {t("notify.weeklyTelegram.confirm")}
          </Button>
        </div>}
        <Checkbox checked={consent} disabled={busy || !ready || !data.chat_confirmed} onChange={event => setConsent(event.currentTarget.checked)}>
          {t("notify.weeklyTelegram.consent")}
        </Checkbox>
        <Button disabled={busy || !ready || !data.chat_confirmed || !consent || !draft.timezone.trim() || !draft.local_time}
          variant="primary" onClick={() => mutation.mutate({ action: "enable", body: { ...draft, enabled: true, revision: data.revision } })}>
          {t("notify.weeklyTelegram.enable")}
        </Button>
      </>}
      <div className="sli-ds-header__actions">
        {data.scheduled && <Button disabled={busy} onClick={() => mutation.mutate({ action: "disable", body: { revision: data.revision } })}>
          {t("notify.weeklyTelegram.disable")}
        </Button>}
        {data.chat_confirmed && <Button disabled={busy} onClick={() => mutation.mutate({ action: "revoke", body: {} })}>
          {t("notify.weeklyTelegram.revoke")}
        </Button>}
      </div>
      {mutation.isError && <p role="alert">{t(failure)}</p>}
    </>}
  </DetailDrawer>;
}

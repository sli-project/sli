import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Radio, RadioGroup, ToggleButton, ToggleButtonGroup } from "react-aria-components";
import { api } from "../../api/client";
import { Button, PageHeader, StateView } from "../../design-system";
import { Select } from "../../design-system/Select";
import { getLocale, LOCALES, setLocale, t, type Locale, type MessageKey } from "../../i18n";
import { browserTimeZone, formatClockWithOffset, formatDateTime } from "../../shared/date-time";
import { useTimeZone } from "../../shared/time-zone";
import { effectiveWorkingTime, weekdays, workingTimeKey, workingTimeSection, type WorkingTime } from "./working-time";

const russianCities: Record<string, string> = {
  Anadyr: "Анадырь", Astrakhan: "Астрахань", Barnaul: "Барнаул", Berlin: "Берлин",
  Chita: "Чита", Irkutsk: "Иркутск", Kaliningrad: "Калининград", Khandyga: "Хандыга",
  Krasnoyarsk: "Красноярск", Kirov: "Киров", Magadan: "Магадан", Moscow: "Москва",
  Novokuznetsk: "Новокузнецк", Novosibirsk: "Новосибирск", Omsk: "Омск",
  Sakhalin: "Сахалин", Samara: "Самара", Saratov: "Саратов", Srednekolymsk: "Среднеколымск",
  Tomsk: "Томск", Ulyanovsk: "Ульяновск", Ust_Nera: "Усть-Нера", Vladivostok: "Владивосток",
  Volgograd: "Волгоград", Yakutsk: "Якутск", Yekaterinburg: "Екатеринбург",
};

function zoneLabel(id: string, now: Date, locale: Locale) {
  if (id === "UTC") return id;
  try {
    const { zone } = formatClockWithOffset(now, id);
    const offset = zone === "UTC+0" ? "UTC" : zone;
    const city = id.split("/").at(-1) ?? id;
    return `${offset}, ${(locale === "ru" ? russianCities[city] : undefined) ?? city.replaceAll("_", " ")}`;
  } catch {
    return id;
  }
}

const settingsKey = ["platform-settings"];
const calendarConsumers = [{ id: "sli.file-audit", label: "plugins.fileAudit" }] as const;

type ScheduleFields = Pick<WorkingTime, "weekdays" | "start" | "end">;
const emptySchedule: ScheduleFields = { weekdays: [], start: "", end: "" };
const clockPattern = /^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/;
const sameDays = (left: number[], right: number[]) => left.length === right.length && left.every(day => right.includes(day));

export function SettingsPage() {
  const client = useQueryClient();
  const bootstrap = useQuery({ queryKey: ["bootstrap"], queryFn: api.bootstrap, staleTime: 60_000 });
  const capabilities = bootstrap.data?.capabilities;
  const canRead = capabilities?.includes("access.manage") === true;
  const canEdit = canRead && bootstrap.data?.principal?.role === "admin";
  const settings = useQuery({ queryKey: settingsKey, queryFn: api.platformSettings, enabled: canRead });
  const plugins = useQuery({ queryKey: ["plugins"], queryFn: api.plugins, enabled: capabilities?.includes("operations.view") === true });
  const enabledConsumers = calendarConsumers.filter(({ id }) => plugins.data?.items.some(item => item.plugin_id === id && item.enabled));
  const stored = effectiveWorkingTime(canRead ? settings.data?.items : undefined);
  const baseline = stored ?? emptySchedule;

  const { timeZone, timeZonePreference = timeZone, setTimeZone } = useTimeZone();
  const hostZone = bootstrap.data?.server_time_zone;
  const displayZone = timeZonePreference === "browser" ? browserTimeZone()
    : timeZonePreference === "host" && !hostZone ? timeZone : timeZonePreference;
  const savedZone = displayZone;
  const savedLanguage = getLocale();
  const [draft, setDraft] = useState<{ language?: Locale; zone?: string; schedule?: Partial<ScheduleFields> }>({});
  const [saving, setSaving] = useState(false);
  const [savedAt, setSavedAt] = useState<Date>();
  const [error, setError] = useState<MessageKey>();
  const section = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (location.hash !== `#${workingTimeSection}`) return;
    section.current?.scrollIntoView?.({ block: "nearest" });
    section.current?.focus({ preventScroll: true });
  }, []);

  const language = draft.language ?? savedLanguage;
  const zone = draft.zone ?? savedZone;
  const schedule = { ...baseline, ...draft.schedule };
  const languageChanged = language !== savedLanguage;
  const zoneChanged = zone !== savedZone;
  const daysChanged = !sameDays(schedule.weekdays, baseline.weekdays);
  const startChanged = schedule.start !== baseline.start;
  const endChanged = schedule.end !== baseline.end;
  const scheduleChanged = daysChanged || startChanged || endChanged;
  const changedCount = Number(languageChanged) + Number(zoneChanged) + Number(scheduleChanged);
  const personalDisabled = saving;
  const scheduleDisabled = !canEdit || !settings.data || settings.isError || saving;
  const showBar = changedCount > 0;
  const zoneOptions = useMemo(() => {
    const now = new Date();
    const ids = new Set([...Intl.supportedValuesOf("timeZone"), "UTC", savedZone, zone]);
    ids.delete("host");
    const options = [...ids].map(value => ({ value, label: zoneLabel(value, now, savedLanguage) }));
    if (hostZone) options.unshift({
      value: "host", label: t("settings.general.hostZone", { offset: formatClockWithOffset(now, hostZone).zone }),
    });
    return options;
  }, [hostZone, savedLanguage, savedZone, zone]);

  function edit(patch: Partial<typeof draft>) {
    setDraft(current => ({ ...current, ...patch }));
    setError(undefined);
    setSavedAt(undefined);
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving || !changedCount) return;
    if (scheduleChanged) {
      if (scheduleDisabled) return;
      const invalid = !schedule.weekdays.length ? "settings.workingTime.chooseDays"
        : !clockPattern.test(schedule.start) || !clockPattern.test(schedule.end) ? "settings.workingTime.enterTime"
        : schedule.start === schedule.end ? "settings.workingTime.differentTimes" : undefined;
      if (invalid) { setError(invalid); return; }
    }

    setError(undefined);
    setSaving(true);
    let failed: MessageKey = "settings.workingTime.saveFailed";
    try {
      const calendarZone = zone === "host" ? hostZone ?? timeZone : zone;
      if (canEdit && !settings.isError && settings.data && (zoneChanged || scheduleChanged)) {
        // Refresh hidden fields before writing so changes made while the form was open survive.
        await client.cancelQueries({ queryKey: settingsKey });
        const current = await client.fetchQuery({ queryKey: settingsKey, queryFn: api.platformSettings });
        const latest = effectiveWorkingTime(current.items);
        if (scheduleChanged || (zoneChanged && latest && latest.timezone !== calendarZone)) {
          const currentSchedule = latest ?? baseline;
          const next: WorkingTime = {
            timezone: zoneChanged ? calendarZone : latest?.timezone ?? calendarZone,
            weekdays: daysChanged ? schedule.weekdays : currentSchedule.weekdays,
            start: startChanged ? schedule.start : currentSchedule.start,
            end: endChanged ? schedule.end : currentSchedule.end,
            excluded_dates: latest?.excluded_dates ?? [],
            exceptions: latest?.exceptions ?? [],
          };
          const { item } = await api.updatePlatformSetting(workingTimeKey, JSON.stringify(next));
          client.setQueryData<typeof current>(settingsKey, cached => cached && {
            items: [...cached.items.filter(setting => setting.key !== item.key), item],
          });
          setDraft(currentDraft => ({ ...currentDraft, schedule: undefined }));
          void client.invalidateQueries({ queryKey: ["report-v2", "file-audit"] });
        }
      }
      failed = "settings.general.zoneSaveFailed";
      if (zoneChanged) setTimeZone(zone);
      failed = "settings.general.languageSaveFailed";
      if (languageChanged) setLocale(language);
      setDraft({});
      setSavedAt(new Date());
    } catch {
      setError(failed);
      setSavedAt(undefined);
    } finally {
      setSaving(false);
    }
  }

  const zoneTitle = t("operations.settings.tz_title");
  const languageTitle = t("shell.profile.language.title");
  const scheduleRevert = !daysChanged && startChanged !== endChanged && (startChanged ? baseline.start : baseline.end)
    ? t("settings.general.revert", { value: startChanged ? baseline.start : baseline.end })
    : t("settings.general.revertSchedule");
  const loadFailed = bootstrap.isError || (canRead && settings.isError);
  const loading = bootstrap.isLoading || (canRead && settings.isLoading);

  return <section className="sli-ds-report sli-ds-form-page">
    <PageHeader title={t("shell.adminNav.locale")}/>
    {loading ? <StateView state="loading" compact/> : null}
    {loadFailed ? <div className="sli-ds-form__actions">
      <span role="alert">{t("operations.settings.load_error")}</span>
      <Button onClick={() => void (bootstrap.isError ? bootstrap.refetch() : settings.refetch())}>{t("state.retry")}</Button>
    </div> : null}
    <form className="sli-ds-form" data-layout="aligned" onSubmit={save}>
      <div className="sli-ds-form__rows">
        <div className="sli-ds-form__row">
          <span id="settings-language-label">{languageTitle}</span>
          <RadioGroup className="sli-ds-segments" orientation="horizontal" aria-labelledby="settings-language-label"
            isDisabled={personalDisabled} value={language} onChange={value => edit({ language: value as Locale })}>
            {LOCALES.map(locale => <Radio key={locale} className="sli-ds-segment" value={locale}>{t(`shell.profile.language.${locale}`)}</Radio>)}
          </RadioGroup>
          {languageChanged ? <Button variant="ghost" disabled={personalDisabled} onClick={() => edit({ language: undefined })}>
            {t("settings.general.revert", { value: t(`shell.profile.language.${savedLanguage}`) })}
          </Button> : null}
        </div>
        <div className="sli-ds-form__row">
          <label htmlFor="settings-time-zone">{zoneTitle}</label>
          <Select label={zoneTitle} id="settings-time-zone" value={zone} options={zoneOptions} disabled={personalDisabled}
            onChange={value => edit({ zone: value })}/>
          {zoneChanged ? <Button variant="ghost" disabled={personalDisabled} onClick={() => edit({ zone: undefined })}>
            {t("settings.general.revert", { value: zoneOptions.find(option => option.value === savedZone)?.label ?? savedZone })}
          </Button> : null}
        </div>
        {canRead ? <div className="sli-ds-form__row" id={workingTimeSection} ref={section} tabIndex={-1} role="region" aria-labelledby="working-time-title">
          <span id="working-time-title">{t("settings.workingTime.title")}</span>
          <div className="sli-ds-form__inline">
            <ToggleButtonGroup className="sli-ds-segments" aria-label={t("settings.workingTime.days")} selectionMode="multiple"
              isDisabled={scheduleDisabled} selectedKeys={schedule.weekdays}
              onSelectionChange={keys => edit({ schedule: { ...draft.schedule, weekdays: [...keys].map(Number).sort() } })}>
              {weekdays.map((day, index) => <ToggleButton key={day} id={index} className="sli-ds-segment">
                {t(`platformSettings.day.${day}`)}
              </ToggleButton>)}
            </ToggleButtonGroup>
            <div className="sli-ds-form__inline">
              <label className="sli-ds-field sli-ds-form__time">
                <span>{t("platformSettings.time.start")}</span>
                <input type="text" autoComplete="off" value={schedule.start} disabled={scheduleDisabled}
                  aria-label={t("settings.workingTime.start")} onChange={event => edit({ schedule: { ...draft.schedule, start: event.target.value } })}/>
              </label>
              <label className="sli-ds-field sli-ds-form__time">
                <span>{t("platformSettings.time.end")}</span>
                <input type="text" autoComplete="off" value={schedule.end} disabled={scheduleDisabled}
                  aria-label={t("settings.workingTime.end")} onChange={event => edit({ schedule: { ...draft.schedule, end: event.target.value } })}/>
              </label>
            </div>
          </div>
          {scheduleChanged ? <Button variant="ghost" disabled={scheduleDisabled} onClick={() => edit({ schedule: undefined })}>{scheduleRevert}</Button> : null}
        </div> : null}
        {canRead && enabledConsumers.length ? <div className="sli-ds-form__row">
          <span>{t("settings.general.usedBy")}</span>
          <div className="sli-ds-form__inline">
            {enabledConsumers.map(({ id, label }, index) => <span key={id} className="sli-ds-form__inline">
              {index ? <span className="sli-ds-muted" aria-hidden="true">·</span> : null}
              <a href={`/app/admin/plugins/${id}`}>{t(label)}</a>
            </span>)}
          </div>
        </div> : null}
      </div>
      {showBar ? <div className="sli-ds-form__save-bar">
        <span role="status">{t("settings.general.changed", { count: changedCount })}</span>
        {error ? <span role="alert" className="sli-ds-field__error">{t(error)}</span> : null}
        <div className="sli-ds-form__actions">
          <Button type="submit" variant="primary" disabled={personalDisabled || (scheduleChanged && scheduleDisabled)}>{t("operations.settings.save")}</Button>
          <Button disabled={personalDisabled} onClick={() => edit({ language: undefined, zone: undefined, schedule: undefined })}>{t("settings.general.cancel")}</Button>
        </div>
      </div> : savedAt ? <span role="status">{t("operations.settings.saved", { time: formatDateTime(savedAt, timeZone, { timeOnly: true }) })}</span> : null}
    </form>
  </section>;
}

import { Select } from "../../design-system/Select";
import { Checkbox } from "../../design-system/Checkbox";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { Button as AriaButton, ComboBox, Input, Label, ListBox, ListBoxItem, Popover } from "react-aria-components";
import { api } from "../../api/client";
import { Button, Icon, PageHeader, StateView } from "../../design-system";
import { useTimeZone } from "../../shared/time-zone";
import { getLocale, LOCALES, setLocale, t, type Locale } from "../../i18n";
import { browserTimeZone, formatClockWithOffset, formatDateTime } from "../../shared/date-time";
import { readWorkingTime, weekdays, workingTimeKey, workingTimeSection, type WorkingTime } from "./working-time";

const serverTimeZoneKey = "server.timezone";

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

type ZoneOption = { id: string; label: string };

function TimeZoneField({ value, options, disabled, onChange, error, errorId }: {
  value: string; options: ZoneOption[]; disabled: boolean; onChange: (zone: string) => void;
  error?: string; errorId?: string;
}) {
  const zoneNames = useMemo(() => new Map(options.map(({ id, label }) => [label, id])), [options]);
  return <ComboBox className="sli-ds-field" selectedKey={value} defaultItems={options} menuTrigger="focus" isDisabled={disabled}
    defaultFilter={(text, input) => `${text} ${zoneNames.get(text) ?? ""}`.toLocaleLowerCase().includes(input.trim().toLocaleLowerCase())}
    onSelectionChange={(key) => { if (key !== null) onChange(String(key)); }}>
    <Label>{t("operations.settings.tz_title")}</Label>
    <div className="sli-ds-field__control"><Input aria-describedby={error ? errorId : undefined}/>
      <AriaButton className="sli-ds-button" aria-label={t("operations.settings.tz_title")}><Icon name="chevron-down"/></AriaButton></div>
    {error ? <span id={errorId} className="sli-ds-field__error" role="alert">{error}</span> : null}
    <Popover className="sli-ds-suggestions" isNonModal>
      <ListBox className="sli-ds-suggestions__list" renderEmptyState={() => t("filters.no_matches")}>
        {(option: ZoneOption) => <ListBoxItem id={option.id} textValue={option.label} className="sli-ds-suggestions__item">{option.label}</ListBoxItem>}
      </ListBox>
    </Popover>
  </ComboBox>;
}

function WorkingTimeForm({ stored, interfaceZone, options }: { stored: string; interfaceZone: string; options: ZoneOption[] }) {
  const client = useQueryClient();
  const section = useRef<HTMLElement>(null);
  const [draft, setDraft] = useState<WorkingTime>();
  const [validate, setValidate] = useState(false);
  const [savedAt, setSavedAt] = useState<Date>();
  const saved = readWorkingTime(stored);
  const defaultZone = interfaceZone === "browser" ? browserTimeZone() : interfaceZone;
  const value = draft ?? saved ?? { timezone: defaultZone, weekdays: [], start: "", end: "", excluded_dates: [], exceptions: [] };
  const zones = useMemo(() => options.some(option => option.id === value.timezone) ? options
    : [...options, { id: value.timezone, label: zoneLabel(value.timezone, new Date(), getLocale()) }], [options, value.timezone]);
  const change = useMutation({
    mutationFn: (next: WorkingTime | null) => api.updatePlatformSetting(workingTimeKey, JSON.stringify(next)),
    onMutate: () => client.cancelQueries({ queryKey: ["platform-settings"] }),
    onSuccess: ({ item }) => {
      client.setQueryData<Awaited<ReturnType<typeof api.platformSettings>>>(["platform-settings"], current =>
        current && { items: current.items.map(setting => setting.key === item.key ? item : setting) });
      setDraft(undefined);
      setValidate(false);
      setSavedAt(new Date());
      void client.invalidateQueries({ queryKey: ["report-v2", "file-audit"] });
    },
  });
  useEffect(() => {
    if (location.hash !== `#${workingTimeSection}`) return;
    section.current?.scrollIntoView?.({ block: "nearest" });
    section.current?.focus({ preventScroll: true });
  }, []);

  function edit(patch: Partial<WorkingTime>) {
    setDraft({ ...value, ...patch });
    setSavedAt(undefined);
    change.reset();
  }

  const sameTime = value.start !== "" && value.start === value.end;
  const missingDays = validate && !value.weekdays.length;
  const missingStart = validate && !value.start;
  const endError = validate && (!value.end || sameTime) ? t(sameTime ? "settings.workingTime.differentTimes" : "settings.workingTime.enterTime") : undefined;
  const changed = !!draft && JSON.stringify(draft) !== JSON.stringify(saved);
  return <section ref={section} className="sli-ds-home-section" id={workingTimeSection} tabIndex={-1} aria-labelledby="working-time-title">
    <h2 id="working-time-title" className="sli-ds-section-title">{t("settings.workingTime.title")}</h2>
    <form className="sli-ds-form" noValidate onSubmit={(event) => {
      event.preventDefault();
      if (!changed || change.isPending) return;
      setValidate(true);
      if (value.weekdays.length && value.start && value.end && !sameTime) change.mutate(value);
    }}>
      <fieldset className="sli-ds-form__fields" disabled={change.isPending} aria-labelledby="working-time-title"
        aria-describedby={missingDays ? "working-time-days-error" : undefined}>
        <div className="sli-ds-form__weekdays">
          {weekdays.map((day, index) => <Checkbox key={day} checked={value.weekdays.includes(index)}
            onChange={event => edit({ weekdays: event.target.checked ? [...value.weekdays, index].sort() : value.weekdays.filter(day => day !== index) })}>
            {t(`platformSettings.day.${day}`)}
          </Checkbox>)}
        </div>
        {missingDays ? <span id="working-time-days-error" className="sli-ds-field__error" role="alert">{t("settings.workingTime.chooseDays")}</span> : null}
      </fieldset>
      <div className="sli-ds-form__hours">
        <div className="sli-ds-field" data-width="compact">
          <label htmlFor="working-time-start">{t("platformSettings.time.start")}</label>
          <input id="working-time-start" type="time" value={value.start} disabled={change.isPending} aria-invalid={missingStart}
            aria-describedby={missingStart ? "working-time-start-error" : undefined} onChange={event => edit({ start: event.target.value })}/>
          {missingStart ? <span id="working-time-start-error" className="sli-ds-field__error" role="alert">{t("settings.workingTime.enterTime")}</span> : null}
        </div>
        <div className="sli-ds-field" data-width="compact">
          <label htmlFor="working-time-end">{t("platformSettings.time.end")}</label>
          <input id="working-time-end" type="time" value={value.end} disabled={change.isPending} aria-invalid={!!endError}
            aria-describedby={endError ? "working-time-end-error" : undefined} onChange={event => edit({ end: event.target.value })}/>
          {endError ? <span id="working-time-end-error" className="sli-ds-field__error" role="alert">{endError}</span> : null}
        </div>
      </div>
      <TimeZoneField value={value.timezone} options={zones} disabled={change.isPending} onChange={timezone => edit({ timezone })}/>
      {change.isError ? <p className="sli-ds-field__error" role="alert">{t("settings.workingTime.saveFailed")}</p> : null}
      <div className="sli-ds-state__actions">
        <Button type="submit" variant="primary" disabled={!changed || change.isPending}>{t("operations.settings.save")}</Button>
        <Button disabled={(!saved && !draft) || change.isPending} onClick={() => {
          setSavedAt(undefined);
          if (saved) change.mutate(null);
          else { setDraft(undefined); setValidate(false); change.reset(); }
        }}>{t("settings.workingTime.clear")}</Button>
        {savedAt ? <span role="status">{t("operations.settings.saved", { time: formatDateTime(savedAt, interfaceZone, { timeOnly: true }) })}</span> : null}
      </div>
    </form>
  </section>;
}

export function SettingsPage() {
  const { timeZone, setTimeZone } = useTimeZone();
  const [language, setLanguage] = useState(getLocale);
  const [zone, setZone] = useState(timeZone);
  const [serverZone, setServerZone] = useState<string>();
  const [saving, setSaving] = useState(false);
  const [savedAt, setSavedAt] = useState<Date>();
  const [saveError, setSaveError] = useState<"displayZone" | "serverZone">();
  const zones = useMemo(() => [...new Set([...Intl.supportedValuesOf("timeZone"), "UTC", ...(timeZone === "browser" ? [] : [timeZone])])], [timeZone]);
  const options = useMemo(() => {
    const now = new Date();
    const locale = getLocale();
    return [{ id: "browser", label: t("operations.settings.tz_browser") }, ...zones.map((id) => ({ id, label: zoneLabel(id, now, locale) }))];
  }, [zones]);
  const bootstrap = useQuery({ queryKey: ["bootstrap"], queryFn: api.bootstrap, staleTime: 60_000 });
  const principal = bootstrap.data?.principal;
  const canSetServerZone = principal?.role === "admin" && bootstrap.data?.capabilities?.includes("access.manage") === true;
  const settings = useQuery({ queryKey: ["platform-settings"], queryFn: api.platformSettings, enabled: canSetServerZone });
  const storedServerZone = canSetServerZone ? settings.data?.items.find(item => item.key === serverTimeZoneKey)?.value : undefined;
  const storedWorkingTime = canSetServerZone ? settings.data?.items.find(item => item.key === workingTimeKey)?.value : undefined;
  const calendarZones = useMemo(() => options.filter(({ id }) => id !== "browser"), [options]);
  const serverZones = [...calendarZones];
  if (storedServerZone && storedServerZone !== "host" && !zones.includes(storedServerZone))
    serverZones.push({ id: storedServerZone, label: zoneLabel(storedServerZone, new Date(), getLocale()) });
  const serverZoneChanged = storedServerZone !== undefined && serverZone !== undefined && serverZone !== storedServerZone;
  const queryClient = useQueryClient();
  const changed = language !== getLocale() || zone !== timeZone || serverZoneChanged;

  return <section className="sli-ds-report">
    <PageHeader title={t("shell.adminNav.locale")}/>
    {bootstrap.isLoading ? <StateView state="loading" compact/> : bootstrap.error ? <p role="alert">{t("operations.settings.load_error")} <Button onClick={() => void bootstrap.refetch()}>{t("state.retry")}</Button></p> : null}
    <form className="sli-ds-form" onSubmit={async (event) => {
      event.preventDefault();
      if (!changed || saving) return;
      setSaveError(undefined);
      setSaving(true);
      let savingField: typeof saveError = "serverZone";
      try {
        if (serverZoneChanged) {
          const { item } = await api.updatePlatformSetting(serverTimeZoneKey, serverZone);
          queryClient.setQueryData<Awaited<ReturnType<typeof api.platformSettings>>>(["platform-settings"], current =>
            current && { items: current.items.map(setting => setting.key === item.key ? item : setting) });
          setServerZone(undefined);
        }
        savingField = "displayZone";
        if (zone !== timeZone) setTimeZone(zone);
        setSavedAt(new Date());
        if (language !== getLocale()) setLocale(language);
      } catch {
        setSaveError(savingField);
        setSavedAt(undefined);
      } finally {
        setSaving(false);
      }
    }}>
      <div className="sli-ds-field" data-width="compact">
        <label htmlFor="settings-language">{t("shell.profile.language.title")}</label>
        <Select label={t("shell.profile.language.title")} id="settings-language" value={language} disabled={saving}
          onChange={(selectedValue) => setLanguage(selectedValue as Locale)}
          options={LOCALES.map((locale) => ({ value: locale, label: t(`shell.profile.language.${locale}`) }))}/>
      </div>
      <TimeZoneField value={zone} options={options} disabled={saving} errorId="settings-zone-error"
        error={saveError === "displayZone" ? t("operations.settings.display_tz_save_error") : undefined}
        onChange={(selectedZone) => {
          if (saveError === "displayZone") setSaveError(undefined);
          setZone(selectedZone);
        }}/>
      {storedServerZone !== undefined ? <div className="sli-ds-field">
        <label htmlFor="settings-server-time-zone">{t("operations.settings.server_tz_title")}</label>
        <Select label={t("operations.settings.server_tz_title")} id="settings-server-time-zone" value={serverZone ?? storedServerZone} disabled={saving}
          aria-describedby={saveError === "serverZone" ? "settings-save-error" : undefined}
          onChange={(selectedValue) => { if (saveError === "serverZone") setSaveError(undefined); setServerZone(selectedValue); }}
          options={[{ value: "host", label: t("operations.settings.server_tz_host") }, ...serverZones.map(({ id, label }) => ({ value: id, label }))]}/>
        {saveError === "serverZone" ? <span id="settings-save-error" className="sli-ds-field__error" role="alert">{t("operations.settings.save_error")}</span> : null}
      </div> : null}
      {canSetServerZone && settings.isError ? <p role="alert">{t("operations.settings.server_tz_load_error")} <Button onClick={() => void settings.refetch()}>{t("state.retry")}</Button></p> : null}
      <div className="sli-ds-state__actions">
        <Button type="submit" variant="primary" disabled={!changed || saving}>{t("operations.settings.save")}</Button>
        {savedAt && !changed ? <span role="status">{t("operations.settings.saved", { time: formatDateTime(savedAt, timeZone, { timeOnly: true }) })}</span> : null}
      </div>
    </form>
    {storedWorkingTime !== undefined ? <WorkingTimeForm stored={storedWorkingTime} interfaceZone={timeZone} options={calendarZones}/> : null}
  </section>;
}

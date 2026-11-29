import { Select } from "../../design-system/Select";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Button as AriaButton, ComboBox, Input, Label, ListBox, ListBoxItem, Popover } from "react-aria-components";
import { api } from "../../api/client";
import { Button, Icon, PageHeader, StateView } from "../../design-system";
import { useTimeZone } from "../../shared/time-zone";
import { getLocale, LOCALES, setLocale, t, type Locale } from "../../i18n";
import { formatClockWithOffset, formatDateTime } from "../../shared/date-time";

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

export function SettingsPage() {
  const { timeZone, setTimeZone } = useTimeZone();
  const [language, setLanguage] = useState(getLocale);
  const [zone, setZone] = useState(timeZone);
  const [serverZone, setServerZone] = useState<string>();
  const [saving, setSaving] = useState(false);
  const [savedAt, setSavedAt] = useState<Date | undefined>(() => {
    try {
      const value = sessionStorage.getItem("sli.profile.savedAt");
      const instant = value ? Date.parse(value) : NaN;
      return Number.isFinite(instant) ? new Date(instant) : undefined;
    } catch { return undefined; }
  });
  const [saveError, setSaveError] = useState<"displayZone" | "serverZone">();
  const zones = useMemo(() => [...new Set([...Intl.supportedValuesOf("timeZone"), "UTC", ...(timeZone === "browser" ? [] : [timeZone])])], [timeZone]);
  const options = useMemo(() => {
    const now = new Date();
    const locale = getLocale();
    return [{ id: "browser", label: t("operations.settings.tz_browser") }, ...zones.map((id) => ({ id, label: zoneLabel(id, now, locale) }))];
  }, [zones]);
  const zoneNames = useMemo(() => new Map(options.map(({ id, label }) => [label, id])), [options]);
  const bootstrap = useQuery({ queryKey: ["bootstrap"], queryFn: api.bootstrap, staleTime: 60_000 });
  const principal = bootstrap.data?.principal;
  const canSetServerZone = principal?.role === "admin" && bootstrap.data?.capabilities?.includes("access.manage") === true;
  const settings = useQuery({ queryKey: ["platform-settings"], queryFn: api.platformSettings, enabled: canSetServerZone });
  const storedServerZone = canSetServerZone ? settings.data?.items.find(item => item.key === serverTimeZoneKey)?.value : undefined;
  const serverZones = options.filter(({ id }) => id !== "browser");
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
        const saved = new Date();
        // Keep the result visible after changing the interface language reloads the page.
        try { sessionStorage.setItem("sli.profile.savedAt", saved.toISOString()); } catch { /* The result remains visible until reload. */ }
        setSavedAt(saved);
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
      <ComboBox className="sli-ds-field" selectedKey={zone} defaultItems={options} menuTrigger="focus" isDisabled={saving}
        defaultFilter={(text, input) => `${text} ${zoneNames.get(text) ?? ""}`.toLocaleLowerCase().includes(input.trim().toLocaleLowerCase())}
        onSelectionChange={(key) => {
          if (key === null) return;
          if (saveError === "displayZone") setSaveError(undefined);
          setZone(String(key));
        }}>
        <Label>{t("operations.settings.tz_title")}</Label>
        <div className="sli-ds-field__control"><Input aria-describedby={saveError === "displayZone" ? "settings-zone-error" : undefined}/>
          <AriaButton className="sli-ds-button" aria-label={t("operations.settings.tz_title")}><Icon name="chevron-down"/></AriaButton></div>
        {saveError === "displayZone" ? <span id="settings-zone-error" className="sli-ds-field__error" role="alert">{t("operations.settings.display_tz_save_error")}</span> : null}
        <Popover className="sli-ds-suggestions" isNonModal>
          <ListBox className="sli-ds-suggestions__list" renderEmptyState={() => t("filters.no_matches")}>
            {(option: { id: string; label: string }) => <ListBoxItem id={option.id} textValue={option.label} className="sli-ds-suggestions__item">{option.label}</ListBoxItem>}
          </ListBox>
        </Popover>
      </ComboBox>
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
  </section>;
}
